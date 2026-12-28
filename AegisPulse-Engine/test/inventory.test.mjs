import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { readInventory } from '../src/inventory-contract.mjs';
import {
  inventoryHealth,
  inventoryHistory,
  inventoryPackages,
  inventoryUnresolved,
  inventoryUpdates,
} from '../src/inventory-query.mjs';
import { importInventory, openInventory } from '../src/inventory-store.mjs';
import { openStore } from '../src/store.mjs';
import {
  envelope,
  r3,
  snapshot,
  software,
  unresolvedSlot,
  user,
  writeInventory,
} from './inventory-fixtures.mjs';

function workspace(t, autoCleanup = true) {
  const root = mkdtempSync(join(tmpdir(), 'aegis-inventory-'));
  if (autoCleanup) t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function fixture(t) {
  const root = workspace(t, false);
  const path = join(root, 'inventory.sqlite');
  const db = openInventory(path, { initialize: true });
  t.after(() => {
    if (db.isOpen) db.close();
    rmSync(root, { recursive: true, force: true });
  });
  const input = join(root, 'fixture.inventory');
  const reading = (value) => readInventory(writeInventory(input, value));
  return { root, db, path, input, reading, ingest: (value) => importInventory(db, reading(value)) };
}

const agent = 'agent-a';
const list = (db, options = {}) => inventoryPackages(db, { agent, limit: 50, ...options }, false);
const changes = (db, snapshotId) =>
  inventoryPackages(db, { agent, snapshot: snapshotId, limit: 50 }, true).items;
const command = fileURLToPath(new URL('../src/cli.mjs', import.meta.url));

test('R3 unresolved slots preserve historical software and cannot remove any slot in their view', (t) => {
  const { db, ingest } = fixture(t);
  const old = software('later-unresolved');
  const unresolved = unresolvedSlot(old);
  const scan = r3(2, [], { unresolved: [unresolved] });
  ingest(scan);
  ingest(snapshot(1, [old, software('another-slot')]));
  assert.equal(ingest(scan).status, 'duplicate');
  assert.deepEqual(
    changes(db).map(({ status }) => status),
    ['unknown', 'unknown'],
  );
  assert.ok(list(db).items.every(({ presence }) => presence === 'unknown'));
  assert.deepEqual(inventoryUnresolved(db, { agent, limit: 5 }).items, [unresolved]);
  assert.deepEqual(inventoryUnresolved(db, { agent: 'other', limit: 5 }).items, []);
  assert.equal(list(db).snapshot.unresolved_count, 1);
  ingest(r3(3));
  assert.deepEqual(
    changes(db).map(({ status }) => status),
    ['removed', 'removed'],
  );
  assert.equal(inventoryUnresolved(db, { agent, snapshot: scan.snapshot_id, limit: 5 }).items.length, 1);
});

test('R3 KB evidence preserves provenance and validates empty, timeout and invalid results', (t) => {
  const { db, ingest, reading } = fixture(t);
  const qfe = { source: 'windows_qfe', kb: 'KB12345', classification: 'unknown' };
  const registry = { ...qfe, source: 'registry_machine_64', classification: 'security' };
  ingest(r3(1, [], { updates: [registry, qfe, qfe] }));
  assert.deepEqual(inventoryUpdates(db, { agent, limit: 5 }).items, [registry, qfe]);
  assert.equal(reading(r3(2)).snapshot.complete, true);
  const timeout = r3(3);
  Object.assign(timeout.sources.at(-1), { status: 'failed', errors: { qfe_timeout: 1 } });
  timeout.complete = false;
  assert.equal(reading(timeout).snapshot.sources.at(-1).status, 'failed');
  assert.throws(() => reading({ ...timeout, updates: [qfe] }), /invalid_inventory_update_source/);
  Object.assign(timeout.sources.at(-1), {
    status: 'partial',
    errors: { qfe_timeout: 1, invalid_kb_record: 1 },
  });
  assert.equal(reading({ ...timeout, updates: [qfe] }).snapshot.updates.length, 1);
  assert.throws(() => reading(r3(4, [], { updates: [{ ...qfe, kb: 'kb12345' }] })), /invalid_inventory_kb/);
  assert.throws(
    () => reading(r3(4, [], { updates: [{ ...qfe, classification: 'security' }] })),
    /invalid_inventory_update_classification/,
  );
});

test('R3 rejects contradictory Registry evidence and exposes resource-limited enumeration', (t) => {
  const { reading } = fixture(t);
  const pkg = software('contradiction');
  const unresolved = unresolvedSlot(pkg);
  assert.throws(() => reading(r3(1, [pkg], { unresolved: [unresolved] })), /conflicting_inventory_slot/);
  assert.throws(
    () => reading(r3(1, [], { unresolved: [{ ...unresolved, name: 'invented' }] })),
    /invalid_inventory_unresolved/,
  );
  const limited = r3(1, [], { unresolved: [unresolved] });
  const source = limited.sources.find(({ id }) => id === unresolved.source);
  source.errors.time_limit = 1;
  assert.throws(() => reading(limited), /invalid_inventory_enumeration/);
  source.enumeration = 'resource_limited';
  assert.equal(
    reading(limited).snapshot.sources.find(({ id }) => id === unresolved.source).enumeration,
    'resource_limited',
  );
  limited.unresolved = [];
  assert.throws(() => reading(limited), /invalid_inventory_unresolved_count/);
});

test('inventory schema 1 migrates atomically and preserves replay, history and integrity', (t) => {
  const root = workspace(t);
  const path = join(root, 'legacy.sqlite');
  const input = join(root, 'legacy.inventory');
  const schema = readFileSync(new URL('../src/inventory-schema.sql', import.meta.url), 'utf8');
  const legacy = new DatabaseSync(path);
  legacy.exec(schema);
  const data = readInventory(writeInventory(input, snapshot(1, [], { schemaVersion: 1 })));
  const { snapshot: entry, digest, fingerprint } = data;
  const order = `${entry.ended_at}/${entry.snapshot_id}`;
  legacy
    .prepare('INSERT INTO inventory_snapshots VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(
      agent,
      order,
      entry.snapshot_id,
      entry.started_at,
      digest,
      fingerprint,
      JSON.stringify({ schema_version: 1 }),
    );
  legacy.exec('CREATE TABLE inventory_unresolved (unrelated TEXT)');
  legacy.close();
  const read = openInventory(path, { readOnly: true });
  assert.equal(read.prepare('PRAGMA user_version').get().user_version, 1);
  assert.deepEqual(inventoryUnresolved(read, { agent, limit: 5 }).items, []);
  read.close();
  assert.throws(() => openInventory(path), /already exists/);
  const repair = new DatabaseSync(path);
  assert.equal(repair.prepare('PRAGMA user_version').get().user_version, 1);
  repair.exec('DROP TABLE inventory_unresolved');
  repair.close();
  const candidate = openInventory(path);
  try {
    assert.equal(candidate.prepare('PRAGMA user_version').get().user_version, 2);
    assert.equal(importInventory(candidate, data).status, 'duplicate');
    assert.equal(
      candidate.prepare('SELECT fingerprint FROM inventory_snapshots').get().fingerprint,
      fingerprint,
    );
    assert.equal(inventoryHealth(candidate, agent).ok, true);
    assert.equal(inventoryHistory(candidate, { agent, limit: 5 }).items[0].schema_version, 1);
  } finally {
    candidate.close();
  }
});
function cli(args, status = 0) {
  const result = spawnSync(process.execPath, [command, ...args], { encoding: 'utf8' });
  assert.equal(result.status, status, result.stderr);
  return JSON.parse(status === 0 ? result.stdout : result.stderr.trim().split('\n')[0]);
}

test('inventory 32/64-bit and current user, missing optional fields, vendor and side-by-side versions', (t) => {
  const { db, ingest } = fixture(t);
  const apps = [
    software('64'),
    software('32', '01.002.0', { source: 'registry_machine_32' }),
    software('user', 'release-2026 R2', { source: 'registry_user' }),
    software('second', '2.0', { publisher: 'Other Vendor' }),
    software('side-by-side', '1.1'),
    software('missing', null, { publisher: null }),
  ];
  const update = { source: 'registry_machine_64', kb: 'KB1234567', classification: 'security' };
  ingest(snapshot(1, apps, { updates: [update, update] }));
  const result = list(db);
  assert.equal(result.snapshot.update_count, 1);
  assert.equal(result.snapshot.complete, true);
  assert.equal(result.items.length, 6);
  assert.equal(new Set(result.items.map((row) => row.package_id)).size, 6);
  assert.deepEqual(
    result.items.map((row) => row.raw_version).sort(),
    ['01.002.0', '1.0', '1.1', '2.0', null, 'release-2026 R2'].sort(),
  );
  assert.equal(result.items.find((row) => row.registry_view === '32').normalized_version, '1.2.0');
  assert.equal(result.items.find((row) => row.registry_view === 'shared').normalized_version, null);
  assert.equal(result.items.find((row) => row.raw_version === null).publisher, null);
  assert.ok(changes(db).every((row) => row.status === 'installed'));
});

test('inventory detects version changes, unchanged, and only removes using complete source evidence', (t) => {
  const { db, ingest } = fixture(t);
  const stable = software('stable');
  const partial = { registry_machine_32: 'partial' };
  const removedLater = software('retired', '1.0', { source: 'registry_machine_32' });
  ingest(snapshot(1, [software('updated'), stable, removedLater, software('uncertain', null)]));
  ingest(snapshot(2, [software('updated', '2.0'), stable, software('uncertain')], { states: partial }));
  assert.deepEqual(
    changes(db)
      .map((row) => row.status)
      .sort(),
    ['unchanged', 'unknown', 'unknown', 'version_changed'],
  );
  assert.equal(list(db).items.find((row) => row.slot_id === removedLater.slot_id).presence, 'unknown');
  ingest(
    snapshot(3, [software('updated', '2.0'), stable, software('uncertain')], {
      states: { registry_machine_32: 'failed' },
    }),
  );
  assert.equal(changes(db).find((row) => row.slot_id === removedLater.slot_id).status, 'unknown');
  assert.equal(
    list(db).items.find((row) => row.slot_id === removedLater.slot_id).last_observed_snapshot_id,
    snapshot(1).snapshot_id,
  );
  ingest(snapshot(4, [software('updated', '2.0'), stable, software('uncertain')]));
  assert.equal(changes(db).find((row) => row.slot_id === removedLater.slot_id).status, 'removed');
  assert.equal(list(db).items.length, 3);
  ingest(snapshot(5, [removedLater]));
  assert.equal(changes(db).find((row) => row.slot_id === removedLater.slot_id).status, 'installed');
});

test('inventory uses collection order for late snapshots and preserves past queries', (t) => {
  const { db, ingest } = fixture(t);
  const latest = snapshot(5, [software('demo', '3.0')]);
  const older = snapshot(1, [software('demo', '1.0')]);
  const middle = snapshot(3, [software('demo', '2.0')]);
  ingest(latest);
  ingest(older);
  ingest(middle);
  assert.deepEqual(
    inventoryHistory(db, { agent, limit: 5 }).items.map((row) => row.snapshot_id),
    [latest.snapshot_id, middle.snapshot_id, older.snapshot_id],
  );
  assert.equal(changes(db)[0].previous.raw_version, '2.0');
  assert.equal(changes(db, middle.snapshot_id)[0].previous.raw_version, '1.0');
  assert.equal(list(db, { snapshot: older.snapshot_id }).items[0].raw_version, '1.0');
  const page = inventoryHistory(db, { agent, limit: 1 });
  assert.equal(
    inventoryHistory(db, { agent, limit: 1, after: page.next }).items[0].snapshot_id,
    middle.snapshot_id,
  );
});

test('inventory separates replacement, cosmetic correction, and version changes at one slot', (t) => {
  const { db, ingest } = fixture(t);
  const a = software('slot', '1.0');
  const b = software('slot', '1.0', { name: 'Other Editor' });
  const c = software('slot', '1.0', { name: 'Other Editor', publisher: 'Second Vendor' });
  const d = software('slot', '1.0', { name: '  OTHER  Editor ', publisher: 'second vendor' });
  const e = software('slot', '2.0', { name: d.name, publisher: d.publisher });
  for (const [day, row] of [
    [5, e],
    [1, a],
    [3, c],
    [4, d],
    [2, b],
  ]) {
    assert.equal(ingest(snapshot(day, [row])).status, 'accepted');
  }
  assert.equal(ingest(snapshot(3, [c])).status, 'duplicate');
  assert.throws(() => ingest(snapshot(3, [d])), /inventory_snapshot_conflict/);
  const expected = [
    ['product_changed', 'changed', 'unchanged', a, b],
    ['product_changed', 'changed', 'unchanged', b, c],
    ['metadata_corrected', 'metadata_corrected', 'unchanged', c, d],
    ['version_changed', 'unchanged', 'changed', d, e],
  ];
  for (const [index, [status, product, version, before, after]] of expected.entries()) {
    const id = snapshot(index + 2).snapshot_id;
    const [change] = changes(db, id);
    assert.equal(change.status, status);
    assert.equal(change.product_status, product);
    assert.equal(change.version_status, version);
    assert.equal(change.previous.slot_id, change.current.slot_id);
    assert.equal(change.previous.package_id, before.package_id);
    assert.notEqual(change.previous.observation_id, change.current.observation_id);
    const [historical] = list(db, { snapshot: id }).items;
    assert.equal(historical.name, after.name);
    assert.equal(historical.product_id, after.product_id);
    assert.equal(historical.package_id, after.package_id);
  }
  assert.equal(c.product_id, d.product_id);
  assert.equal(d.product_id, e.product_id);
});

test('inventory with incomplete product metadata withholds replacement and exposes independent version evidence', (t) => {
  const { db, ingest } = fixture(t);
  const known = software('slot', '1.0');
  const incomplete = software('slot', '2.0', { name: 'Possibly another product', publisher: null });
  ingest(snapshot(1, [known]));
  ingest(snapshot(2, [incomplete]));
  let [change] = changes(db);
  assert.equal(change.status, 'unknown');
  assert.equal(change.product_status, 'unknown');
  assert.equal(change.version_status, 'changed');
  assert.equal(change.current.product_id, null);
  assert.notEqual(change.current.package_id, known.package_id);
  ingest(snapshot(3, [software('slot', null)]));
  [change] = changes(db);
  assert.equal(change.status, 'unknown');
  assert.equal(change.product_status, 'unknown');
  assert.equal(change.version_status, 'unknown');
});

test('existing v1 evidence keeps IDs and replay semantics when v2 observations follow', (t) => {
  const { db, ingest, path, reading } = fixture(t);
  const old = software('slot', '1.0', { schemaVersion: 1 });
  const first = snapshot(1, [old], { schemaVersion: 1 });
  const next = software('slot', '1.0');
  const original = reading(first);
  assert.equal(ingest(first).status, 'accepted');
  assert.equal(ingest(snapshot(2, [next])).status, 'accepted');
  db.close();
  const reopened = openInventory(path);
  try {
    assert.equal(importInventory(reopened, original).status, 'duplicate');
    const [historical] = list(reopened, { snapshot: first.snapshot_id }).items;
    assert.equal(historical.package_id, old.package_id);
    assert.equal(historical.observation_id, next.package_id);
    assert.equal(historical.product_id, next.product_id);
    assert.equal(changes(reopened)[0].status, 'unchanged');
    assert.equal(inventoryHealth(reopened, agent).ok, true);
  } finally {
    reopened.close();
  }
});

test('inventory does not infer user disappearance from another context or overlapping scans', (t) => {
  const { db, ingest } = fixture(t);
  const personal = software('a', '1.0', { source: 'registry_user' });
  const endTimeOverlap = snapshot(1, [personal]);
  endTimeOverlap.ended_at = '2026-01-02T00:00:00.500000000Z';
  ingest(endTimeOverlap);
  ingest(snapshot(2));
  assert.equal(changes(db)[0].status, 'unknown');
  assert.equal(list(db).items[0].presence, 'unknown');
  ingest(snapshot(3, [], { context: 'b'.repeat(64) }));
  assert.equal(list(db).items[0].presence, 'unknown');
  ingest(snapshot(4, [], { context: user }));
  assert.deepEqual(list(db).items, []);
});

test('inventory deduplicates exact packages and snapshots and detects conflicts by Agent', (t) => {
  const { db, ingest, reading } = fixture(t);
  const a = software('a');
  const b = software('b');
  const first = snapshot(1, [a, b, a]);
  assert.equal(ingest(first).status, 'accepted');
  assert.equal(ingest(snapshot(1, [b, a])).status, 'duplicate');
  assert.throws(() => ingest(snapshot(1, [a])), /inventory_snapshot_conflict/);
  assert.throws(
    () => reading(snapshot(2, [a, software('a', '1.0', { publisher: 'Other Vendor' })])),
    /conflicting_inventory_slot/,
  );
  assert.equal(
    ingest(snapshot(1, [software('a', '4.0', { agent: 'agent-b' })], { agent: 'agent-b' })).status,
    'accepted',
  );
  assert.equal(list(db).items.length, 2);
  assert.equal(list(db, { agent: 'agent-b' }).items.length, 1);
  assert.equal(list(db, { agent: 'agent-b' }).items[0].raw_version, '4.0');
  assert.deepEqual(list(db, { agent: 'other' }).items, []);
});

test('inventory rejects malformed or sensitive fields and inconsistent metadata', (t) => {
  const { reading } = fixture(t);
  const app = software('app');
  for (const value of [
    { ...app, password: 'synthetic' },
    { ...app, publisher: 'person@sample.test' },
    { ...app, package_id: '3'.repeat(64) },
    { ...app, product_id: '4'.repeat(64) },
    { ...app, name: '' },
    { ...app, normalized_version: 'foo' },
    { ...app, registry_view: '32' },
    { ...app, raw_version: 'invalid\u0000' },
  ]) {
    assert.throws(() => reading(snapshot(1, [value])), /inventory/);
  }
  const absent = { ...app };
  delete absent.raw_version;
  assert.throws(() => reading(snapshot(1, [absent])), /invalid_inventory_software/);
  assert.throws(() => reading({ ...snapshot(1), schema_version: 4 }), /unsupported_inventory_schema_version/);
  assert.throws(() => reading({ ...snapshot(1), complete: false }), /invalid_inventory_completeness/);
  assert.throws(
    () => reading(snapshot(1, [app], { states: { registry_machine_64: 'failed' } })),
    /invalid_inventory_software_scope/,
  );
});

test('inventory excludes pending and torn exports and verifies integrity before parsing', (t) => {
  const root = workspace(t);
  const pending = writeInventory(join(root, '.crash.pending'), snapshot(1));
  const input = join(root, 'fixture.inventory');
  assert.throws(() => readInventory(pending), /inventory_export_not_committed/);
  const committed = envelope(snapshot(1));
  writeFileSync(input, committed.slice(0, -1));
  assert.throws(() => readInventory(input), /invalid_inventory_envelope/);
  writeFileSync(input, committed.replace('Professional', 'Altered'));
  assert.throws(() => readInventory(input), /invalid_inventory_integrity/);
  writeFileSync(
    input,
    envelope(
      JSON.stringify(snapshot(1)).replace('"schema_version":2', '"schema_version":2,"schema_version":2'),
    ),
  );
  assert.throws(() => readInventory(input), /duplicate_json_key/);
});

test('inventory rolls back a partially written import after process exit and replays safely', (t) => {
  const { db, path, input, ingest } = fixture(t);
  ingest(snapshot(1, [software('prior')]));
  db.close();
  writeInventory(input, snapshot(2, [software('a'), software('b')]));
  const contract = new URL('../src/inventory-contract.mjs', import.meta.url).href;
  const store = new URL('../src/inventory-store.mjs', import.meta.url).href;
  const script = [
    'import { readInventory } from ' + JSON.stringify(contract),
    'import { importInventory, openInventory } from ' + JSON.stringify(store),
    'const db = openInventory(process.argv[1]);',
    'const input = readInventory(process.argv[2]);',
    'const wrapper = { exec: db.exec.bind(db), get isTransaction() { return db.isTransaction; }, prepare(sql) {',
    '  const stmt = db.prepare(sql);',
    "  if (!sql.startsWith('INSERT INTO inventory_software')) return stmt;",
    '  return { run(...args) { stmt.run(...args); process.exit(29); } };',
    '} };',
    'importInventory(wrapper, input);',
  ].join('\n');
  const crashed = spawnSync(process.execPath, ['--input-type=module', '--eval', script, path, input], {
    encoding: 'utf8',
  });
  assert.equal(crashed.status, 29, crashed.stderr);
  const recovered = openInventory(path);
  try {
    assert.equal(inventoryHistory(recovered, { agent, limit: 5 }).items.length, 1);
    assert.equal(importInventory(recovered, readInventory(input)).status, 'accepted');
    assert.equal(importInventory(recovered, readInventory(input)).status, 'duplicate');
    assert.equal(inventoryHealth(recovered, agent).ok, true);
  } finally {
    recovered.close();
  }
});

test('inventory schema is isolated from populated Engine v1 and rejects unknown future versions', (t) => {
  const { root, path, db } = fixture(t);
  const oldPath = join(root, 'phase1.sqlite');
  const old = openStore(oldPath, { initialize: true });
  old.exec(
    "INSERT INTO imports(format, started_at, state) VALUES ('jsonl','2026-01-01T00:00:00Z','in_progress')",
  );
  old.close();
  const prior = readFileSync(oldPath);
  assert.throws(() => openInventory(oldPath, { initialize: true }), /invalid_inventory_database/);
  assert.deepEqual(readFileSync(oldPath), prior);
  assert.throws(() => openStore(path), /invalid_engine_database/);
  assert.equal(inventoryHealth(db, agent).ok, true);
  db.close();
  const direct = new DatabaseSync(path);
  direct.exec('PRAGMA user_version = 3');
  direct.close();
  assert.throws(() => openInventory(path), /invalid_inventory_database/);
});

test('inventory resource caps bound bytes, source records and paginated output', (t) => {
  const { root, db, ingest, reading } = fixture(t);
  const oversized = join(root, 'oversized.inventory');
  writeFileSync(oversized, '');
  truncateSync(oversized, 16 * 1024 * 1024 + 1);
  assert.throws(() => readInventory(oversized), /export_size_limit/);
  const bound = Array.from({ length: 2048 }, (_, i) => software('key-' + i));
  assert.throws(() => reading(snapshot(1, [...bound, software('overflow')])), /invalid_integer/);
  ingest(snapshot(1, bound));
  const first = list(db, { limit: 11 });
  const second = list(db, { limit: 11, after: first.next });
  assert.equal(first.items.length, 11);
  assert.equal(second.items.length, 11);
  assert.ok(second.items[0].slot_id > first.items.at(-1).slot_id);
});

test('inventory CLI exposes verify, import, list, history, changes, updates and health', (t) => {
  const root = workspace(t);
  const db = join(root, 'test.sqlite');
  const update = { source: 'registry_machine_64', kb: 'KB1234567', classification: 'security' };
  const path = writeInventory(
    join(root, 'fixture.inventory'),
    snapshot(1, [software('app')], { updates: [update] }),
  );
  const run = (verb, args = [], status = 0) => cli(['inventory', verb, '--db', db, ...args], status);
  assert.equal(run('init').schema_version, 2);
  assert.equal(cli(['inventory', 'verify', '--input', path]).software, 1);
  assert.equal(run('import', ['--input', path]).status, 'accepted');
  assert.equal(run('import', ['--input', path]).status, 'duplicate');
  const endpoint = ['--agent', agent];
  assert.equal(run('list', endpoint).items[0].presence, 'observed');
  assert.equal(run('history', endpoint).items.length, 1);
  assert.equal(run('changes', endpoint).items[0].status, 'installed');
  assert.deepEqual(run('updates', endpoint).items, [update]);
  assert.equal(run('health', endpoint).ok, true);
  assert.equal(run('history', [], 1).error, 'invalid_inventory_agent');
});
