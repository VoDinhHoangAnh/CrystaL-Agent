import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { correlations } from '../src/correlation.mjs';
import { decode } from '../src/contract.mjs';
import { importFile } from '../src/ingest.mjs';
import { queryImports, health } from '../src/query.mjs';
import { openStore } from '../src/store.mjs';
import { auditReceipts, receiptKey } from '../tools/receipt-audit.mjs';
import { auth, event, inputs, epoch, parentGuid } from './fixtures.mjs';

const key = Buffer.alloc(32, 9);
const agent = 'synthetic-A';
const start = (id, eventTime, startedAt, extra = {}) =>
  event(id, {
    kind: 'process',
    source: 'Microsoft-Windows-Sysmon/Operational',
    eventTime,
    facts: {
      process: {
        pid: 77,
        ppid: 1,
        process_guid: '12345678-1111-4111-8111-001122334455',
        action: 'create',
        started_at: startedAt,
      },
      ...extra,
    },
  });
const net = (id, eventTime, extra = {}) =>
  event(id, {
    kind: 'network',
    source: 'Microsoft-Windows-Sysmon/Operational',
    eventTime,
    facts: {
      process: { pid: 77, process_guid: '12345678-1111-4111-8111-001122334455', action: 'network' },
      network: {
        protocol: 'tcp',
        pid: 77,
        process_guid: '12345678-1111-4111-8111-001122334455',
        lifecycle: 'connection_reported',
      },
      windows: {
        provider: 'Microsoft-Windows-Sysmon',
        channel: 'Microsoft-Windows-Sysmon/Operational',
        event_code: 3,
      },
      ...extra,
    },
  });

function work(t) {
  const root = mkdtempSync(join(tmpdir(), 'aegispulse-r2-'));
  const dbPath = join(root, 'engine.db');
  const db = openStore(dbPath, { initialize: true });
  t.after(() => {
    db.close();
    rmSync(root, { recursive: true, force: true });
  });
  const file = (value, name = 'events.jsonl') => {
    const path = join(root, name);
    writeFileSync(path, typeof value === 'string' ? value : inputs(value));
    return path;
  };
  return { root, db, dbPath, file };
}

test('R2-01 lifecycle start time prevents network before process start from being supported', (t) => {
  const { db, file } = work(t);
  const creation = start('r2-create', epoch, '2024-02-29T00:00:03Z');
  const network = net('r2-net-before-start', '2024-02-29T00:00:01Z');
  assert.equal(importFile(db, file([creation, network])).accepted, 2);
  const relation = correlations(db, { kind: 'process-network', agent, limit: 10 }).items[0];
  assert.equal(relation.state, 'unresolved');
});

test('R2-01 source-specific SystemTime and UtcTime difference remains correlatable after effective start', (t) => {
  const { db, file } = work(t);
  assert.equal(
    importFile(
      db,
      file([
        start('r2-create-diff', epoch, '2024-02-29T00:00:03Z'),
        net('r2-net-after-start', '2024-02-29T00:00:04Z'),
      ]),
    ).accepted,
    2,
  );
  assert.equal(correlations(db, { kind: 'process-network', agent }).items[0].state, 'supported');
});

test('R2-01 process parent must start before the child', (t) => {
  const { db, file } = work(t);
  const parent = start('r2-parent', epoch, '2024-03-02T00:00:00Z');
  const child = start('r2-child', '2024-03-01T00:00:00Z', '2024-03-01T00:00:00Z', {
    process: {
      pid: 88,
      ppid: 77,
      parent_process_guid: '12345678-1111-4111-8111-001122334455',
      action: 'create',
      started_at: '2024-03-01T00:00:00Z',
    },
  });
  assert.equal(importFile(db, file([parent, child])).accepted, 2);
  const childRelation = correlations(db, { kind: 'process-parent', agent }).items.find(
    (item) => item.subjectEventId === 'r2-child',
  );
  assert.equal(childRelation.state, 'unresolved');
});

test('R2-01 uses Sysmon end time and accepts out-of-order Windows observations', (t) => {
  const { db, file } = work(t);
  const stamp = (s) => `2024-02-29T00:00:0${s}Z`;
  const termination = event('r2-end', {
    kind: 'process',
    eventTime: stamp(8),
    facts: { process: { pid: 77, process_guid: parentGuid, action: 'terminate', ended_at: stamp(5) } },
  });
  const records = [
    net('r2-after-end', stamp(6)),
    net('r2-before-end', stamp(4)),
    termination,
    start('r2-late-create', stamp(7), stamp(2)),
  ];
  assert.equal(importFile(db, file(records)).accepted, 4);
  assert.deepEqual(
    correlations(db, { kind: 'process-network', agent }).items.map((x) => x.state),
    ['unresolved', 'supported'],
  );
  assert.throws(
    () =>
      decode(
        net('r2-future-context', stamp(3), {
          network: { pid: 77, protocol: 'tcp', process_started_at: stamp(4) },
        }),
        key,
      ),
    /process_network_temporal_conflict/,
  );
  assert.throws(
    () =>
      decode(
        start('r2-reversed-lifecycle', stamp(7), stamp(2), {
          process: { pid: 77, action: 'create', started_at: stamp(5), ended_at: stamp(4) },
        }),
        key,
      ),
    /process_lifecycle_time_conflict/,
  );
  assert.throws(
    () =>
      decode(
        start('r2-contradictory-parent', stamp(7), stamp(2), {
          parent: { pid: 1, started_at: stamp(3) },
        }),
        key,
      ),
    /parent_lifecycle_time_conflict/,
  );
});

test('R2-02 generic records with network or authentication facts cannot become correlation subjects', (t) => {
  const { db, file } = work(t);
  const genericNet = net('r2-generic-net', epoch);
  genericNet.normalized.event_type = genericNet.event_type = 'event';
  genericNet.normalized.source = genericNet.source = 'Synthetic Channel';
  genericNet.category = 'Network';
  delete genericNet.normalized.windows;
  genericNet.dedupe_key = [agent, genericNet.source, genericNet.normalized.source_event_key]
    .map((part) => `${Buffer.byteLength(part)}:${part}`)
    .join('');
  const genericAuth = event('r2-generic-auth', {
    facts: {
      authentication: {
        source_event_id: 'r2-generic-auth',
        source_event_key: 'key:r2-generic-auth',
        timestamp: epoch,
        event_code: 4625,
        outcome: 'Failure',
        evidence: 'FailedLogon',
        reporting_host: 'example.invalid',
        target_account: 'example-user',
        target_domain: 'example-domain',
        source_ip: '192.0.2.8',
        source_port: 1234,
        logon_type: 3,
      },
    },
  });
  genericAuth.category = 'Auth';
  genericAuth.normalized.event_type = genericAuth.event_type = 'event';
  const result = importFile(db, file([genericNet, genericAuth]));
  assert.deepEqual([result.accepted, result.rejected], [0, 2]);
  assert.throws(() => decode(genericNet, key), /event_facts_type_mismatch/);
  assert.throws(() => decode(genericAuth, key), /event_facts_type_mismatch/);
});

test('R2-02 legacy generic subjects are excluded and valid RDP auth is retained', (t) => {
  const { db, file } = work(t);
  const rdp = auth('r2-rdp', { source: 'Security', schema: 1, authFacts: { logon_type: 10 } });
  rdp.event_type = rdp.normalized.event_type = 'rdp';
  rdp.normalized.windows = {
    channel: 'Security',
    provider: 'Microsoft-Windows-Security-Auditing',
    event_code: 4625,
  };
  rdp.normalized.rdp = {
    source_event_id: rdp.event_id,
    source_event_key: rdp.normalized.source_event_key,
    evidence: 'AuthenticationFailure',
    timestamp: epoch,
  };
  const good = auth('r2-ordinary-auth', { schema: 2, authFacts: { logon_type: 10 } });
  const data = [
    good,
    rdp,
    net('r2-legacy-net', epoch),
    auth('r2-legacy-auth', { authFacts: { logon_type: 10 } }),
  ];
  assert.equal(importFile(db, file(data)).accepted, 4);
  db.exec(
    "UPDATE events SET event_type='event',body=json_set(body,'$.eventType','event') WHERE event_id LIKE 'r2-legacy-%'",
  );
  assert.equal(correlations(db, { kind: 'process-network', agent }).items.length, 0);
  const groups = correlations(db, { kind: 'authentication-group', agent }).items;
  assert.deepEqual(groups[0].supportingEventIds, ['r2-ordinary-auth', 'r2-rdp']);
  assert.equal(groups[0].state, 'supported');
  const bad = structuredClone(rdp);
  bad.normalized.windows.provider = 'Unrelated Provider';
  assert.throws(() => decode(bad, key), /source_provider_mismatch/);
  const wrongCode = net('r2-wrong-code', epoch, {
    windows: {
      provider: 'Microsoft-Windows-Sysmon',
      channel: 'Microsoft-Windows-Sysmon/Operational',
      event_code: 99,
    },
  });
  assert.throws(() => decode(wrongCode, key), /network_source_mismatch/);
});

test('R2-02 source-compatible Sysmon network and Security authentication remain accepted', (t) => {
  const { db, file } = work(t);
  const authRecord = event('r2-valid-auth', {
    kind: 'authentication',
    category: 'Auth',
    source: 'Security',
    facts: {
      windows: { provider: 'Microsoft-Windows-Security-Auditing', channel: 'Security', event_code: 4625 },
      authentication: {
        source_event_id: 'r2-valid-auth',
        source_event_key: 'key:r2-valid-auth',
        timestamp: epoch,
        event_code: 4625,
        outcome: 'Failure',
        evidence: 'FailedLogon',
        reporting_host: 'example.invalid',
        target_account: 'example-user',
        target_domain: 'example-domain',
        source_ip: '192.0.2.8',
        source_port: 1234,
        logon_type: 3,
      },
    },
  });
  const network = net('r2-valid-net', epoch);
  assert.equal(importFile(db, file([network, authRecord])).accepted, 2);
});

test('R2-03 receipt audit differentiates identical duplicate keys from conflicting payloads', (t) => {
  const { root } = work(t);
  const first = { dedupe_key: 'same-key', value: 1 };
  const duplicate = { value: 1, dedupe_key: 'same-key' };
  const conflict = { dedupe_key: 'same-key', value: 2 };
  const receipt = receiptKey(first.dedupe_key);
  writeFileSync(join(root, 'index.json'), JSON.stringify({ version: 1, initialized: true, keys: [receipt] }));
  writeFileSync(join(root, 'Sysmon.log'), `${[first, duplicate, conflict].map(JSON.stringify).join('\n')}\n`);
  const result = auditReceipts(root);
  assert.equal(result.allRecordsAgentCommitted, false);
  assert.equal(result.categories[0].identicalDuplicates, 1);
  assert.equal(result.categories[0].contentConflicts, 1);
  assert.equal(result.allRecordsAgentCommitted, false);
  assert.equal(result.exitCode, 2);
  // Reconcile the same identity when duplicates and conflicts span segments.
  writeFileSync(join(root, 'Sysmon.000001.log'), inputs([first]));
  writeFileSync(join(root, 'Sysmon.log'), inputs([duplicate, conflict]));
  const cross = auditReceipts(root);
  assert.equal(cross.conflictingIdentities, 1);
  assert.equal(cross.categories[0].agentConfirmedCommitted, 0);
  assert.equal(cross.categories[1].receiptMatches, 2);
  assert.equal(cross.categories[1].identicalDuplicates, 1);
  assert.equal(cross.categories[1].contentConflicts, 1);
  const cli = () => spawnSync(process.execPath, ['tools/receipt-audit.mjs', root], { encoding: 'utf8' });
  assert.equal(cli().status, 2);
  writeFileSync(join(root, 'Sysmon.log'), inputs([duplicate]));
  assert.equal(cli().status, 0);
  writeFileSync(join(root, 'Sysmon.log'), 'malformed\n');
  assert.equal(cli().status, 1);
});

test('R2-04 killed import is retried and acknowledged under writer protection', {
  timeout: 20000,
}, async (t) => {
  const { db, dbPath, file } = work(t);
  const input = file([event('r2-first'), event('r2-second')]);
  const script = [
    'import { openStore } from "./src/store.mjs";',
    'import { importFile } from "./src/ingest.mjs";',
    'const db = openStore(process.argv[1]);',
    'db.function("pause_test", () => { process.stdout.write("transaction-open\\n");',
    'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0); });',
    'db.exec("CREATE TEMP TRIGGER injected BEFORE INSERT ON events WHEN NEW.event_id=' +
      "'r2-second' BEGIN SELECT pause_test(); END;\");",
    'importFile(db, process.argv[2]);',
  ].join('\n');
  const child = spawn(process.execPath, ['--input-type=module', '-e', script, dbPath, input]);
  const exited = once(child, 'exit');
  t.after(() => {
    if (child.exitCode == null && child.signalCode == null) child.kill();
  });
  assert.match(
    await Promise.race([
      once(child.stdout, 'data').then(([data]) => data.toString()),
      exited.then(() => 'child exited'),
    ]),
    /transaction-open/,
  );
  const ack = () =>
    spawnSync(process.execPath, ['src/cli.mjs', 'recover', '--db', dbPath, '--run', '1', '--retry', '2'], {
      encoding: 'utf8',
    });
  const active = ack();
  assert.equal(active.status, 1);
  assert.equal(queryImports(db).items[0].state, 'in_progress');
  child.kill('SIGKILL');
  await exited;
  assert.equal(db.prepare('SELECT count(*) AS count FROM events').get().count, 0);
  assert.equal(importFile(db, input).accepted, 2);
  assert.equal(health(db).ready, false);
  const result = ack();
  assert.equal(result.status, 0, result.stderr);
  assert.match(active.stderr, /import_writer_busy/);
  assert.equal(health(db).ready, true);
  assert.equal(queryImports(db).items[0].state, 'abandoned');
  assert.equal(queryImports(db).items[0].recovery.retryImportId, 2);
  assert.equal(queryImports(db).items[1].state, 'complete');
  assert.equal(ack().status, 0);
  assert.equal(db.prepare('SELECT count(*) AS count FROM events').get().count, 2);
});

test('R2-04 writer lock covers the gap after marker commit before transaction start', {
  timeout: 12000,
}, async (t) => {
  const { db, dbPath, file } = work(t);
  const input = file([event('r2-marker-test')]);
  const script = [
    'import { openStore } from "./src/store.mjs";',
    'import { importFile } from "./src/ingest.mjs";',
    'const db = openStore(process.argv[1]);',
    'const prepare = db.prepare.bind(db);',
    'db.prepare = (sql) => { const stmt = prepare(sql);',
    'if (!sql.startsWith("INSERT INTO imports")) return stmt;',
    'return { run: (...args) => { stmt.run(...args); process.stdout.write("marker-committed\\n");',
    'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0); } }; };',
    'importFile(db, process.argv[2]);',
  ].join('\n');
  const child = spawn(process.execPath, ['--input-type=module', '-e', script, dbPath, input]);
  const exited = once(child, 'exit');
  t.after(() => {
    if (child.exitCode == null && child.signalCode == null) child.kill();
  });
  assert.match(
    await Promise.race([
      once(child.stdout, 'data').then(([data]) => data.toString()),
      exited.then(() => 'child exited'),
    ]),
    /marker-committed/,
  );
  assert.equal(queryImports(db).items[0].state, 'in_progress');
  const result = spawnSync(
    process.execPath,
    ['src/cli.mjs', 'recover', '--db', dbPath, '--run', '1', '--retry', '2'],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 1);
  assert.match(result.stderr, /import_writer_busy/);
  child.kill('SIGKILL');
  await exited;
  assert.equal(importFile(db, input).accepted, 1);
});
