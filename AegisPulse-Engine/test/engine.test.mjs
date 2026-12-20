import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { correlations } from '../src/correlation.mjs';
import { importFile } from '../src/ingest.mjs';
import {
  health,
  queryEvidence,
  queryEvents,
  queryFindings,
  queryImports,
  queryOutcomes,
  statistics,
} from '../src/query.mjs';
import { openStore } from '../src/store.mjs';
import { MAX_LINE } from '../src/validation.mjs';
import { auth, childGuid, epoch, event, finding, inputs, parentGuid } from './fixtures.mjs';

const agent = 'synthetic-A';
const later = '2024-02-29T00:01:00.123456789Z';
const opts = { agent };

function workspace(t) {
  const root = mkdtempSync(join(tmpdir(), 'aegispulse-test-'));
  const beforeRemoval = [];
  t.after(() => {
    for (const cleanup of beforeRemoval) cleanup();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    root,
    dbPath: join(root, 'test.sqlite'),
    beforeRemoval,
    file(data, name = 'events.log') {
      const path = join(root, name);
      writeFileSync(path, data);
      return path;
    },
  };
}

function setup(t, disk = false) {
  const ws = workspace(t);
  const db = disk ? openStore(ws.dbPath, { initialize: true }) : openStore(null, { memory: true });
  ws.beforeRemoval.push(() => {
    if (db.isOpen) db.close();
  });
  return { ...ws, db, load: (data) => importFile(db, ws.file(inputs(data))) };
}

test('mixed records reconcile and preserve distinct clocks and query filters', (t) => {
  const { db, file } = setup(t);
  const good = event('old', { source: 'Example/A', schema: 1 });
  const other = event('new', { eventTime: later, severity: 'medium' });
  const noId = event('unused');
  delete noId.normalized.agent_id;
  const contradictory = event('odd');
  contradictory.event_time = later;
  const unknownType = event('unknown', { kind: 'future' });
  const data = `${inputs([
    other,
    good,
    good,
    noId,
    contradictory,
    event('future', { schema: 77 }),
    unknownType,
    { contract_version: 2, record_type: 'finding' },
  ])}{malformed}\n`;
  const imported = importFile(db, file(data));
  assert.deepEqual(imported, {
    importId: 1,
    total: 9,
    accepted: 2,
    duplicate: 1,
    rejected: 3,
    conflicting: 0,
    unsupported: 3,
  });
  assert.deepEqual(
    queryOutcomes(db, { run: 1 }).items.map((item) => item.status),
    [
      'accepted',
      'accepted',
      'duplicate',
      'rejected',
      'rejected',
      'unsupported',
      'unsupported',
      'unsupported',
      'rejected',
    ],
  );
  const [seen] = queryEvents(db, {
    ...opts,
    source: 'Example/A',
    type: 'event',
    severity: 'low',
    from: epoch,
    to: later,
  }).items;
  assert.equal(seen.eventId, 'old');
  assert.equal(seen.eventTime, epoch);
  assert.equal(seen.observedAt, '2024-03-02T00:00:00.000000000Z');
  assert.ok(seen.ingestedAt > seen.observedAt);
  assert.equal(databaseCount(db), 2);
  const p1 = queryEvents(db, { ...opts, limit: 1 });
  assert.equal(p1.items[0].eventId, 'new');
  assert.equal(queryEvents(db, { ...opts, after: p1.next, limit: 1 }).items[0].eventId, 'old');
  assert.equal(health(db).ok, true);
});

function databaseCount(db) {
  return db.prepare('SELECT count(*) AS count FROM events').get().count;
}

test('canonical duplicate, conflicting event ID, source ID, and Agent isolation', (t) => {
  const { db, load } = setup(t);
  const original = event('one', { instance: 'instance-A' });
  const reordered = Object.fromEntries(Object.entries(original).reverse());
  const conflictingSource = event('replacement', { sourceKey: 'key:one' });
  const conflictingId = event('one', { eventTime: later });
  const otherAgent = event('one', { agentId: 'synthetic-B' });
  assert.equal(load([original, reordered, conflictingSource, conflictingId, otherAgent]).conflicting, 2);
  const first = queryEvents(db, { ...opts, process: 'instance-A' }).items;
  assert.equal(first.length, 1);
  assert.equal(first[0].eventTime, epoch);
  assert.equal(queryEvents(db, { agent: 'synthetic-B', event: 'one' }).items.length, 1);
  assert.equal(load([original, otherAgent]).duplicate, 2);
  assert.equal(databaseCount(db), 2);
  assert.deepEqual(
    statistics(db, agent).events,
    [{ name: 'event', count: 1 }].map((r) => Object.assign(Object.create(null), r)),
  );
});

test('findings keep revisions, evidence and Agent score through late arrival and restart', (t) => {
  const { db, dbPath, load } = setup(t, true);
  const newest = finding(3);
  const oldest = finding(1, { severity: 'medium' });
  const conflict = finding(3, { suspicious_behavior_score: 7 });
  const crossAgent = finding(5, { evidence: [{ agent_id: 'synthetic-B', event_id: 'parent' }] });
  const sameIdOtherAgent = finding(2, { agent_id: 'synthetic-B' });
  const summary = load([newest, oldest, conflict, newest, crossAgent, sameIdOtherAgent]);
  assert.equal(summary.accepted, 3);
  assert.equal(summary.conflicting, 1);
  assert.equal(summary.duplicate, 1);
  assert.equal(summary.rejected, 1);
  assert.equal(
    queryEvidence(db, { ...opts, finding: 'case-1' }).items[0].evidence[0].quality,
    'missing_event',
  );
  load([event('parent', { agentId: 'synthetic-B' })]);
  assert.equal(queryEvidence(db, { ...opts, finding: 'case-1' }).items[0].evidence[0].resolvedEventId, null);
  load([event('parent')]);
  db.close();

  const reopened = openStore(dbPath, { readOnly: true });
  try {
    assert.equal(health(reopened).ok, true);
    const latest = queryFindings(reopened, { ...opts, rule: 'synthetic-rule', evidence: 'parent' }).items;
    assert.deepEqual(
      latest.map((f) => [f.revision, f.suspiciousBehaviorScore]),
      [[3, 6.25]],
    );
    assert.deepEqual(
      queryFindings(reopened, { ...opts, history: true }).items.map((f) => f.revision),
      [3, 1],
    );
    const evidence = queryEvidence(reopened, { ...opts, finding: 'case-1' }).items;
    assert.equal(evidence[0].evidence[0].resolvedEventId, 'parent');
    assert.equal(queryFindings(reopened, { ...opts, severity: 'medium' }).items.length, 0);
    assert.equal(queryFindings(reopened, { agent: 'synthetic-B' }).items[0].revision, 2);
  } finally {
    reopened.close();
  }
});

test('schema-derived Auth export references exact source identity and supports duplicate exports', (t) => {
  const { db, file, load } = setup(t);
  const authEvent = auth('failure-1');
  const n = authEvent.normalized;
  const ref = JSON.stringify([n.agent_id, n.source, n.source_event_key]);
  const authFinding = {
    finding_id: 'auth-id',
    rule_id: 'auth_repeated_failures',
    severity: 'medium',
    points: 25,
    first_event: epoch,
    last_event: epoch,
    failure_count: 1,
    distinct_accounts: 1,
    reporting_host: 'example.invalid',
    account_identity: 'synthetic-account',
    logon_class: 'network',
    source_ip: '192.0.2.8',
    event_ids: [ref],
    supporting_events_truncated: false,
  };
  const f = file(
    JSON.stringify(
      {
        retained_events: 1,
        truncated: false,
        findings: [
          authFinding,
          { ...authFinding, event_ids: [ref, JSON.stringify(['other', n.source, n.source_event_key])] },
        ],
      },
      null,
      2,
    ),
    'authentication.json',
  );
  assert.deepEqual(importFile(db, f, 'auth-export'), {
    importId: 1,
    total: 2,
    accepted: 1,
    duplicate: 0,
    rejected: 1,
    conflicting: 0,
    unsupported: 0,
    metadata: { truncated: false, retainedEvents: 1 },
  });
  load([authEvent]);
  assert.equal(importFile(db, f, 'auth-export').duplicate, 1);
  const linked = queryEvidence(db, { ...opts, finding: 'auth-id' }).items[0];
  assert.equal(linked.finding.revision, null);
  assert.equal(linked.finding.points, 25);
  assert.equal(linked.evidence[0].resolvedEventId, 'failure-1');
  assert.equal(queryFindings(db, { ...opts, evidence: 'failure-1' }).items.length, 1);
});

test('schema-derived Suspicious mark consolidates root revisions and exposes rule and source mark', (t) => {
  const { db, load } = setup(t);
  const mark = {
    mark_id: 'mk-example-one',
    dedupe_key: 'suspicious:example-root:rev1',
    agent_id: agent,
    event_time: epoch,
    detected_at: later,
    status: 'SUSPICIOUS',
    severity: 'high',
    rule_id: 'CHAIN-example',
    suspicious_behavior_score: 8.1,
    diversity_bonus: 0.5,
    root_process_instance_id: 'example-root',
    process: { process_instance_id: 'example-root', pid: 50, ppid: 1 },
    lineage: [{ process_instance_id: 'example-parent', pid: 1 }],
    matched_rules: [
      {
        event_id: 'support',
        rule_id: 'example',
        group: 'execution',
        link_type: 'exact',
        base_points: 9,
        effective_points: 8,
        mitre: 'T1059.001',
      },
    ],
    evidence_refs: [{ event_id: 'support', category: 'Sysmon', record_id: 18 }],
  };
  const mark2 = { ...mark, mark_id: 'mk-example-two', dedupe_key: 'suspicious:example-root:rev2' };
  assert.equal(load([mark2, mark, mark2, { ...mark2, severity: 'medium' }]).conflicting, 1);
  const [latest] = queryFindings(db, { ...opts, rule: 'example', finding: 'mk-example-one' }).items;
  assert.equal(latest.revision, 2);
  assert.equal(latest.suspiciousBehaviorScore, 8.1);
  assert.deepEqual(latest.matchedRules[0].mitre, ['T1059.001']);
  assert.equal(latest.matchedRules[0].mitreSource, 'Agent');
  assert.deepEqual(latest.evidence, [{ eventId: 'support' }]);
});

test('correlations require scoped identity and are recomputed from out-of-order evidence', (t) => {
  const { db, load } = setup(t);
  const child = event('child', {
    kind: 'process',
    eventTime: later,
    facts: {
      process: {
        pid: 55,
        ppid: 50,
        action: 'create',
        process_guid: childGuid,
        parent_process_guid: parentGuid,
      },
    },
  });
  const flow = event('flow', {
    kind: 'network',
    eventTime: later,
    facts: {
      network: {
        protocol: 'tcp',
        pid: 50,
        remote_ip: '192.0.2.20',
        remote_port: 443,
        process_guid: parentGuid,
      },
    },
  });
  const pidOnly = event('ambiguous', {
    kind: 'network',
    eventTime: later,
    facts: {
      network: {
        protocol: 'tcp',
        pid: 50,
      },
    },
  });
  const source = {
    kind: 'process',
    facts: { process: { pid: 50, process_guid: parentGuid, started_at: epoch, action: 'create' } },
  };
  const other = event('foreign', { ...source, agentId: 'synthetic-B' });
  load([
    child,
    flow,
    pidOnly,
    other,
    auth('auth-1'),
    auth('auth-2'),
    auth('auth-3', {
      agentId: 'synthetic-B',
    }),
    auth('missing', { authFacts: { target_account: null } }),
  ]);
  const correlate = (kind) => correlations(db, { ...opts, kind });
  assert.equal(correlate('process-network').items[0].state, 'unresolved');
  assert.equal(correlate('process-parent').items[0].state, 'unresolved');
  load([event('parent', source)]);
  assert.deepEqual(
    correlate('process-network').items.map((item) => item.supportingEventIds),
    [['parent', 'flow'], ['ambiguous']],
  );
  assert.deepEqual(correlate('process-parent').items[0].supportingEventIds, ['parent', 'child']);
  const groups = correlate('authentication-group');
  assert.deepEqual(groups.items[0].supportingEventIds, ['auth-1', 'auth-2']);
  assert.equal(groups.omittedMissingContext, 1);
  const stopped = event('ended', {
    kind: 'process',
    facts: {
      process: {
        pid: 50,
        action: 'terminate',
        process_guid: parentGuid,
      },
    },
  });
  load([stopped]);
  assert.equal(correlate('process-network').items[0].state, 'unresolved');
});

test('bounded parser rejects corruption, oversized and incomplete lines while preserving valid records', (t) => {
  const { db, file } = setup(t);
  const data = Buffer.concat([
    Buffer.from(inputs([event('a')])),
    Buffer.alloc(MAX_LINE + 10, 0x61),
    Buffer.from(`\n<xml><unclosed\n{"x":1,"\\u0078":2}\n${'['.repeat(100)}0${']'.repeat(100)}\n`),
    Buffer.from([0xff, 10]),
    Buffer.from(`${inputs([event('b')])}{"truncated":`),
  ]);
  assert.equal(importFile(db, file(data)).rejected, 6);
  assert.equal(databaseCount(db), 2);
  assert.deepEqual(
    queryOutcomes(db, { run: 1 }).items.flatMap((item) => item.reason ?? []),
    [
      'record_size_limit',
      'malformed_json_or_utf8',
      'duplicate_json_key',
      'json_complexity_limit',
      'malformed_json_or_utf8',
      'incomplete_line',
    ],
  );
});

test('payloads cannot execute or inject diagnostics and sensitive carriers are absent from storage', (t) => {
  const { db, dbPath, file, load } = setup(t, true);
  const canary = 'SYNTHETIC_SECRET_338899';
  const suspect = event('safe', {
    kind: 'process',
    facts: {
      process: {
        pid: 12,
        action: 'create',
        command_line: canary,
        image_path: canary,
        user: canary,
      },
      xml: canary,
      raw: canary,
      windows: { event_code: 1, event_data: { Message: canary } },
    },
  });
  const injected = event('unsafe\n{"status":"accepted"}');
  const inline = {
    finding_id: 'inline-1',
    rule_id: 'rule-test',
    points: 17,
    severity: 'low',
    reason: canary,
    event_ids: ['safe'],
    matched_flags: [canary],
  };
  suspect.assessment.findings = [inline];
  assert.equal(load([suspect, injected]).rejected, 1);
  const results = queryEvents(db, opts);
  assert.equal(results.items.length, 1);
  assert.equal(JSON.stringify(results).includes(canary), false);
  assert.equal(readFileSync(dbPath).includes(canary), false);
  const modified = structuredClone(suspect);
  modified.normalized.process.command_line = 'SYNTHETIC_ALTERNATE';
  assert.equal(load([modified]).conflicting, 1);
  assert.equal(readFileSync(dbPath).includes('SYNTHETIC_ALTERNATE'), false);
  assert.equal(queryEvents(db, { agent: "x' OR 1=1 --" }).items.length, 0);
  assert.throws(() => queryEvents(db, { ...opts, limit: 999 }), /invalid_integer/);
  assert.throws(() => queryEvents(db, { ...opts, from: '2025-02-30T00:00:00Z' }), /invalid_timestamp/);
  assert.throws(() => importFile(db, file('x', 'pbra.json')), /agent_internal_file/);
  assert.throws(() => importFile(db, `${dbPath}:alternate`), /unsafe_path/);
  assert.equal(databaseCount(db), 1);
});

test('PID plus explicit creation time disambiguates PID reuse, with no temporal-only links', (t) => {
  const { db, load } = setup(t);
  const create = (id, eventTime) =>
    event(id, {
      kind: 'process',
      eventTime,
      facts: { process: { pid: 77, action: 'create', started_at: eventTime } },
    });
  const network = (id, start) =>
    event(id, {
      kind: 'network',
      eventTime: later,
      facts: { network: { pid: 77, protocol: 'tcp', process_started_at: start } },
    });
  load([
    network('older-flow', epoch),
    network('newer-flow', later),
    network('no-proof'),
    create('newer', later),
    create('older', epoch),
  ]);
  const results = correlations(db, { ...opts, kind: 'process-network' }).items;
  assert.deepEqual(
    results.map((item) => item.supportingEventIds),
    [['older', 'older-flow'], ['newer', 'newer-flow'], ['no-proof']],
  );
});

test('two CLI writers importing the same file serialize without duplicate data', async (t) => {
  const { dbPath, file } = workspace(t);
  openStore(dbPath, { initialize: true }).close();
  const input = file(inputs(Array.from({ length: 128 }, (_, index) => event(`concurrent-${index}`))));
  const run = async () => {
    const child = spawn(process.execPath, ['src/cli.mjs', 'import', '--db', dbPath, '--input', input]);
    let output = '';
    child.stdout.on('data', (data) => {
      output += data;
    });
    assert.deepEqual(await once(child, 'close'), [0, null]);
    return JSON.parse(output);
  };
  const summary = await Promise.all([run(), run()]);
  assert.deepEqual(
    summary.map((result) => result.accepted).sort((a, b) => a - b),
    [0, 128],
  );
  assert.deepEqual(
    summary.map((result) => result.duplicate).sort((a, b) => a - b),
    [0, 128],
  );
  const db = openStore(dbPath, { readOnly: true });
  try {
    assert.equal(databaseCount(db), 128);
    assert.equal(health(db).ok, true);
  } finally {
    db.close();
  }
});

test('unsafe directory and linked input, unavailable storage, and corrupt DB fail closed', (t) => {
  const { db, root, dbPath, file } = setup(t);
  const real = file(inputs([event('first')]));
  const link = join(root, 'link-dir');
  symlinkSync(root, link, 'junction');
  assert.throws(() => importFile(db, root), /unsafe_path/);
  assert.throws(() => importFile(db, join(link, 'events.log')), /unsafe_path/);
  assert.throws(() => openStore(dbPath, { readOnly: true }), { code: 'ENOENT' });
  assert.throws(() => openStore(real, { initialize: true }), /invalid_engine_database/);
  assert.ok(readFileSync(real, 'utf8').includes('"event_id":"first"'));
  assert.equal(databaseCount(db), 0);
  assert.deepEqual(
    queryImports(db).items.map((row) => row.state),
    ['failed', 'failed'],
  );
});

test('SQLite failure rolls back the entire import and retry produces exactly one copy', (t) => {
  const { db, load } = setup(t, true);
  const records = [event('first'), event('second')];
  db.exec(
    "CREATE TEMP TRIGGER injected BEFORE INSERT ON main.events WHEN NEW.event_id='second' " +
      "BEGIN SELECT RAISE(ABORT,'synthetic fault'); END;",
  );
  assert.throws(() => load(records), { code: 'ERR_SQLITE_ERROR' });
  assert.equal(databaseCount(db), 0);
  assert.equal(queryOutcomes(db, { run: 1 }).items.length, 0);
  assert.equal(queryImports(db).items[0].state, 'failed');
  db.exec('DROP TRIGGER injected');
  assert.equal(load(records).accepted, 2);
  assert.equal(load(records).duplicate, 2);
  assert.equal(databaseCount(db), 2);
  assert.equal(health(db).ok, true);
});

test('process death during a transaction leaves no partial events after recovery', {
  timeout: 10000,
}, async (t) => {
  const { dbPath, file } = workspace(t);
  const db = openStore(dbPath, { initialize: true });
  db.close();
  const input = file(inputs([event('first'), event('second')]));
  const script = [
    'import { openStore } from "./src/store.mjs";',
    'import { importFile } from "./src/ingest.mjs";',
    'const db = openStore(process.argv[1]);',
    'db.function("pause_test", () => {',
    '  process.stdout.write("transaction-open\\n");',
    '  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);',
    '});',
    'db.exec("CREATE TEMP TRIGGER injected BEFORE INSERT ON main.events WHEN NEW.event_id=' +
      "'second' BEGIN SELECT pause_test(); END;\");",
    'importFile(db, process.argv[2]);',
  ].join('\n');
  const child = spawn(process.execPath, ['--input-type=module', '-e', script, dbPath, input]);
  const exited = once(child, 'exit');
  t.after(() => {
    if (child.exitCode == null && child.signalCode == null) child.kill();
  });
  const ready = await Promise.race([
    once(child.stdout, 'data').then(([data]) => data.toString()),
    exited.then(() => 'child exited'),
  ]);
  assert.match(ready, /transaction-open/);
  child.kill('SIGKILL');
  await exited;
  const recovered = openStore(dbPath);
  try {
    assert.equal(databaseCount(recovered), 0);
    assert.equal(queryImports(recovered).items[0].state, 'in_progress');
    assert.equal(queryOutcomes(recovered, { run: 1 }).items.length, 0);
    assert.equal(health(recovered).unfinishedImports, 1);
    assert.equal(importFile(recovered, input).accepted, 2);
    assert.equal(importFile(recovered, input).duplicate, 2);
    assert.equal(health(recovered).ok, true);
  } finally {
    recovered.close();
  }
});

test('CLI workflow uses the packaged entry point contract and never echoes invalid input', (t) => {
  const { dbPath, file } = workspace(t);
  const data = file(inputs([event('cli-event'), finding(1, { evidence: [{ event_id: 'cli-event' }] })]));
  const cli = (command, ...args) => {
    const result = spawnSync(process.execPath, ['src/cli.mjs', command, '--db', dbPath, ...args], {
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.equal(cli('init').initialized, true);
  assert.equal(cli('import', '--input', data).accepted, 2);
  assert.equal(cli('events', '--agent', agent).items[0].eventId, 'cli-event');
  assert.equal(cli('findings', '--agent', agent, '--finding', 'case-1').items[0].revision, 1);
  assert.equal(
    cli('evidence', '--agent', agent, '--finding', 'case-1').items[0].evidence[0].resolvedEventId,
    'cli-event',
  );
  assert.equal(cli('correlations', '--agent', agent, '--kind', 'process-parent').items.length, 0);
  assert.equal(cli('status').items[0].summary.accepted, 2);
  assert.equal(cli('outcomes', '--run', '1').items[0].status, 'accepted');
  assert.equal(cli('stats', '--agent', agent).findings[0].count, 1);
  assert.equal(cli('health').ok, true);
  const bad = spawnSync(
    process.execPath,
    ['src/cli.mjs', 'events', '--db', dbPath, '--agent', agent, '--limit', 'SYNTHETIC_PAYLOAD\nbad'],
    { encoding: 'utf8' },
  );
  assert.equal(bad.status, 1);
  assert.deepEqual(JSON.parse(bad.stderr), { error: 'invalid_number_option' });
});
