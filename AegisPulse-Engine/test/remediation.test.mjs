import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { correlations } from '../src/correlation.mjs';
import { importFile } from '../src/ingest.mjs';
import { queryEvidence, queryFindings, health } from '../src/query.mjs';
import { openStore } from '../src/store.mjs';
import { auth, event, finding, inputs, parentGuid, epoch } from './fixtures.mjs';

const agent = 'synthetic-A';
const later = '2024-02-29T00:01:00.123456789Z';
const sysmon = 'Microsoft-Windows-Sysmon/Operational';
function setup(t) {
  const root = mkdtempSync(join(tmpdir(), 'pulse-remediation-'));
  const db = openStore(null, { memory: true });
  t.after(() => {
    db.close();
    rmSync(root, { recursive: true });
  });
  let count = 0;
  return {
    db,
    load(records, format = 'jsonl') {
      const path = join(root, `input-${++count}.jsonl`);
      writeFileSync(path, format === 'jsonl' ? inputs(records) : JSON.stringify(records));
      return importFile(db, path, format);
    },
  };
}
function create(id, action = 'create') {
  return event(id, {
    source: sysmon,
    kind: 'process',
    facts: {
      windows: {
        channel: sysmon,
        provider: 'Microsoft-Windows-Sysmon',
        event_code: action === 'create' ? 1 : 5,
        record_id: 1,
      },
      process: { pid: 50, action, process_guid: parentGuid },
    },
  });
}
function flow(id, extra = {}) {
  return event(id, {
    kind: 'network',
    category: 'Network',
    eventTime: later,
    facts: { network: { pid: 50, protocol: 'tcp', process_guid: parentGuid }, ...extra },
  });
}
test('P1-01 invalid creation and termination evidence never becomes an anchor', (t) => {
  const { db, load } = setup(t);
  load([flow('fake', { process: { pid: 50, action: 'create', process_guid: parentGuid } }), flow('target')]);
  const read = () => correlations(db, { agent, kind: 'process-network' }).items;
  assert.ok(read().every((row) => row.state === 'unresolved'));
  load([create('legitimate')]);
  assert.equal(read().find((row) => row.subjectEventId === 'target').state, 'supported');
  load([flow('fake-stop', { process: { pid: 50, action: 'terminate', process_guid: parentGuid } })]);
  assert.equal(read().find((row) => row.subjectEventId === 'target').state, 'supported');
  load([create('real-stop', 'terminate')]);
  assert.equal(read().find((row) => row.subjectEventId === 'target').state, 'unresolved');
});
test('P1-02 implicit evidence cannot disappear when a finding identity is reused', (t) => {
  const { db, load } = setup(t);
  const f = {
    finding_id: 'same-finding',
    rule_id: 'rule',
    severity: 'medium',
    points: 20,
    event_ids: ['explicit'],
  };
  assert.equal(load([event('a', { findings: [f] })]).accepted, 1);
  assert.equal(load([event('a', { findings: [f] })]).duplicate, 1);
  assert.equal(load([event('b', { findings: [f] })]).conflicting, 1);
  load([event('explicit')]);
  const refs = queryEvidence(db, { agent, finding: 'same-finding' }).items[0].evidence;
  assert.deepEqual(
    refs.map((r) => r.eventId),
    ['a', 'explicit'],
  );
  assert.equal(refs[1].resolvedEventId, 'explicit');
});
test('P1-03 schema-aware negative validation', (t) => {
  const { load } = setup(t);
  const cases = [
    event('bad-action', { kind: 'process', facts: { process: { pid: 1, action: 'run-anything' } } }),
    event('bad-severity', { severity: 'root-admin' }),
    event('no-identity', { kind: 'process', facts: { process: { action: 'create' } } }),
    event('wrong-category', {
      kind: 'network',
      facts: { network: { protocol: 'tcp', pid: 1 } },
      category: 'Auth',
    }),
    flow('identity-conflict', { process: { pid: 51, action: 'network', process_guid: parentGuid } }),
  ];
  assert.equal(load(cases).rejected, cases.length);
});
test('P1-04 authentication timestamp discrepancy rejected and historical boundary preserved', (t) => {
  const { db, load } = setup(t);
  assert.equal(load([auth('a'), auth('bad', { eventTime: '2024-03-01T00:00:00Z' })]).rejected, 1);
  assert.equal(correlations(db, { agent, kind: 'authentication-group' }).items.length, 1);
  load([auth('late')]);
  assert.equal(correlations(db, { agent, kind: 'authentication-group' }).items[0].state, 'supported');
});
test('P1-05 finding and evidence selectors share latest, history and exact revision', (t) => {
  const { db, load } = setup(t);
  const mark = (rev) => ({
    mark_id: `mark-${rev}`,
    dedupe_key: `suspicious:root:rev${rev}`,
    agent_id: agent,
    root_process_instance_id: 'root',
    process: { pid: 50, process_instance_id: 'root' },
    event_time: epoch,
    detected_at: epoch,
    status: 'SUSPICIOUS',
    severity: 'medium',
    rule_id: 'rule',
    suspicious_behavior_score: 5,
    evidence_refs: [{ event_id: `e${rev}` }],
  });
  load([mark(2), mark(1)]);
  const select = { agent, finding: 'mark-1' };
  assert.deepEqual(
    queryEvidence(db, select).items.map((r) => r.finding.revision),
    [2],
  );
  assert.deepEqual(
    queryEvidence(db, { ...select, history: true }).items.map((r) => r.finding.revision),
    [2, 1],
  );
  assert.deepEqual(
    queryFindings(db, { ...select, revision: 1 }).items.map((r) => r.revision),
    [1],
  );
  assert.deepEqual(
    queryEvidence(db, { ...select, revision: 1 }).items.map((r) => r.finding.revision),
    [1],
  );
});
function exported(count) {
  return {
    retained_events: 1,
    truncated: false,
    findings: Array.from({ length: count }, (_, i) => ({
      finding_id: `auth-${i}`,
      rule_id: 'auth_repeated_failures',
      severity: 'medium',
      points: 25,
      first_event: epoch,
      last_event: epoch,
      failure_count: 1,
      distinct_accounts: 1,
      logon_class: 'network',
      supporting_events_truncated: false,
      event_ids: [JSON.stringify([agent, sysmon, 'key'])],
    })),
  };
}
test('P1-06 bounded export supports 256, 257 and documented 4096 findings', (t) => {
  const { load } = setup(t);
  for (const count of [256, 257, 4096]) {
    const result = load(exported(count), 'auth-export');
    assert.equal(result.total, count);
    assert.equal(result.accepted + result.duplicate, count);
  }
  const beyond = load(exported(4097), 'auth-export');
  assert.equal(beyond.rejected, 1);
  assert.equal(beyond.accepted, 0);
});
test('additional sensitive identifiers and arbitrary metadata rejected', (t) => {
  const { load } = setup(t);
  assert.equal(
    load([event('token=synthetic-secret'), finding(1, { severity: 'password=synthetic-secret' })]).rejected,
    2,
  );
});
test('additional unfinished imports expose degraded readiness', (t) => {
  const { db } = setup(t);
  db.prepare("INSERT INTO imports(format,started_at,state) VALUES ('jsonl',?,'in_progress')").run(epoch);
  assert.equal(health(db).ready, false);
  assert.equal(health(db).unfinishedImports, 1);
});
