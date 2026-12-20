import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { correlations } from '../src/correlation.mjs';
import { importFile } from '../src/ingest.mjs';
import { queryEvents, health } from '../src/query.mjs';
import { openStore } from '../src/store.mjs';
import { auditReceipts, receiptKey } from '../tools/receipt-audit.mjs';
import { auth, event, inputs, epoch, parentGuid } from './fixtures.mjs';

const agent = 'synthetic-A';
function setup(t) {
  const root = mkdtempSync(join(tmpdir(), 'pulse-compat-'));
  const db = openStore(join(root, 'test.sqlite'), { initialize: true });
  t.after(() => {
    db.close();
    rmSync(root, { recursive: true });
  });
  const file = join(root, 'events.log');
  return {
    root,
    db,
    load(records) {
      writeFileSync(file, inputs(records));
      return importFile(db, file);
    },
  };
}
test('P1-03 schema v1/v2 nullable context, snapshot lifecycle and DNS compatibility', (t) => {
  const { db, load } = setup(t);
  for (const schema of [1, 2]) {
    const records = [
      event(`create-${schema}`, {
        schema,
        kind: 'process',
        facts: { process: { pid: 10, action: 'create', process_guid: parentGuid } },
      }),
      event(`snapshot-${schema}`, {
        schema,
        source: 'snapshot.process',
        kind: 'process',
        facts: { snapshot: true, process: { pid: 0, action: 'baseline' } },
      }),
      event(`dns-${schema}`, {
        schema,
        kind: 'network',
        source: 'Microsoft-Windows-Sysmon/Operational',
        facts: {
          process: { pid: 10, action: 'dns_query' },
          network: { pid: 10, protocol: 'dns' },
          dns: { resolved_ips: [] },
          windows: {
            channel: 'Microsoft-Windows-Sysmon/Operational',
            provider: 'Microsoft-Windows-Sysmon',
            event_code: 22,
          },
        },
      }),
      auth(`auth-${schema}`, { schema, authFacts: { target_account: null, source_ip: null } }),
    ];
    assert.equal(load(records).accepted, 4);
  }
  assert.equal(queryEvents(db, { agent, limit: 50 }).items.length, 8);
  assert.equal(health(db).ready, true);
});
test('P1-04 exact UTC equality accepts offsets, late replay and nanosecond window boundary', (t) => {
  const { db, load } = setup(t);
  const record = (id, stamp, authStamp = stamp) =>
    auth(id, { eventTime: stamp, authFacts: { timestamp: authStamp } });
  const before = '2024-02-29T00:04:59.999999999Z';
  const boundary = '2024-02-29T00:05:00.000000000Z';
  assert.equal(
    load([
      record('boundary', boundary),
      record('first', before),
      record('offset', '2024-02-29T02:04:59.999999999+02:00', before),
    ]).accepted,
    3,
  );
  const groups = correlations(db, { agent, kind: 'authentication-group' }).items;
  assert.deepEqual(
    groups.map((g) => g.supportCount),
    [2, 1],
  );
  assert.equal(load([record('discrepancy', epoch, '2024-02-29T00:00:00.123456788Z')]).rejected, 1);
  assert.equal(load([record('first', before)]).duplicate, 1);
});
test('P1-01 legacy index flags cannot enable unsupported creation or stop valid evidence', (t) => {
  const { db, load } = setup(t);
  load([
    event('fake', {
      kind: 'network',
      facts: { network: { pid: 50, protocol: 'tcp', process_guid: parentGuid } },
    }),
    event('target', {
      kind: 'network',
      facts: { network: { pid: 50, protocol: 'tcp', process_guid: parentGuid } },
    }),
  ]);
  db.exec("UPDATE events SET is_creation=1 WHERE event_id='fake'");
  assert.ok(
    correlations(db, { agent, kind: 'process-network' }).items.every((row) => row.state === 'unresolved'),
  );
  load([
    event('real', {
      kind: 'process',
      facts: { process: { pid: 50, process_guid: parentGuid, action: 'create' } },
    }),
  ]);
  db.exec("UPDATE events SET is_termination=1 WHERE event_id='fake'");
  assert.equal(correlations(db, { agent, kind: 'process-network' }).items[1].state, 'supported');
});
test('P1-07 receipt audit distinguishes committed, pending, unverified and absent receipts', (t) => {
  const { root } = setup(t);
  const bundle = join(root, 'offline');
  mkdirSync(bundle);
  const records = [event('committed'), event('pending'), event('unverified')];
  const index = { version: 1, initialized: true, keys: [receiptKey(records[0].dedupe_key)], files: [] };
  writeFileSync(join(bundle, 'index.json'), JSON.stringify(index));
  writeFileSync(join(bundle, 'Sysmon.log'), inputs(records));
  writeFileSync(
    join(bundle, 'append.pending'),
    `${JSON.stringify({
      version: 1,
      key: receiptKey(records[1].dedupe_key),
    })}\n${JSON.stringify(records[1])}\n`,
  );
  const audit = auditReceipts(bundle);
  assert.equal(audit.receiptIndexVerified, true);
  assert.equal(audit.allRecordsAgentCommitted, false);
  assert.equal(audit.categories[0].agentConfirmedCommitted, 1);
  assert.equal(audit.categories[0].pending, 1);
  assert.equal(audit.categories[0].unverified, 1);
  const missing = join(root, 'missing');
  mkdirSync(missing);
  assert.throws(() => auditReceipts(missing), /receipt_index_ambiguous_or_missing/);
});
test('additional ledger detects provenance marked duplicate despite an accepted event', (t) => {
  const { db, load } = setup(t);
  load([event('first')]);
  db.exec(
    'UPDATE outcomes SET status=\'duplicate\'; UPDATE imports SET summary=\'{"total":1,"accepted":0,"duplicate":1,"rejected":0,"conflicting":0,"unsupported":0}\'',
  );
  assert.equal(health(db).ledger, false);
});
