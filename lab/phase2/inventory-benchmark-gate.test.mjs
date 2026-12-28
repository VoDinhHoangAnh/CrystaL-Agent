import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { evaluate } from './inventory-benchmark-gate.mjs';

const project = resolve(process.env.PHASE2_CANDIDATE_ENGINE);
const contract = resolve(process.env.PHASE2_PACKAGED_CONTRACT);
const { snapshot, software, writeInventory, envelope, r3, unresolvedSlot } = await import(pathToFileURL(join(project, 'test/inventory-fixtures.mjs')));
const gatePath = fileURLToPath(new URL('./inventory-benchmark-gate.mjs', import.meta.url));
const agent = 'phase2-fixed-fixture';
const viewer = ['registry_machine_32', 'registry_machine_64', 'registry_user'];
const kb = { source: 'registry_machine_64', kb: 'KB1234567', classification: 'security' };
const apps = viewer.map((source) => software('bench', '1.0', { agent, source }));
const hash = (value) => createHash('sha256').update(value).digest('hex');
const make = (day, rows = apps, options = {}) => snapshot(day, rows, { agent, updates: [kb], ...options });

function referenceReport(ref) {
  const registryCount = ref.updates.filter(({ source }) => viewer.includes(source)).length;
  const qfe = ref.updates.filter(({ source }) => source === 'windows_qfe').map(({ kb }) => kb);
  return {
    ...(ref.schema_version === 3 ? { qfe_verdict: 'PASS', independent_qfe: {
      verdict: 'PASS', source_status: 'complete', stable_reference: true, reference_state: 'verified_records',
      expected: qfe, observed: qfe, missing: [], unexpected: [],
    } } : {}),
    verdict: 'PASS', manifest_version: ref.schema_version, coverage: 'supported_sources_only',
    agent_id: ref.agent_id, snapshot_id: ref.snapshot_id, snapshot_sha256: hash(JSON.stringify(ref)),
    os_verdict: 'PASS', kb_verdict: 'PASS', kb_reference: registryCount, kb_observed: registryCount,
    software_views: ref.sources.filter(({ id, status }) => viewer.includes(id) && status === 'complete').map(({ id }) => {
      const count = ref.software.filter(({ source }) => source === id).length;
      return {
        identified_accuracy: 'PASS', enumeration_coverage: 'PASS', identity_resolution: 'PASS',
        stable_enumeration: true, unresolved_expected: 0,
        id, verdict: 'PASS', reference_status: 'complete', source_status: 'complete', reference_issues: 0,
        stable_reference: true, expected: count, observed: count, matched: count, missing_records: [],
        unexpected_records: [], mismatched_fields: {}, kb_missing: [], kb_unexpected: [],
      };
    }),
  };
}

function workspace(t, ref = make(1)) {
  const folder = mkdtempSync(join(tmpdir(), 'inventory-gate-test-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const reference = writeInventory(join(folder, 'reference.inventory'), ref);
  const report = join(folder, 'coverage.json');
  const scan = join(folder, 'sample.inventory');
  const data = referenceReport(ref);
  const writeReport = (body) => {
    const raw = JSON.stringify(body);
    writeFileSync(report, raw);
    return hash(raw);
  };
  const params = { contract, reference, report, reportHash: writeReport(data) };
  return {
    params, scan, data, writeReport,
    valid: (sample, extra) => evaluate({ ...params, ...extra, scan: writeInventory(scan, sample) }),
  };
}

test('new contract and exact corroborated workload pass, with unsupported separate', async (t) => {
  const f = workspace(t);
  assert.equal((await evaluate(f.params)).verdict, 'PASS');
  const row = await f.valid(make(2));
  assert.deepEqual(Object.values(row.gates), Array(6).fill('PASS'));
  assert.equal(row.verdict, 'PASS');
  assert.deepEqual(row.sources.unsupported_sources, ['appx_msix']);
  assert.deepEqual(row.sources.failed_sources, []);
});

test('x86 not-applicable 64-bit view stays separate from unsupported', async (t) => {
  const sample = (day) => {
    const ref = make(day, apps.filter(({ source }) => source !== viewer[1]), {
      states: { registry_machine_64: 'not_applicable' },
      updates: [{ ...kb, source: viewer[0] }],
    });
    ref.os.architecture = 'x86';
    return ref;
  };
  const f = workspace(t, sample(1));
  const row = await f.valid(sample(2));
  assert.equal(row.verdict, 'PASS');
  assert.deepEqual(row.sources.not_applicable_sources, [viewer[1]]);
  assert.deepEqual(row.sources.unsupported_sources, ['appx_msix']);
});

test('partial access-denied scan with software is HOLD and names the source', async (t) => {
  const f = workspace(t);
  const row = await f.valid(make(2, apps, { states: { registry_user: 'partial' } }));
  assert.equal(row.gates.inventory_contract, 'PASS');
  assert.equal(row.gates.inventory_supported_sources, 'HOLD');
  assert.equal(row.verdict, 'HOLD');
  assert.deepEqual(row.sources.partial_sources, [{ id: 'registry_user', errors: { access_denied: 1 } }]);
});

test('failed source with records from other views is FAIL', async (t) => {
  const f = workspace(t);
  const row = await f.valid(make(2, apps.slice(0, 2), { states: { registry_user: 'failed' } }));
  assert.equal(row.verdict, 'FAIL');
  assert.deepEqual(row.sources.failed_sources, [{ id: 'registry_user', errors: { access_denied: 1 } }]);
  assert.deepEqual(row.sources.unsupported_sources, ['appx_msix']);
});

for (const code of ['record_limit', 'time_limit', 'value_limit']) {
  test('resource-limited scan cannot qualify: ' + code, async (t) => {
    const f = workspace(t);
    const sample = make(2, apps, { states: { registry_user: 'partial' } });
    sample.sources.find(({ id }) => id === 'registry_user').errors = { [code]: 1 };
    const row = await f.valid(sample);
    assert.equal(row.gates.inventory_contract, 'PASS');
    assert.equal(row.gates.inventory_resource_coverage, 'FAIL');
    assert.equal(row.gates.inventory_workload, 'HOLD');
    assert.equal(row.verdict, 'FAIL');
    assert.deepEqual(row.sources.resource_limited_sources, [{ id: 'registry_user', errors: { [code]: 1 } }]);
  });
}

test('complete-looking subset with the other views filled fails workload', async (t) => {
  const f = workspace(t);
  const row = await f.valid(make(2, apps.slice(0, 2)));
  assert.equal(row.gates.inventory_supported_sources, 'PASS');
  assert.equal(row.gates.inventory_workload, 'FAIL');
  assert.deepEqual(row.sources.empty_applicable_views, ['registry_user']);
});

test('empty complete-looking export cannot pass', async (t) => {
  const f = workspace(t);
  assert.equal((await f.valid(make(2, [], { updates: [] }))).verdict, 'FAIL');
});

test('equal counts with a different same-slot publisher fail workload', async (t) => {
  const f = workspace(t);
  const row = await f.valid(make(2, [software('bench', '1.0', { agent, source: viewer[0], publisher: 'Different Vendor' }), ...apps.slice(1)]));
  assert.equal(row.gates.inventory_workload, 'FAIL');
  assert.deepEqual(row.mismatched_sections, ['software']);
});

test('changed current-user context fails the approved scope', async (t) => {
  const f = workspace(t);
  const context = 'c'.repeat(64);
  const row = await f.valid(make(2, [apps[0], apps[1], software('bench', '1.0', { agent, source: viewer[2], context })], { context }));
  assert.equal(row.gates.inventory_workload, 'FAIL');
  assert.deepEqual(row.mismatched_sections, ['sources', 'software']);
});

test('OS and KB changes fail even with identical package counts', async (t) => {
  const f = workspace(t);
  const sample = make(2, apps, { updates: [] });
  sample.os.ubr++;
  const row = await f.valid(sample);
  assert.deepEqual(row.mismatched_sections, ['os', 'updates']);
  assert.equal(row.verdict, 'FAIL');
});

test('valid v1 cannot qualify for the approved v2 benchmark', async (t) => {
  const f = workspace(t);
  const rows = viewer.map((source) => software('bench', '1.0', { agent, source, schemaVersion: 1 }));
  const row = await f.valid(make(2, rows, { schemaVersion: 1 }));
  assert.equal(row.gates.inventory_contract, 'FAIL');
});

test('valid export for a different Agent cannot qualify', async (t) => {
  const f = workspace(t);
  const rows = viewer.map((source) => software('bench', '1.0', { agent: 'other', source }));
  assert.equal((await f.valid(make(2, rows, { agent: 'other' }))).verdict, 'FAIL');
});

test('valid checksum cannot bypass contract errors, including invalid identities or completeness', async (t) => {
  const f = workspace(t);
  const mutations = [
    { ...make(2), software: [{ ...apps[0], package_id: 'a'.repeat(64) }] },
    { ...make(2), complete: false },
    { ...make(2), software: [{ ...apps[0], extra_metadata: true }] },
    { ...make(2), ended_at: 'invalid' },
  ];
  for (const sample of mutations) assert.equal((await f.valid(sample)).gates.inventory_contract, 'FAIL');
});

test('bad digest or concurrent export missing is FAIL', async (t) => {
  const f = workspace(t);
  const broken = envelope(make(2)).replace('Fixture Editor', 'Other Editor');
  writeFileSync(f.scan, broken);
  assert.equal((await evaluate({ ...f.params, scan: f.scan })).gates.inventory_contract, 'FAIL');
  assert.equal((await evaluate({ ...f.params, scan: f.scan + '.missing' })).verdict, 'FAIL');
});

test('approval report HOLD and mismatching digest both block otherwise valid scans', async (t) => {
  const f = workspace(t);
  for (const changes of [{ verdict: 'HOLD' }, { snapshot_sha256: '0'.repeat(64) }]) {
    const reportHash = f.writeReport({ ...f.data, ...changes });
    assert.equal((await f.valid(make(2), { reportHash })).gates.inventory_reference, 'HOLD');
  }
});

test('a report saying PASS with omitted, uncorroborated, or partial views remains on HOLD', async (t) => {
  const f = workspace(t);
  const rows = f.data.software_views;
  for (const software_views of [rows.slice(1), [{ ...rows[0], matched: 0 }, ...rows.slice(1)], [{ ...rows[0], reference_status: 'partial' }, ...rows.slice(1)]]) {
    const reportHash = f.writeReport({ ...f.data, software_views });
    assert.equal((await f.valid(make(2), { reportHash })).verdict, 'HOLD');
  }
});

test('a valid but partial reference cannot qualify with a fabricated PASS label', async (t) => {
  const f = workspace(t, make(1, apps, { states: { registry_user: 'partial' } }));
  const row = await f.valid(make(2));
  assert.equal(row.verdict, 'HOLD');
});

test('coverage report replaced after approval fails hash pinning', async (t) => {
  const f = workspace(t);
  f.writeReport({ ...f.data, os_verdict: 'FAIL' });
  assert.equal((await f.valid(make(2))).verdict, 'FAIL');
});

test('CLI returns 0, 1 and 2 for PASS, FAIL and HOLD', (t) => {
  const f = workspace(t);
  for (const [sample, expected, verdict] of [
    [make(2), 0, 'PASS'],
    [make(2, apps.slice(1)), 1, 'FAIL'],
    [make(2, apps, { states: { registry_user: 'partial' } }), 2, 'HOLD'],
  ]) {
    const result = spawnSync(process.execPath, [gatePath, contract, f.params.reference, f.params.report,
      f.params.reportHash, writeInventory(f.scan, sample)], { encoding: 'utf8' });
    assert.equal(result.status, expected, result.stderr);
    assert.equal(JSON.parse(result.stdout).verdict, verdict);
  }
});


test('replayed, stale, or zero-duration scan cannot count as new collection', async (t) => {
  const f = workspace(t);
  const reused = make(2);
  reused.snapshot_id = make(1).snapshot_id;
  const zeroDuration = make(2);
  zeroDuration.ended_at = zeroDuration.started_at;
  const stale = make(1);
  stale.snapshot_id = make(2).snapshot_id;
  for (const sample of [reused, zeroDuration, stale]) {
    const row = await f.valid(sample);
    assert.equal(row.gates.inventory_contract, 'PASS');
    assert.equal(row.gates.inventory_workload, 'PASS');
    assert.equal(row.gates.inventory_fresh_sample, 'FAIL');
    assert.equal(row.verdict, 'FAIL');
  }
});

const qfeKb = { source: 'windows_qfe', kb: 'KB2345678', classification: 'unknown' };
const makeR3 = (day, rows = apps, options = {}) => r3(day, rows, { agent, updates: [kb, qfeKb], ...options });

const scopedPolicy = 'scoped-inventory-v1';
const scopedUnknown = unresolvedSlot(software('scoped-unknown', '1.0', { agent }));
const scopedScan = (day, options = {}) => makeR3(day, apps, {
  updates: [qfeKb], unresolved: [scopedUnknown], ...options,
});

function scopedWorkspace(t, reference = scopedScan(1)) {
  const f = workspace(t, reference);
  const report = {
    ...f.data, verdict: 'HOLD', kb_verdict: 'HOLD', scoped_policy: scopedPolicy,
    software_views: reference.sources.filter(({ id }) => viewer.includes(id)).map((source) => {
      const row = f.data.software_views.find(({ id }) => id === source.id);
      const unresolved = reference.unresolved.filter((item) => item.source === source.id);
      const registryKb = reference.updates.filter((item) => item.source === source.id)
        .map(({ kb, classification }) => kb + '/' + classification);
      return {
        ...row, id: source.id, source_status: source.status, reference_status: source.status,
        source_enumeration: source.enumeration, stable_reference: true, stable_enumeration: true,
        enumeration_coverage: 'PASS', identified_accuracy: 'PASS', reference_issues: unresolved.length,
        expected: 1, observed: 1, matched: 1, missing_records: [], unexpected_records: [], mismatched_fields: {},
        unresolved_expected: unresolved.length, unresolved_matched: unresolved.length,
        unresolved_missing: [], unresolved_unexpected: [], unresolved_mismatched: {},
        kb_matched: registryKb.length, kb_missing: [], kb_unexpected: [],
        supported_kb_reference_state: source.id === 'registry_user' ? 'not_supported_in_view'
          : registryKb.length ? 'verified_records' : 'verified_empty',
        scoped_evidence: {
          registration_count: 1 + unresolved.length + registryKb.length, kb_registrations: registryKb.length,
          registry_kb: registryKb, unresolved: unresolved.map(({ locator_id, reason }) => locator_id + '/' + reason),
        },
      };
    }),
  };
  const run = (body = report) => ({ policy: scopedPolicy, reportHash: f.writeReport(body) });
  return { ...f, report, run };
}

test('Scoped v1 qualifies corroborated unnamed slots and verified-empty machine KB while strict stays HOLD', async (t) => {
  const f = scopedWorkspace(t);
  const selected = f.run();
  assert.equal((await evaluate({ ...f.params, reportHash: selected.reportHash })).verdict, 'HOLD');
  assert.equal((await evaluate({ ...f.params, ...selected })).verdict, 'PASS');
  const sample = scopedScan(2);
  assert.equal(sample.complete, false);
  assert.equal((await f.valid(sample, selected)).verdict, 'PASS');
});

test('Scoped v1 requires exact evidence for every source, including IDs at equal counts', async (t) => {
  const f = scopedWorkspace(t, scopedScan(1, { updates: [kb, qfeKb] }));
  assert.equal((await evaluate({ ...f.params, ...f.run() })).verdict, 'PASS');
  const variants = [
    (report) => { report.scoped_policy = 'future'; },
    (report) => { report.independent_qfe.observed = ['KB9999999']; },
    (report) => { report.software_views[0].stable_enumeration = false; },
    (report) => { report.software_views[0].mismatched_fields = { locator: ['publisher'] }; },
    (report) => { report.software_views[1].scoped_evidence.unresolved = ['a'.repeat(64) + '/missing_display_name']; },
    (report) => { report.software_views[1].scoped_evidence.registry_kb = ['KB9999999/security']; },
    (report) => { report.software_views[1].scoped_evidence.registration_count++; },
    (report) => { report.software_views[1].supported_kb_reference_state = 'incomplete_or_unstable'; },
    (report) => { report.software_views[1].scoped_evidence.unresolved = null; },
  ];
  for (const change of variants) {
    const report = structuredClone(f.report);
    change(report);
    assert.equal((await evaluate({ ...f.params, ...f.run(report) })).verdict, 'HOLD');
  }
});

test('Scoped v1 rejects changed workload, stale samples, unmatched reasons, limits and unexpected errors', async (t) => {
  const f = scopedWorkspace(t);
  const policy = f.run();
  const different = scopedScan(2, { unresolved: [unresolvedSlot(software('other', '1.0', { agent }))] });
  assert.equal((await f.valid(different, policy)).gates.inventory_workload, 'FAIL');
  assert.equal((await f.valid(scopedScan(1), policy)).gates.inventory_fresh_sample, 'FAIL');
  for (const kind of ['metadata_unreadable', 'access_denied', 'time_limit']) {
    const sample = scopedScan(2);
    const source = sample.sources.find(({ id }) => id === scopedUnknown.source);
    if (kind === 'metadata_unreadable') {
      sample.unresolved = [{ ...scopedUnknown, reason: kind }];
      source.errors = { access_denied: 1 };
    } else {
      source.errors[kind] = 1;
      if (kind === 'time_limit') source.enumeration = 'resource_limited';
    }
    assert.equal((await f.valid(sample, policy)).gates.inventory_supported_sources, 'FAIL');
  }
});

test('Scoped v1 CLI is explicit and unknown policies fail closed', (t) => {
  const f = scopedWorkspace(t);
  const approved = f.run();
  const args = [gatePath, contract, f.params.reference, f.params.report, approved.reportHash];
  for (const [options, status] of [[[], 2], [['--policy', scopedPolicy], 0], [['--policy', 'scoped-inventory-v2'], 1]]) {
    const result = spawnSync(process.execPath, [...args, ...options], { encoding: 'utf8' });
    assert.equal(result.status, status, result.stderr);
  }
});

test('R3 accepts exact corroboration but rejects QFE KB replacements at equal counts', async (t) => {
  const f = workspace(t, makeR3(1));
  assert.equal((await f.valid(makeR3(2))).verdict, 'PASS');
  const reportHash = f.writeReport({ ...f.data, independent_qfe: { ...f.data.independent_qfe, observed: ['KB9999999'] } });
  assert.equal((await f.valid(makeR3(2), { reportHash })).verdict, 'HOLD');
  f.writeReport(f.data);
  const changed = makeR3(2, apps, { updates: [kb, { ...qfeKb, kb: 'KB9999999' }] });
  assert.equal((await f.valid(changed)).gates.inventory_workload, 'FAIL');
});

test('R3 fully enumerated unresolved registration still blocks full-completeness eligibility', async (t) => {
  const unknown = unresolvedSlot(software('unresolved', '1.0', { agent }));
  const qualified = workspace(t, makeR3(1));
  const sample = makeR3(2, apps, { unresolved: [unknown] });
  const result = await qualified.valid(sample);
  assert.equal(result.verdict, 'HOLD');
  assert.equal(result.sources.unresolved_count, 1);
  const unqualified = workspace(t, sample);
  assert.equal((await evaluate(unqualified.params)).verdict, 'HOLD');
});

test('R3 QFE-only evidence cannot replace the separately required positive Registry evidence', async (t) => {
  const f = workspace(t, makeR3(1, apps, { updates: [qfeKb] }));
  assert.equal((await evaluate(f.params)).verdict, 'HOLD');
});

test('R3 QFE timeout fails resource eligibility and unsupported stays separate', async (t) => {
  const f = workspace(t, makeR3(1));
  for (const status of ['failed', 'unsupported']) {
    const scan = makeR3(2, apps, { updates: [kb] });
    scan.complete = status === 'unsupported';
    Object.assign(scan.sources.at(-1), { status, errors: status === 'failed' ? { qfe_timeout: 1 } : {} });
    const result = await f.valid(scan);
    assert.equal(result.verdict, status === 'failed' ? 'FAIL' : 'HOLD');
    if (status === 'failed') assert.equal(result.gates.inventory_resource_coverage, 'FAIL');
    else assert.deepEqual(result.sources.unsupported_sources, ['appx_msix', 'windows_qfe']);
  }
});
