import { createHash } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { scopedCorroboration, scopedInventoryV1, scopedSources } from './scoped-inventory-acceptance.mjs';

const views = new Set(['registry_machine_32', 'registry_machine_64', 'registry_user']);
const limits = new Set(['record_limit', 'time_limit', 'value_limit', 'qfe_timeout']);
const labAgent = 'phase2-fixed-fixture';
const codes = { PASS: 0, FAIL: 1, HOLD: 2 };

function outcome(gates, details = {}) {
  const states = Object.values(gates);
  return {
    verdict: states.includes('FAIL') ? 'FAIL' : states.every((state) => state === 'PASS') ? 'PASS' : 'HOLD',
    gates,
    ...details,
  };
}

function coverage(snapshot) {
  const partial_sources = snapshot.sources.filter((source) => source.status === 'partial');
  const failed_sources = snapshot.sources.filter((source) => source.status === 'failed');
  const unsupported_sources = snapshot.sources.filter((source) => source.status === 'unsupported').map(({ id }) => id);
  const not_applicable_sources = snapshot.sources.filter((source) => source.status === 'not_applicable').map(({ id }) => id);
  const resource_limited_sources = [...partial_sources, ...failed_sources]
    .filter((source) => Object.keys(source.errors).some((code) => limits.has(code)))
    .map(({ id, errors }) => ({ id, errors: Object.fromEntries(Object.entries(errors).filter(([code]) => limits.has(code))) }));
  const qfeUnavailable = snapshot.schema_version >= 3 && unsupported_sources.includes('windows_qfe');
  const scopedDiagnostics = (sources) => sources.map(({ id, errors }) => ({ id, errors }));
  const counts = Object.fromEntries(
    snapshot.sources.filter(({ id }) => views.has(id)).map(({ id }) => [
      id, snapshot.software.filter(({ source }) => source === id).length,
    ]),
  );
  const empty = snapshot.sources
    .filter(({ id, status }) => views.has(id) && status === 'complete' && !counts[id])
    .map(({ id }) => id);
  return {
    status: failed_sources.length || resource_limited_sources.length ? 'FAIL'
      : partial_sources.length || !snapshot.complete || qfeUnavailable ? 'HOLD' : 'PASS',
    partial_sources: scopedDiagnostics(partial_sources),
    failed_sources: scopedDiagnostics(failed_sources),
    unsupported_sources,
    not_applicable_sources,
    resource_limited_sources,
    empty_applicable_views: empty,
    software_by_view: counts,
    update_count: snapshot.updates.length,
    unresolved_count: snapshot.unresolved?.length ?? 0,
  };
}

function isCorroborated(reference, report, digest) {
  const { snapshot_id, agent_id, sources, software, updates } = reference;
  const expected = sources.filter(({ id, status }) => views.has(id) && status === 'complete');
  const registryUpdates = updates.filter(({ source }) => views.has(source));
  const qfe = updates.filter(({ source }) => source === 'windows_qfe').map(({ kb }) => kb).sort();
  const r3 = reference.schema_version === 3;
  const exact = (set) => Array.isArray(set) && JSON.stringify([...set].sort()) === JSON.stringify(qfe);
  const corroboratedQfe = !r3 || (qfe.length > 0 && report?.qfe_verdict === 'PASS'
    && report.independent_qfe?.verdict === 'PASS' && report.independent_qfe.source_status === 'complete'
    && report.independent_qfe.stable_reference === true && report.independent_qfe.reference_state === 'verified_records'
    && exact(report.independent_qfe.expected) && exact(report.independent_qfe.observed)
    && Array.isArray(report.independent_qfe.missing) && report.independent_qfe.missing.length === 0
    && Array.isArray(report.independent_qfe.unexpected) && report.independent_qfe.unexpected.length === 0);
  return report?.manifest_version === reference.schema_version && report.verdict === 'PASS' && corroboratedQfe
    && report.coverage === 'supported_sources_only'
    && report.snapshot_sha256 === digest && report.snapshot_id === snapshot_id && report.agent_id === agent_id
    && report.os_verdict === 'PASS' && report.kb_verdict === 'PASS'
    && registryUpdates.length > 0 && report.kb_reference === registryUpdates.length && report.kb_observed === registryUpdates.length
    && Array.isArray(report.software_views) && report.software_views.length === expected.length
    && expected.every(({ id }) => {
      const matches = report.software_views.filter((row) => row?.id === id);
      if (matches.length !== 1) return false;
      const [row] = matches;
      const count = software.filter(({ source }) => source === id).length;
      const fullEnumeration = !r3 || (row.enumeration_coverage === 'PASS' && row.identity_resolution === 'PASS'
        && row.identified_accuracy === 'PASS' && row.stable_enumeration === true && row.unresolved_expected === 0);
      return fullEnumeration && count > 0 && row.verdict === 'PASS' && row.source_status === 'complete'
        && row.reference_status === 'complete' && row.reference_issues === 0 && row.stable_reference === true
        && row.expected === count && row.observed === count && row.matched === count
        && Array.isArray(row.missing_records) && row.missing_records.length === 0
        && Array.isArray(row.unexpected_records) && row.unexpected_records.length === 0
        && row.mismatched_fields !== null && typeof row.mismatched_fields === 'object'
        && Object.keys(row.mismatched_fields).length === 0
        && Array.isArray(row.kb_missing) && row.kb_missing.length === 0
        && Array.isArray(row.kb_unexpected) && row.kb_unexpected.length === 0;
    });
}

const hash = (data) => createHash('sha256').update(data).digest('hex');

function readReport(path, sha256, parseJson) {
  const fd = openSync(path, 'r');
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.size > 16 * 1024 * 1024) throw new Error('coverage_report_size');
    // The approved report and benchmarks live under a protected, stable lab directory.
    const bytes = readFileSync(fd);
    if (bytes.length !== before.size || hash(bytes) !== sha256) throw new Error('coverage_report_hash');
    return parseJson(bytes);
  } finally {
    closeSync(fd);
  }
}

function workloadFields(reference, scan, canonicalJson) {
  const fields = ['schema_version', 'sources', 'os', 'software', 'updates'];
  if (reference.schema_version === 3 && scan.schema_version === 3) fields.push('unresolved');
  return fields.filter(
    (field) => canonicalJson(reference[field]) !== canonicalJson(scan[field]),
  );
}

export async function evaluate({ contract, reference, report, reportHash, scan, policy = 'strict' }) {
  if (policy !== 'strict' && policy !== scopedInventoryV1) {
    return outcome({ inventory_reference: 'FAIL' }, { reason: 'unknown_inventory_policy' });
  }
  const scoped = policy === scopedInventoryV1;
  let readInventory;
  let canonicalJson;
  let parseJson;
  try {
    ({ readInventory } = await import(pathToFileURL(resolve(contract))));
    ({ canonicalJson, parseJson } = await import(pathToFileURL(join(dirname(resolve(contract)), 'validation.mjs'))));
    if (typeof readInventory !== 'function' || typeof canonicalJson !== 'function' || typeof parseJson !== 'function') throw new Error('validator');
  } catch {
    return outcome({ inventory_contract: 'FAIL', inventory_reference: 'HOLD' }, { reason: 'candidate_validator_unavailable' });
  }

  let approved;
  let reviewed;
  try {
    approved = readInventory(reference);
    reviewed = readReport(report, reportHash, parseJson);
  } catch {
    return outcome({ inventory_reference: 'FAIL' }, { reason: 'invalid_reference_artifact' });
  }
  const referenceDiagnostics = coverage(approved.snapshot);
  const corroborated = scoped
    ? scopedCorroboration(approved.snapshot, reviewed, approved.digest)
    : referenceDiagnostics.status === 'PASS' && isCorroborated(approved.snapshot, reviewed, approved.digest);
  if (![2, 3].includes(approved.snapshot.schema_version) || approved.snapshot.agent_id !== labAgent
    || !corroborated) {
    return outcome({ inventory_reference: 'HOLD' }, { policy, reason: 'reference_not_corroborated', reference: referenceDiagnostics });
  }
  if (!scan) return outcome({ inventory_reference: 'PASS' }, { policy, reference_sha256: approved.digest, reference: referenceDiagnostics });

  let result;
  try {
    result = readInventory(scan);
  } catch {
    return outcome({
      inventory_reference: 'PASS', inventory_contract: 'FAIL',
      inventory_supported_sources: 'HOLD', inventory_resource_coverage: 'HOLD', inventory_workload: 'HOLD', inventory_fresh_sample: 'HOLD',
    }, { reason: 'invalid_scan_contract' });
  }
  const { snapshot, digest } = result;
  const diagnostics = coverage(snapshot);
  const fresh = snapshot.snapshot_id !== approved.snapshot.snapshot_id
    && snapshot.started_at > approved.snapshot.ended_at && snapshot.ended_at > snapshot.started_at;
  const mismatched_sections = workloadFields(approved.snapshot, snapshot, canonicalJson);
  const contractGate = snapshot.schema_version === approved.snapshot.schema_version && snapshot.agent_id === labAgent ? 'PASS' : 'FAIL';
  const sourceGate = scoped ? (scopedSources(snapshot) ? 'PASS' : 'FAIL') : diagnostics.status;
  const workloadGate = contractGate !== 'PASS' ? 'FAIL'
    : sourceGate !== 'PASS' ? 'HOLD'
    : mismatched_sections.length || diagnostics.empty_applicable_views.length ? 'FAIL' : 'PASS';
  return outcome({
    inventory_reference: 'PASS',
    inventory_contract: contractGate,
    inventory_supported_sources: sourceGate,
    inventory_resource_coverage: diagnostics.resource_limited_sources.length ? 'FAIL' : 'PASS',
    inventory_workload: workloadGate,
    inventory_fresh_sample: fresh ? 'PASS' : 'FAIL',
  }, {
    policy, snapshot_id: snapshot.snapshot_id, snapshot_sha256: digest,
    started_at: snapshot.started_at, ended_at: snapshot.ended_at,
    reference_sha256: approved.digest, sources: diagnostics, mismatched_sections,
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const [contract, reference, report, reportHash, ...options] = process.argv.slice(2);
  const scan = options[0] && options[0] !== '--policy' ? options.shift() : undefined;
  const policy = options.length === 0 ? 'strict'
    : options.length === 2 && options[0] === '--policy' ? options[1] : '';
  const result = await evaluate({ contract, reference, report, reportHash, scan, policy });
  console.log(JSON.stringify(result));
  process.exitCode = codes[result.verdict];
}
