export const scopedInventoryV1 = 'scoped-inventory-v1';

const registry = new Set(['registry_machine_32', 'registry_machine_64', 'registry_user']);
const approvedReason = 'missing_display_name';
const empty = (value) => Array.isArray(value) && value.length === 0;
const emptyObject = (value) => value && typeof value === 'object' && !Array.isArray(value) && !Object.keys(value).length;

function exact(actual, expected) {
  return Array.isArray(actual) && actual.length === expected.length &&
    new Set(actual).size === actual.length && expected.every((value) => actual.includes(value));
}

export function scopedSources(snapshot) {
  if (snapshot.schema_version !== 3 || snapshot.unresolved.some(({ reason }) => reason !== approvedReason)) return false;
  return snapshot.sources.every((source) => {
    if (!registry.has(source.id)) return source.status === (source.id === 'appx_msix' ? 'unsupported' : 'complete');
    const count = snapshot.unresolved.filter(({ source: id }) => id === source.id).length;
    if (source.status === 'not_applicable') return source.enumeration === 'not_applicable' && count === 0;
    return source.enumeration === 'complete' && (count === 0
      ? source.status === 'complete'
      : source.status === 'partial' && Object.keys(source.errors).length === 1 && source.errors[approvedReason] === count);
  });
}

function corroboratesView(snapshot, source, row) {
  const identified = snapshot.software.filter((item) => item.source === source.id).length;
  const unresolved = snapshot.unresolved.filter((item) => item.source === source.id);
  const kb = snapshot.updates.filter((item) => item.source === source.id).map((item) => item.kb + '/' + item.classification);
  const evidence = row?.scoped_evidence;
  if (!evidence || row.stable_reference !== true || row.stable_enumeration !== true ||
    row.enumeration_coverage !== 'PASS' || row.identified_accuracy !== 'PASS' ||
    row.source_enumeration !== 'complete' || row.source_status !== source.status ||
    row.reference_status !== source.status || row.reference_issues !== unresolved.length ||
    !identified || row.expected !== identified || row.observed !== identified || row.matched !== identified ||
    !empty(row.missing_records) || !empty(row.unexpected_records) || !emptyObject(row.mismatched_fields) ||
    row.unresolved_expected !== unresolved.length || row.unresolved_matched !== unresolved.length ||
    !empty(row.unresolved_missing) || !empty(row.unresolved_unexpected) || !emptyObject(row.unresolved_mismatched) ||
    !empty(row.kb_missing) || !empty(row.kb_unexpected) || row.kb_matched !== kb.length) return false;

  // A positive legacy Registry KB row has no locator in wire v3. Require the
  // independent count to account for every registration and the exact KB identity/classification set.
  if (!Number.isSafeInteger(evidence.kb_registrations) || evidence.kb_registrations < kb.length ||
    (kb.length === 0 && evidence.kb_registrations !== 0) ||
    evidence.registration_count !== identified + unresolved.length + evidence.kb_registrations ||
    evidence.registration_count > 2048) return false;
  const expectedUnresolved = unresolved.map((item) => item.locator_id + '/' + item.reason);
  if (!exact(evidence.unresolved, expectedUnresolved)) return false;
  const kbState = source.id === 'registry_user' ? 'not_supported_in_view' : kb.length ? 'verified_records' : 'verified_empty';
  return row.supported_kb_reference_state === kbState && exact(evidence.registry_kb, kb);
}

export function scopedCorroboration(snapshot, report, digest) {
  if (!scopedSources(snapshot) || snapshot.ended_at <= snapshot.started_at ||
    report?.scoped_policy !== scopedInventoryV1 || report.manifest_version !== 3 ||
    report.coverage !== 'supported_sources_only' || report.snapshot_sha256 !== digest ||
    report.snapshot_id !== snapshot.snapshot_id || report.agent_id !== snapshot.agent_id ||
    report.os_verdict !== 'PASS' || report.qfe_verdict !== 'PASS' ||
    !Array.isArray(report.software_views)) return false;
  const qfeIds = snapshot.updates.filter(({ source }) => source === 'windows_qfe').map(({ kb }) => kb);
  const qfe = report.independent_qfe;
  if (!qfeIds.length || qfe?.verdict !== 'PASS' || qfe.source_status !== 'complete' ||
    qfe.stable_reference !== true || qfe.reference_state !== 'verified_records' ||
    !exact(qfe.expected, qfeIds) || !exact(qfe.observed, qfeIds) || !empty(qfe.missing) || !empty(qfe.unexpected)) return false;

  const views = snapshot.sources.filter((source) => registry.has(source.id) && source.status !== 'not_applicable');
  return report.software_views.length === views.length && views.every((source) => {
    const matching = report.software_views.filter((view) => view?.id === source.id);
    return matching.length === 1 && corroboratesView(snapshot, source, matching[0]);
  });
}
