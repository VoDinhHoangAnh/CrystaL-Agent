import { createHash } from 'node:crypto';
import { extname } from 'node:path';
import { readExport, withInput } from './files.mjs';
import {
  boolean,
  canonicalJson,
  integer,
  list,
  object,
  parseJson,
  requireValue,
  time,
} from './validation.mjs';

const MAGIC = Buffer.from('CRYSTAL-INVENTORY/1\n');
const MAX_SOURCE_RECORDS = 2048;
const SHA256 = /^[a-f0-9]{64}$/;
const AGENT = /^[a-zA-Z0-9_.-]{1,128}$/;
const SNAPSHOT = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const KB = /^KB[0-9]{4,10}$/;
const SENSITIVE =
  /[\p{Cc}\p{Cf}\p{Cs}]|(?:password|passwd|pwd|token|secret|api[_-]?key|authorization|credential|license(?:[ _-]?key)?|product[ _-]?key)\s*[=:]|\bbearer\s+|[a-z]:\\|[/\\]{2}|[^\s@]+@[^\s@]+\.[^\s@]+|\bS-\d-\d+(?:-\d+){2,}\b|\b(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}\b/iu;
const sourceIds = ['windows_os', 'registry_machine_32', 'registry_machine_64', 'registry_user', 'appx_msix'];
const qfeSource = 'windows_qfe';
const machineViews = new Map([
  ['registry_machine_32', '32'],
  ['registry_machine_64', '64'],
]);
const errors = [
  'access_denied',
  'missing',
  'value_limit',
  'read_error',
  'invalid_metadata',
  'invalid_locator',
  'os_fields_incomplete',
  'user_identity_unavailable',
  'time_limit',
  'record_limit',
  'source_changed',
  'duplicate_slot',
  'missing_display_name',
];
const qfeErrors = [
  'access_denied',
  'record_limit',
  'invalid_kb_record',
  'qfe_timeout',
  'qfe_query_failed',
  'qfe_worker_failed',
];
const registrySource = (id) => id === 'registry_user' || machineViews.has(id);

function shape(value, keys, code) {
  object(value, code);
  requireValue(
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)),
    code,
  );
}

function pattern(value, regex, code) {
  requireValue(typeof value === 'string' && regex.test(value), code);
  return value;
}

export const inventoryHash = (value) => createHash('sha256').update(value).digest('hex');
export const sourceKey = (id, context) => (context == null ? id : id + ':' + context);
export const inventoryAgent = (value) => pattern(value, AGENT, 'invalid_inventory_agent');
export const inventorySlot = (value) => pattern(value, SHA256, 'invalid_inventory_slot');
export const inventorySnapshotId = (id) => pattern(id, SNAPSHOT, 'invalid_inventory_snapshot');
export const inventoryOrder = (value) =>
  pattern(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z\/[a-f0-9-]{36}$/, 'invalid_inventory_cursor');

function text(value, nullable = false) {
  if (nullable && value === null) return;
  requireValue(
    typeof value === 'string' &&
      value.trim() !== '' &&
      Buffer.byteLength(value) <= 256 &&
      !SENSITIVE.test(value),
    'invalid_inventory_metadata',
  );
}

function normalized(value) {
  if (value === null) return null;
  const parts = value.split('.');
  if (
    parts.length < 2 ||
    parts.length > 4 ||
    parts.some((part) => !/^\d{1,10}$/.test(part) || +part > 4294967295)
  )
    return null;
  return parts.map(Number).join('.');
}

function validateOs(os, source) {
  shape(
    os,
    ['edition', 'display_version', 'major', 'minor', 'build', 'ubr', 'architecture'],
    'invalid_inventory_os',
  );
  text(os.edition, true);
  text(os.display_version, true);
  for (const field of ['major', 'minor', 'build', 'ubr']) {
    if (os[field] !== null) integer(os[field], 0, 4294967295);
  }
  requireValue([null, 'x86', 'x64', 'arm64'].includes(os.architecture), 'invalid_inventory_architecture');
  requireValue(
    source.status !== 'complete' || Object.values(os).every((value) => value !== null),
    'incomplete_inventory_os',
  );
}

function validateSources(input, ids, v3) {
  requireValue(list(input, ids.length).length === ids.length, 'inventory_source_count');
  const sources = new Map();
  for (const source of input) {
    shape(
      source,
      ['id', 'user_context', 'status', 'errors', ...(v3 ? ['enumeration'] : [])],
      'invalid_inventory_source',
    );
    requireValue(ids.includes(source.id) && !sources.has(source.id), 'invalid_inventory_source');
    const status = source.status;
    requireValue(
      ['complete', 'partial', 'failed', 'not_applicable', 'unsupported'].includes(status),
      'invalid_inventory_status',
    );
    if (source.id === 'registry_user') {
      if (source.user_context === null) requireValue(status === 'failed', 'missing_inventory_user_context');
      else pattern(source.user_context, SHA256, 'invalid_inventory_user_context');
    } else requireValue(source.user_context === null, 'unexpected_inventory_user_context');
    requireValue(
      source.id === qfeSource || (status === 'unsupported') === (source.id === 'appx_msix'),
      'invalid_inventory_status',
    );
    requireValue(
      status !== 'not_applicable' || source.id === 'registry_machine_64',
      'invalid_inventory_status',
    );
    const counts = Object.entries(object(source.errors, 'invalid_inventory_errors'));
    requireValue(
      Boolean(counts.length) === ['partial', 'failed'].includes(status),
      'invalid_inventory_errors',
    );
    for (const [error, count] of counts) {
      requireValue((source.id === qfeSource ? qfeErrors : errors).includes(error), 'invalid_inventory_error');
      integer(count, 1, MAX_SOURCE_RECORDS * 8);
    }
    if (v3) validateEnumeration(source);
    sources.set(source.id, source);
  }
  return sources;
}

function validateEnumeration({ id, status, enumeration, errors }) {
  if (!registrySource(id)) {
    requireValue(enumeration === null, 'invalid_inventory_enumeration');
    return;
  }
  const permitted = status === 'partial' ? ['complete', 'partial', 'resource_limited'] : [status];
  requireValue(permitted.includes(enumeration), 'invalid_inventory_enumeration');
  requireValue(
    (enumeration === 'resource_limited') === Boolean(errors.time_limit || errors.record_limit),
    'invalid_inventory_enumeration',
  );
  requireValue(
    enumeration !== 'complete' || !(errors.invalid_locator || errors.duplicate_slot),
    'invalid_inventory_enumeration',
  );
}

export function productId({ name, publisher }) {
  if (publisher === null) return null;
  const label = (value) =>
    value
      .split(' ')
      .filter(Boolean)
      .join(' ')
      .replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return inventoryHash(['crystal-product-v1', label(name), label(publisher)].join('\0'));
}

export function observationId({ slot_id, name, publisher, raw_version }) {
  return inventoryHash(['crystal-package-v2', slot_id, name, publisher ?? '', raw_version ?? ''].join('\0'));
}

function validateSlot(row, agent) {
  pattern(row.locator_id, SHA256, 'invalid_inventory_locator');
  requireValue(
    row.slot_id ===
      inventoryHash(
        ['crystal-slot-v1', agent, row.source, row.user_context ?? '', row.locator_id].join('\0'),
      ),
    'invalid_inventory_slot',
  );
}

function countRecord(counts, id) {
  counts.set(id, integer((counts.get(id) ?? 0) + 1, 1, MAX_SOURCE_RECORDS));
}

function validateSoftware(input, sources, agent, counts, version) {
  const software = new Map();
  for (const row of list(input, 3 * MAX_SOURCE_RECORDS)) {
    shape(
      row,
      [
        'source',
        'user_context',
        'scope',
        'registry_view',
        'locator_id',
        'slot_id',
        'package_id',
        ...(version >= 2 ? ['product_id'] : []),
        'name',
        'publisher',
        'raw_version',
        'normalized_version',
      ],
      'invalid_inventory_software',
    );
    const source = sources.get(row.source);
    const user = row.source === 'registry_user';
    requireValue(user || machineViews.has(row.source), 'invalid_inventory_software_source');
    requireValue(
      ['complete', 'partial'].includes(source.status) &&
        row.user_context === source.user_context &&
        row.scope === (user ? 'current_user' : 'machine') &&
        row.registry_view === (user ? 'shared' : machineViews.get(row.source)),
      'invalid_inventory_software_scope',
    );
    countRecord(counts, row.source);
    validateSlot(row, agent);
    text(row.name);
    text(row.publisher, true);
    text(row.raw_version, true);
    requireValue(
      row.normalized_version === normalized(row.raw_version),
      'invalid_inventory_normalized_version',
    );
    const expectedPackage =
      version >= 2
        ? observationId(row)
        : inventoryHash(['crystal-package-v1', row.slot_id, row.raw_version ?? ''].join('\0'));
    requireValue(row.package_id === expectedPackage, 'invalid_inventory_package_identity');
    if (version >= 2) requireValue(row.product_id === productId(row), 'invalid_inventory_product_identity');
    const previous = software.get(row.slot_id);
    if (previous) {
      requireValue(canonicalJson(previous) === canonicalJson(row), 'conflicting_inventory_slot');
    } else {
      software.set(row.slot_id, row);
    }
  }
  return [...software.values()].sort((a, b) => (a.slot_id < b.slot_id ? -1 : 1));
}

function validateUpdates(input, sources, counts, v3) {
  const updates = new Map();
  for (const row of list(input, (v3 ? 3 : 2) * MAX_SOURCE_RECORDS)) {
    shape(row, ['source', 'kb', 'classification'], 'invalid_inventory_update');
    requireValue(
      (machineViews.has(row.source) || (v3 && row.source === qfeSource)) &&
        ['complete', 'partial'].includes(sources.get(row.source).status),
      'invalid_inventory_update_source',
    );
    pattern(row.kb, KB, 'invalid_inventory_kb');
    requireValue(
      (row.source === qfeSource ? ['unknown'] : ['security', 'other', 'unknown']).includes(
        row.classification,
      ),
      'invalid_inventory_update_classification',
    );
    countRecord(counts, row.source);
    updates.set(row.source + ':' + row.kb + ':' + row.classification, row);
  }
  return [...updates.keys()].sort().map((key) => updates.get(key));
}

function validateUnresolved(input, sources, agent, counts, software) {
  const occupied = new Set(software.map(({ slot_id }) => slot_id));
  const missingNames = new Map();
  const rows = list(input, 3 * MAX_SOURCE_RECORDS);
  for (const row of rows) {
    shape(row, ['source', 'user_context', 'locator_id', 'slot_id', 'reason'], 'invalid_inventory_unresolved');
    const source = sources.get(row.source);
    requireValue(
      registrySource(row.source) && source.status === 'partial' && row.user_context === source.user_context,
      'invalid_inventory_unresolved_source',
    );
    requireValue(
      ['missing_display_name', 'metadata_unreadable', 'registration_changed', 'duplicate_slot'].includes(
        row.reason,
      ),
      'invalid_inventory_unresolved_reason',
    );
    validateSlot(row, agent);
    requireValue(!occupied.has(row.slot_id), 'conflicting_inventory_slot');
    occupied.add(row.slot_id);
    countRecord(counts, row.source);
    if (row.reason === 'missing_display_name')
      missingNames.set(row.source, (missingNames.get(row.source) ?? 0) + 1);
  }
  for (const source of sources.values()) {
    // An unstable duplicate can supersede a missing-name observation at the same slot.
    const missing = missingNames.get(source.id) ?? 0;
    const reported = source.errors.missing_display_name ?? 0;
    requireValue(
      missing <= reported && reported <= missing + (source.errors.duplicate_slot ?? 0),
      'invalid_inventory_unresolved_count',
    );
  }
  return [...rows].sort((a, b) => (a.slot_id < b.slot_id ? -1 : 1));
}

function validate(payload) {
  object(payload, 'invalid_inventory_snapshot');
  const v3 = payload.schema_version === 3;
  shape(
    payload,
    [
      'schema_version',
      'agent_id',
      'snapshot_id',
      'started_at',
      'ended_at',
      'complete',
      'sources',
      'os',
      'software',
      'updates',
      ...(v3 ? ['unresolved'] : []),
    ],
    'invalid_inventory_snapshot',
  );
  requireValue([1, 2, 3].includes(payload.schema_version), 'unsupported_inventory_schema_version');
  const startedAt = time(payload.started_at);
  const endedAt = time(payload.ended_at);
  requireValue(startedAt <= endedAt, 'invalid_inventory_collection_time');
  inventoryAgent(payload.agent_id);
  inventorySnapshotId(payload.snapshot_id);
  const ids = v3 ? [...sourceIds, qfeSource] : sourceIds;
  const sources = validateSources(payload.sources, ids, v3);
  validateOs(payload.os, sources.get('windows_os'));
  requireValue(
    (payload.os.architecture === 'x86') === (sources.get('registry_machine_64').status === 'not_applicable'),
    'invalid_inventory_view_coverage',
  );
  requireValue(
    boolean(payload.complete) ===
      [...sources.values()].every((source) => !['partial', 'failed'].includes(source.status)),
    'invalid_inventory_completeness',
  );
  const counts = new Map();
  const software = validateSoftware(
    payload.software,
    sources,
    payload.agent_id,
    counts,
    payload.schema_version,
  );
  return {
    ...payload,
    started_at: startedAt,
    ended_at: endedAt,
    sources: ids.map((id) => sources.get(id)),
    software,
    updates: validateUpdates(payload.updates, sources, counts, v3),
    ...(v3
      ? { unresolved: validateUnresolved(payload.unresolved, sources, payload.agent_id, counts, software) }
      : {}),
  };
}

export function readInventory(path) {
  requireValue(extname(path) === '.inventory', 'inventory_export_not_committed');
  return withInput(path, (fd, size) => {
    const raw = readExport(fd, size);
    const hashStart = MAGIC.length;
    const hashEnd = hashStart + 64;
    requireValue(
      size > hashEnd + 2 &&
        raw.subarray(0, hashStart).equals(MAGIC) &&
        raw[hashEnd] === 10 &&
        raw.at(-1) === 10,
      'invalid_inventory_envelope',
    );
    const payload = raw.subarray(hashEnd + 1, -1);
    const digest = inventoryHash(payload);
    requireValue(raw.subarray(hashStart, hashEnd).equals(Buffer.from(digest)), 'invalid_inventory_integrity');
    const snapshot = validate(parseJson(payload));
    return { snapshot, digest, fingerprint: inventoryHash(canonicalJson(snapshot)) };
  });
}
