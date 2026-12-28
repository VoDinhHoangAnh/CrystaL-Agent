import { writeFileSync } from 'node:fs';
import { inventoryHash, observationId, productId } from '../src/inventory-contract.mjs';

export const user = 'a'.repeat(64);

export function software(key, version = '1.0', options = {}) {
  const {
    agent = 'agent-a',
    source = 'registry_machine_64',
    name = 'Fixture Editor',
    publisher = 'Fixture Vendor',
    schemaVersion = 2,
  } = options;
  const perUser = source === 'registry_user';
  const context = perUser ? (options.context ?? user) : null;
  const locator = inventoryHash(
    'crystal-registry-locator-v1\0' + agent + '\0' + source + '\0' + (context ?? '') + '\0' + key,
  );
  const slot = inventoryHash(
    'crystal-slot-v1\0' + agent + '\0' + source + '\0' + (context ?? '') + '\0' + locator,
  );
  const normalized = /^\d+(?:\.\d+){1,3}$/.test(version ?? '')
    ? version.split('.').map(Number).join('.')
    : null;
  const row = {
    source,
    user_context: context,
    scope: perUser ? 'current_user' : 'machine',
    registry_view: perUser ? 'shared' : source === 'registry_machine_32' ? '32' : '64',
    locator_id: locator,
    slot_id: slot,
    name,
    publisher,
    raw_version: version,
    normalized_version: normalized,
  };
  return schemaVersion === 1
    ? { ...row, package_id: inventoryHash(['crystal-package-v1', slot, version ?? ''].join('\0')) }
    : { ...row, product_id: productId(row), package_id: observationId(row) };
}

export function snapshot(day, packages = [], options = {}) {
  const {
    agent = 'agent-a',
    states = {},
    context = user,
    serial = day,
    updates = [],
    schemaVersion = 2,
  } = options;
  const sources = ['windows_os', 'registry_machine_32', 'registry_machine_64', 'registry_user', 'appx_msix'];
  const dayString = String(day).padStart(2, '0');
  return {
    schema_version: schemaVersion,
    agent_id: agent,
    snapshot_id: '11111111-1111-4111-8111-' + String(serial).padStart(12, '0'),
    started_at: '2026-01-' + dayString + 'T00:00:00.000000000Z',
    ended_at: '2026-01-' + dayString + 'T00:00:01.000000000Z',
    complete: !Object.values(states).some((status) => status === 'failed' || status === 'partial'),
    sources: sources.map((id) => {
      const status = states[id] ?? (id === 'appx_msix' ? 'unsupported' : 'complete');
      return {
        id,
        user_context: id === 'registry_user' ? context : null,
        status,
        errors: ['partial', 'failed'].includes(status) ? { access_denied: 1 } : {},
      };
    }),
    os: {
      edition: 'Professional',
      display_version: '24H2',
      major: 10,
      minor: 0,
      build: 26100,
      ubr: 1234,
      architecture: 'x64',
    },
    software: packages,
    updates,
  };
}

export function envelope(value) {
  const payload = typeof value === 'string' ? value : JSON.stringify(value);
  return 'CRYSTAL-INVENTORY/1\n' + inventoryHash(payload) + '\n' + payload + '\n';
}

export function r3(day, packages = [], { unresolved = [], updates = [], ...options } = {}) {
  const value = snapshot(day, packages, { ...options, updates, schemaVersion: 3 });
  value.unresolved = unresolved;
  for (const source of value.sources)
    source.enumeration = source.id.startsWith('registry_') ? source.status : null;
  value.sources.push({
    id: 'windows_qfe',
    user_context: null,
    status: 'complete',
    errors: {},
    enumeration: null,
  });
  for (const row of unresolved) {
    const source = value.sources.find(({ id }) => id === row.source);
    source.status = 'partial';
    source.enumeration = 'complete';
    source.errors[row.reason] = (source.errors[row.reason] ?? 0) + 1;
    value.complete = false;
  }
  return value;
}

export function unresolvedSlot(row) {
  const { source, user_context, locator_id, slot_id } = row;
  return { source, user_context, locator_id, slot_id, reason: 'missing_display_name' };
}

export function writeInventory(path, value) {
  writeFileSync(path, envelope(value));
  return path;
}
