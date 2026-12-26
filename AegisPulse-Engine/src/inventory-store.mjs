import { closeSync, existsSync, openSync, readFileSync, readSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { localPath } from './files.mjs';
import { sourceKey } from './inventory-contract.mjs';
import { transaction } from './store.mjs';
import { InputError, requireValue } from './validation.mjs';

const applicationId = 1128877654;
export const inventoryDatabaseVersion = 2;
const schema = readFileSync(new URL('./inventory-schema.sql', import.meta.url), 'utf8');
const migration2 = readFileSync(new URL('./inventory-migration-2.sql', import.meta.url), 'utf8');
const maximumSnapshots = 2048;
const maximumObservations = 200_000;

function verifyHeader(path, initialize) {
  const fd = openSync(path, 'r');
  try {
    const header = Buffer.alloc(100);
    const size = readSync(fd, header, 0, header.length, 0);
    if (size === 0 && initialize) return;
    requireValue(
      size === header.length &&
        header.subarray(0, 16).toString() === 'SQLite format 3\0' &&
        header.readUInt32BE(68) === applicationId &&
        [1, inventoryDatabaseVersion].includes(header.readUInt32BE(60)),
      'invalid_inventory_database',
    );
  } finally {
    closeSync(fd);
  }
}

export function openInventory(path, { initialize = false, readOnly = false } = {}) {
  const location = localPath(path, { missing: initialize });
  if (initialize && !existsSync(location)) {
    try {
      closeSync(openSync(location, 'wx', 0o600));
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  for (const suffix of ['-journal', '-wal', '-shm']) localPath(location + suffix, { missing: true });
  verifyHeader(location, initialize);
  const db = new DatabaseSync(location, { readOnly, timeout: 5000, defensive: true });
  try {
    db.exec('PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON; PRAGMA cache_size = -16384;');
    if (!readOnly) {
      db.exec('PRAGMA synchronous = EXTRA; PRAGMA temp_store = FILE;');
    }
    const appId = () => db.prepare('PRAGMA application_id').get().application_id;
    const version = () => db.prepare('PRAGMA user_version').get().user_version;
    const verifyTables = () => {
      requireValue(
        appId() === applicationId && [1, inventoryDatabaseVersion].includes(version()),
        'invalid_inventory_database',
      );
      db.prepare('SELECT snapshot_id FROM inventory_snapshots LIMIT 0').all();
      db.prepare('SELECT status FROM inventory_sources LIMIT 0').all();
      db.prepare('SELECT slot FROM inventory_software LIMIT 0').all();
      db.prepare('SELECT evidence_key FROM inventory_updates LIMIT 0').all();
      if (version() === inventoryDatabaseVersion)
        db.prepare('SELECT slot FROM inventory_unresolved LIMIT 0').all();
    };
    if (!readOnly && version() !== inventoryDatabaseVersion) {
      transaction(db, () => {
        if (initialize && appId() === 0 && version() === 0) {
          requireValue(
            !db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get(),
            'invalid_inventory_database',
          );
          db.exec(schema);
        }
        verifyTables();
        if (version() === 1) db.exec(migration2);
        verifyTables();
      });
    } else verifyTables();
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function importInventory(db, { snapshot, digest, fingerprint }) {
  const { agent_id: agent, snapshot_id: id, software, updates, unresolved = [], ...header } = snapshot;
  return transaction(db, () => {
    const existing = db
      .prepare(
        'SELECT fingerprint, payload_digest FROM inventory_snapshots WHERE agent = ? AND snapshot_id = ?',
      )
      .get(agent, id);
    if (existing) {
      if (existing.fingerprint !== fingerprint)
        throw new InputError('inventory_snapshot_conflict', 'conflicting');
      return { status: 'duplicate', agent_id: agent, snapshot_id: id, digest: existing.payload_digest };
    }
    const count = (table) =>
      db.prepare('SELECT count(*) AS total FROM ' + table + ' WHERE agent = ?').get(agent).total;
    requireValue(count('inventory_snapshots') < maximumSnapshots, 'inventory_agent_snapshot_limit');
    requireValue(
      count('inventory_software') +
        count('inventory_updates') +
        count('inventory_unresolved') +
        software.length +
        updates.length +
        unresolved.length <=
        maximumObservations,
      'inventory_agent_observation_limit',
    );
    const orderedAt = header.ended_at + '/' + id;
    const metadata = {
      ...header,
      agent_id: agent,
      snapshot_id: id,
      digest,
      software_count: software.length,
      update_count: updates.length,
      ...(header.schema_version >= 3 ? { unresolved_count: unresolved.length } : {}),
    };
    db.prepare('INSERT INTO inventory_snapshots VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      agent,
      orderedAt,
      id,
      header.started_at,
      digest,
      fingerprint,
      JSON.stringify(metadata),
    );
    const writeSource = db.prepare('INSERT INTO inventory_sources VALUES (?, ?, ?, ?)');
    const writeSoftware = db.prepare('INSERT INTO inventory_software VALUES (?, ?, ?, ?, ?)');
    const writeUpdate = db.prepare('INSERT INTO inventory_updates VALUES (?, ?, ?, ?, ?)');
    const writeUnresolved = db.prepare('INSERT INTO inventory_unresolved VALUES (?, ?, ?, ?, ?)');
    for (const source of header.sources) {
      writeSource.run(agent, orderedAt, sourceKey(source.id, source.user_context), source.status);
    }
    for (const row of software) {
      writeSoftware.run(
        agent,
        orderedAt,
        row.slot_id,
        sourceKey(row.source, row.user_context),
        JSON.stringify(row),
      );
    }
    for (const row of updates) {
      writeUpdate.run(
        agent,
        orderedAt,
        row.source + ':' + row.kb + ':' + row.classification,
        row.source,
        JSON.stringify(row),
      );
    }
    for (const row of unresolved) {
      writeUnresolved.run(
        agent,
        orderedAt,
        row.slot_id,
        sourceKey(row.source, row.user_context),
        JSON.stringify(row),
      );
    }
    return { status: 'accepted', agent_id: agent, snapshot_id: id, digest, complete: header.complete };
  });
}
