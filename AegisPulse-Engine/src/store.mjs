import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, openSync, readFileSync, readSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { localPath } from './files.mjs';
import { fingerprint, processKey } from './contract.mjs';
import { InputError, requireValue } from './validation.mjs';
import { lifecycleAnchor } from './semantics.mjs';

const applicationId = 1095781456;
const schema = readFileSync(new URL('./schema.sql', import.meta.url), 'utf8');

export const now = () => new Date().toISOString();
export const statuses = ['accepted', 'duplicate', 'rejected', 'conflicting', 'unsupported'];

export function transaction(db, work, mode = 'IMMEDIATE') {
  db.exec(`BEGIN ${mode}`);
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

// Hold a SQLite writer lock across the durable marker and the data transaction.
// The OS releases it if the process exits. Keep the lock file beside the database.
export function withImportWriter(db, work, timeout = 5000) {
  const location = db.location();
  if (location == null) return work();
  const path = localPath(`${location}-import-lock`, { missing: true });
  for (const suffix of ['-journal', '-wal', '-shm']) localPath(path + suffix, { missing: true });
  const lock = new DatabaseSync(path, { timeout, defensive: true });
  try {
    try {
      lock.exec('BEGIN EXCLUSIVE');
    } catch (error) {
      if (error.errcode === 5 || error.errcode === 6) throw new InputError('import_writer_busy');
      throw error;
    }
    return work();
  } finally {
    lock.close();
  }
}

function checkHeader(path) {
  const fd = openSync(path, 'r');
  try {
    const header = Buffer.alloc(100);
    requireValue(
      readSync(fd, header, 0, 100, 0) === 100 &&
        header.subarray(0, 16).toString() === 'SQLite format 3\0' &&
        header.readUInt32BE(68) === applicationId &&
        header.readUInt32BE(60) === 1,
      'invalid_engine_database',
    );
  } finally {
    closeSync(fd);
  }
}

export function openStore(path, { initialize = false, readOnly = false, memory = false } = {}) {
  let location = ':memory:';
  let created = memory;
  if (!memory) {
    location = localPath(path, { missing: initialize });
    if (initialize && !existsSync(location)) {
      closeSync(openSync(location, 'wx', 0o600));
      created = true;
    }
    for (const suffix of ['-journal', '-wal', '-shm']) {
      localPath(location + suffix, { missing: true });
    }
    if (!created) checkHeader(location);
  }
  const db = new DatabaseSync(location, { readOnly, timeout: 5000, defensive: true });
  try {
    db.exec('PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON; PRAGMA cache_size = -16384;');
    if (!readOnly) db.exec('PRAGMA synchronous = EXTRA; PRAGMA temp_store = MEMORY;');
    if (created)
      transaction(db, () => {
        db.exec(schema);
        db.prepare('INSERT INTO engine_config VALUES (1, ?)').run(randomBytes(32));
      });
    requireValue(
      db.prepare('PRAGMA application_id').get().application_id === applicationId &&
        db.prepare('PRAGMA user_version').get().user_version === 1,
      'invalid_engine_database',
    );
    db.prepare('SELECT grouping_key FROM engine_config WHERE id = 1').get();
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function eventIndexes(event) {
  const process = event.process;
  const network = event.network;
  const isCreation = lifecycleAnchor(event, 'create');
  const isTermination = lifecycleAnchor(event, 'terminate');
  const isNetwork = event.eventType === 'network' && Boolean(network);
  const consistentPid = !process?.pid || !network?.pid || process.pid === network.pid;
  const consistentGuid = !process?.guid || !network?.guid || process.guid === network.guid;
  const consistentStart =
    !process?.startedAt || !network?.processStartedAt || process.startedAt === network.processStartedAt;
  const consistent = consistentPid && consistentGuid && consistentStart;
  const pid = consistent ? process?.pid || network?.pid || null : null;
  const processStart = consistent ? (process?.startedAt ?? network?.processStartedAt ?? null) : null;
  const processGuid = consistent ? (process?.guid ?? network?.guid ?? null) : null;
  const parentConsistent =
    (!process?.parentGuid || !event.parent?.guid || process.parentGuid === event.parent.guid) &&
    (!process?.ppid || !event.parent?.pid || process.ppid === event.parent.pid);
  const auth = event.authentication;
  const bucket = auth?.groupKey
    ? new Date(Math.floor(Date.parse(auth.timestamp) / 300000) * 300000).toISOString()
    : null;
  return [
    event.processInstanceId,
    processGuid,
    processKey(pid, processStart),
    parentConsistent ? (process?.parentGuid ?? event.parent?.guid ?? null) : null,
    parentConsistent ? processKey(event.parent?.pid, event.parent?.startedAt) : null,
    pid,
    processStart,
    Number(isCreation),
    Number(isTermination),
    Number(isNetwork),
    auth?.groupKey ?? null,
    bucket,
  ];
}

export function recordWriter(db) {
  const eventId = db.prepare('SELECT fingerprint FROM events WHERE agent=? AND event_id=?');
  const source = db.prepare('SELECT event_id FROM events WHERE agent=? AND source=? AND source_key=?');
  const finding = db.prepare(
    'SELECT fingerprint,body FROM findings WHERE agent=? AND kind=? AND finding_id=? AND revision=?',
  );
  const alias = db.prepare('SELECT seq FROM findings WHERE agent=? AND kind=? AND source_finding_id=?');
  const putEvent = db.prepare(`INSERT INTO events VALUES (NULL,${Array(25).fill('?').join(',')})`);
  const putFinding = db.prepare(`INSERT INTO findings VALUES (NULL,${Array(13).fill('?').join(',')})`);
  const putReference = db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?)');
  const putRule = db.prepare('INSERT INTO finding_rules VALUES (?,?)');

  function findingState(f) {
    const hash = fingerprint(f);
    const stored = finding.get(f.agentId, f.kind, f.findingId, f.revision ?? -1);
    if (stored) {
      if (
        f.kind === 'assessment' &&
        JSON.stringify(JSON.parse(stored.body).evidence) !== JSON.stringify(f.evidence)
      ) {
        throw new InputError('finding_evidence_conflict', 'conflicting');
      }
      if (stored.fingerprint !== hash) throw new InputError('finding_revision_conflict', 'conflicting');
      return null;
    }
    if (f.sourceFindingId && alias.get(f.agentId, f.kind, f.sourceFindingId)) {
      throw new InputError('source_finding_identity_conflict', 'conflicting');
    }
    return hash;
  }

  return (record, importId, ordinal, ingestedAt) => {
    const { event, findings } = record;
    let eventHash;
    if (event) {
      eventHash = fingerprint(record);
      const stored = eventId.get(event.agentId, event.eventId);
      if (stored) {
        if (stored.fingerprint !== eventHash) throw new InputError('event_identity_conflict', 'conflicting');
        return false;
      }
      if (source.get(event.agentId, event.source, event.sourceEventKey)) {
        throw new InputError('source_event_identity_conflict', 'conflicting');
      }
    }

    // Read all identities before writing so a per-record conflict cannot leave a partial record.
    const candidates = findings.map((f) => [f, findingState(f)]).filter(([, hash]) => hash);
    if (event) {
      putEvent.run(
        event.agentId,
        event.eventId,
        event.source,
        event.sourceEventKey,
        event.eventType,
        event.eventTime,
        event.observedAt,
        ingestedAt,
        event.assessment.severity,
        ...eventIndexes(event),
        eventHash,
        JSON.stringify(event),
        importId,
        ordinal,
      );
    }
    for (const [f, hash] of candidates) {
      const { lastInsertRowid } = putFinding.run(
        f.agentId,
        f.kind,
        f.findingId,
        f.revision ?? -1,
        f.sourceFindingId ?? null,
        f.ruleId,
        f.severity,
        f.eventTime,
        ingestedAt,
        hash,
        JSON.stringify(f),
        importId,
        ordinal,
      );
      for (const [position, ref] of f.evidence.entries()) {
        putReference.run(
          lastInsertRowid,
          position,
          ref.eventId ?? null,
          ref.source ?? null,
          ref.sourceEventKey ?? null,
        );
      }
      const rules = new Set([f.ruleId, ...(f.matchedRules ?? []).map((rule) => rule.ruleId)]);
      for (const rule of rules) putRule.run(lastInsertRowid, rule);
    }
    return Boolean(event || candidates.length);
  };
}
