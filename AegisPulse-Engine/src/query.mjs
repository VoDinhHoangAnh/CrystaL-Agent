import { hasRecoveryLedger } from './recovery.mjs';
import { guid, integer, requireValue, time, token } from './validation.mjs';

function pageOptions({ agent, after = 0, limit = 50 }) {
  return { agent: token(agent), after: integer(after), limit: integer(limit, 1, 500) };
}

function page(rows, limit, project) {
  const selected = rows.slice(0, limit);
  return {
    items: selected.map(project),
    next: rows.length > limit ? selected.at(-1).seq : null,
  };
}

function whereOption(where, params, filter, sql) {
  if (filter == null) return;
  where.push(sql);
  params.push(filter);
}

function timeRange(where, params, from, to, field) {
  const start = from == null ? null : time(from);
  const stop = to == null ? null : time(to);
  requireValue(start == null || stop == null || start < stop, 'invalid_time_range');
  whereOption(where, params, start, `${field} >= ?`);
  whereOption(where, params, stop, `${field} < ?`);
}

function label(value) {
  return value == null ? null : token(value);
}

function body(row) {
  return {
    ...JSON.parse(row.body),
    row: row.seq,
    ingestedAt: row.ingested_at,
    provenance: { importId: row.import_id, ordinal: row.ordinal, agentCommit: 'unverified' },
  };
}

export function queryEvents(db, options) {
  const { agent, after, limit } = pageOptions(options);
  const where = ['agent=?', 'seq>?'];
  const params = [agent, after];
  whereOption(where, params, label(options.type), 'event_type=?');
  whereOption(where, params, label(options.source), 'source=?');
  whereOption(where, params, label(options.severity), 'severity=?');
  whereOption(where, params, label(options.event), 'event_id=?');
  timeRange(where, params, options.from, options.to, 'event_time');
  if (options.process != null) {
    const process = token(options.process);
    where.push('(process_instance=? OR process_guid=? OR process_key=?)');
    params.push(process, guid(process), process);
  }
  const rows = db
    .prepare(`SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY seq LIMIT ?`)
    .all(...params, limit + 1);
  return page(rows, limit, body);
}

export function queryFindings(db, options) {
  const { agent, after, limit } = pageOptions(options);
  const where = ['f.agent=?', 'f.seq>?'];
  const params = [agent, after];
  if (options.revision != null) {
    requireValue(!options.history, 'revision_history_mutually_exclusive');
    where.push('f.revision=?');
    params.push(integer(options.revision, 0, 4294967295));
  } else if (!options.history) {
    where.push(
      'NOT EXISTS (SELECT 1 FROM findings newer WHERE newer.agent=f.agent ' +
        'AND newer.kind=f.kind AND newer.finding_id=f.finding_id AND newer.revision>f.revision)',
    );
  }
  if (options.finding != null) {
    where.push(
      '(f.finding_id=? OR EXISTS (SELECT 1 FROM findings alias WHERE alias.agent=f.agent ' +
        'AND alias.kind=f.kind AND alias.finding_id=f.finding_id AND alias.source_finding_id=?))',
    );
    params.push(token(options.finding), token(options.finding));
  }
  whereOption(where, params, label(options.kind), 'f.kind=?');
  whereOption(
    where,
    params,
    label(options.rule),
    'EXISTS (SELECT 1 FROM finding_rules r WHERE r.finding_seq=f.seq AND r.rule_id=?)',
  );
  whereOption(where, params, label(options.severity), 'f.severity=?');
  if (options.evidence != null) {
    where.push(
      'EXISTS (SELECT 1 FROM evidence r WHERE r.finding_seq=f.seq AND (r.event_id=? OR ' +
        'r.source_key=? OR EXISTS (SELECT 1 FROM events e WHERE e.agent=f.agent AND e.event_id=? ' +
        'AND e.source=r.source AND e.source_key=r.source_key)))',
    );
    params.push(token(options.evidence), token(options.evidence), token(options.evidence));
  }
  timeRange(where, params, options.from, options.to, 'f.event_time');
  const rows = db
    .prepare(`SELECT f.* FROM findings f WHERE ${where.join(' AND ')} ORDER BY f.seq LIMIT ?`)
    .all(...params, limit + 1);
  return page(rows, limit, body);
}

export function queryEvidence(db, options) {
  const { agent } = pageOptions(options);
  token(options.finding);
  const revisions = queryFindings(db, options);
  const evidence = db.prepare(
    'SELECT r.event_id,r.source,r.source_key,COALESCE(direct.event_id,origin.event_id) AS resolved ' +
      'FROM evidence r ' +
      'LEFT JOIN events direct ON direct.agent=? AND direct.event_id=r.event_id ' +
      'LEFT JOIN events origin ON origin.agent=? AND origin.source=r.source AND origin.source_key=r.source_key ' +
      'WHERE r.finding_seq=? ORDER BY r.position',
  );
  return {
    next: revisions.next,
    items: revisions.items.map((row) => ({
      finding: row,
      evidence: evidence.all(agent, agent, row.row).map((ref) => ({
        eventId: ref.event_id,
        source: ref.source,
        sourceEventKey: ref.source_key,
        resolvedEventId: ref.resolved,
        quality: ref.resolved ? 'exact_agent_scoped_identity' : 'missing_event',
      })),
    })),
  };
}

export function queryImports(db, { after = 0, limit = 50 } = {}) {
  integer(after);
  integer(limit, 1, 500);
  const sql = hasRecoveryLedger(db)
    ? 'SELECT i.id AS seq,i.*,r.retry_id,r.acknowledged_at FROM imports i ' +
      'LEFT JOIN import_recovery r ON r.import_id=i.id WHERE i.id>? ORDER BY i.id LIMIT ?'
    : 'SELECT id AS seq,* FROM imports WHERE id>? ORDER BY id LIMIT ?';
  const rows = db.prepare(sql).all(after, limit + 1);
  return page(rows, limit, ({ seq, summary, metadata, retry_id, acknowledged_at, ...row }) => ({
    ...row,
    summary: JSON.parse(summary),
    metadata: JSON.parse(metadata),
    ...(retry_id == null
      ? {}
      : {
          state: 'abandoned',
          recovery: { retryImportId: retry_id, acknowledgedAt: acknowledged_at },
        }),
  }));
}

export function queryOutcomes(db, { run, after = 0, limit = 50 }) {
  integer(run, 1);
  integer(after);
  integer(limit, 1, 500);
  const rows = db
    .prepare(
      'SELECT ordinal AS seq,status,reason FROM outcomes WHERE import_id=? AND ordinal>? ' +
        'ORDER BY ordinal LIMIT ?',
    )
    .all(run, after, limit + 1);
  return page(rows, limit, ({ seq, ...row }) => ({ ordinal: seq, ...row }));
}

export function statistics(db, agent) {
  token(agent);
  const totals = (table, field) =>
    db
      .prepare(
        'SELECT ' +
          field +
          ' AS name,count(*) AS count FROM ' +
          table +
          ' WHERE agent=? GROUP BY ' +
          field +
          ' ORDER BY ' +
          field,
      )
      .all(agent);
  return {
    events: totals('events', 'event_type'),
    severities: totals('events', 'severity'),
    findingRevisions: totals('findings', 'kind'),
    findings: db
      .prepare(
        'SELECT kind AS name, count(DISTINCT finding_id) AS count FROM findings WHERE agent=? GROUP BY kind',
      )
      .all(agent),
    eventTime: db
      .prepare('SELECT min(event_time) AS first,max(event_time) AS last FROM events WHERE agent=?')
      .get(agent),
  };
}

export function health(db) {
  const integrity = db.prepare('PRAGMA integrity_check(1)').get().integrity_check === 'ok';
  const foreignKeys = db.prepare('PRAGMA foreign_key_check').iterate().next().done === true;
  const summaryLedger =
    db
      .prepare(
        "SELECT 1 FROM imports i WHERE i.state='complete' AND EXISTS (" +
          'SELECT 1 FROM (SELECT count(*) AS total, ' +
          "count(*) FILTER (WHERE status='accepted') AS accepted, " +
          "count(*) FILTER (WHERE status='duplicate') AS duplicate, " +
          "count(*) FILTER (WHERE status='rejected') AS rejected, " +
          "count(*) FILTER (WHERE status='conflicting') AS conflicting, " +
          "count(*) FILTER (WHERE status='unsupported') AS unsupported FROM outcomes WHERE import_id=i.id) o " +
          "WHERE o.total IS NOT json_extract(i.summary,'$.total') OR " +
          "o.accepted IS NOT json_extract(i.summary,'$.accepted') OR " +
          "o.duplicate IS NOT json_extract(i.summary,'$.duplicate') OR " +
          "o.rejected IS NOT json_extract(i.summary,'$.rejected') OR " +
          "o.conflicting IS NOT json_extract(i.summary,'$.conflicting') OR " +
          "o.unsupported IS NOT json_extract(i.summary,'$.unsupported')) LIMIT 1",
      )
      .get() === undefined;
  const recovery = hasRecoveryLedger(db);
  const unfinishedImports = db
    .prepare(
      "SELECT count(*) AS count FROM imports i WHERE state='in_progress'" +
        (recovery ? ' AND NOT EXISTS (SELECT 1 FROM import_recovery r WHERE r.import_id=i.id)' : ''),
    )
    .get().count;
  const provenanceLedger = !db
    .prepare(
      'SELECT 1 FROM (SELECT import_id,ordinal FROM events UNION ALL SELECT import_id,ordinal FROM findings) r ' +
        'JOIN imports i ON i.id=r.import_id JOIN outcomes o ON o.import_id=r.import_id AND o.ordinal=r.ordinal ' +
        "WHERE i.state<>'complete' OR o.status<>'accepted' LIMIT 1",
    )
    .get();
  const recoveryLedger =
    !recovery ||
    !db
      .prepare(
        'SELECT 1 FROM import_recovery r JOIN imports i ON i.id=r.import_id JOIN imports t ON t.id=r.retry_id ' +
          "WHERE i.state<>'in_progress' OR t.state<>'complete' OR i.format<>t.format " +
          'OR EXISTS (SELECT 1 FROM outcomes WHERE import_id=i.id) LIMIT 1',
      )
      .get();
  const ledger = summaryLedger && provenanceLedger && recoveryLedger;
  return {
    ok: integrity && foreignKeys && ledger,
    ready: integrity && foreignKeys && ledger && unfinishedImports === 0,
    integrity,
    foreignKeys,
    ledger,
    unfinishedImports,
  };
}
