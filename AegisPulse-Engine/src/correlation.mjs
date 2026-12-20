import { digest, integer, requireValue, token } from './validation.mjs';
import { anchorSql, authSubjectSql, validateSemantics } from './semantics.mjs';
import { InputError } from './validation.mjs';

const identity = 'equal_agent_and_process_guid_or_pid_plus_explicit_start';
const missing = 'insufficient_or_ambiguous_evidence';

function processRelations(db, kind, { agent, after, limit }) {
  const parent = kind === 'process-parent';
  const criterion = parent
    ? `is_creation=1${anchorSql('create')}`
    : "is_network=1 AND event_type='network' AND json_type(body,'$.network')='object'";
  const subjects = db
    .prepare(`SELECT * FROM events WHERE agent=? AND seq>? AND ${criterion} ORDER BY seq LIMIT ?`)
    .all(agent, after, limit + 1);
  const byGuid = db.prepare(
    'SELECT event_id,event_time,pid,process_start,process_guid,process_key,body FROM events WHERE agent=? AND is_creation=1 ' +
      'AND process_guid=? AND seq<>? ' +
      anchorSql('create') +
      ' LIMIT 2',
  );
  const byKey = db.prepare(
    'SELECT event_id,event_time,pid,process_start,process_guid,process_key,body FROM events WHERE agent=? AND is_creation=1 ' +
      'AND process_key=? AND seq<>? ' +
      anchorSql('create') +
      ' LIMIT 2',
  );
  const endedByGuid = db.prepare(
    'SELECT 1 FROM events WHERE agent=? AND process_guid=? AND is_termination=1 ' +
      "AND COALESCE(json_extract(body,'$.process.endedAt'),event_time)<=? " +
      anchorSql('terminate') +
      ' LIMIT 1',
  );
  const endedByKey = db.prepare(
    'SELECT 1 FROM events WHERE agent=? AND process_key=? AND is_termination=1 ' +
      "AND COALESCE(json_extract(body,'$.process.endedAt'),event_time)<=? " +
      anchorSql('terminate') +
      ' LIMIT 1',
  );
  const items = subjects.slice(0, limit).map((event) => {
    const guid = parent ? event.parent_guid : event.process_guid;
    const key = parent ? event.parent_key : event.process_key;
    const body = JSON.parse(event.body);
    const process = parent ? body.parent : null;
    const pid = parent ? process?.pid || body.process?.ppid : event.pid;
    const start = parent ? process?.startedAt : event.process_start;
    const subjectTime = parent ? (body.process?.startedAt ?? event.event_time) : event.event_time;
    const found = new Map();
    for (const [statement, value] of [
      [byGuid, guid],
      [byKey, key],
    ]) {
      if (value == null) continue;
      for (const anchor of statement.all(agent, value, event.seq)) {
        found.set(anchor.event_id, anchor);
      }
    }
    const [anchor] = found.values();
    const anchorBody = anchor ? JSON.parse(anchor.body) : null;
    const anchorGuid = guid ?? anchor?.process_guid;
    const anchorKey = key ?? anchor?.process_key;
    const terminated =
      (anchorGuid && endedByGuid.get(agent, anchorGuid, subjectTime)) ||
      (anchorKey && endedByKey.get(agent, anchorKey, subjectTime));
    const usable =
      !terminated &&
      found.size === 1 &&
      validEvidence(body) &&
      validEvidence(anchorBody) &&
      (!anchorBody.process?.endedAt || anchorBody.process.endedAt > subjectTime) &&
      (parent
        ? (anchor.process_start ?? anchor.event_time) < subjectTime
        : (anchor.process_start ?? anchor.event_time) <= subjectTime) &&
      !(guid && anchor.process_guid && anchor.process_guid !== guid) &&
      !(pid && anchor.pid && pid !== anchor.pid) &&
      !(start && anchor.process_start && start !== anchor.process_start) &&
      !(
        parent &&
        ((event.process_guid && guid === event.process_guid) ||
          (event.process_key && key === event.process_key))
      );
    return {
      correlationId: digest([kind, agent, event.event_id]),
      agentId: agent,
      kind,
      subjectEventId: event.event_id,
      correlationCriteria: `${identity}; effective creation ${parent ? 'before child start' : 'at or before connection time'} and no matching termination by that time`,
      timeWindow: null,
      supportingEventIds: usable ? [anchor.event_id, event.event_id] : [event.event_id],
      evidenceQuality: usable ? 'exact_identity_and_creation_observation' : missing,
      state: usable ? 'supported' : 'unresolved',
      severity: event.severity,
      riskScore: body.assessment.riskScore,
    };
  });
  return { items, next: subjects.length > limit ? subjects[limit - 1].seq : null };
}

function validEvidence(body) {
  try {
    validateSemantics(body);
    return true;
  } catch (error) {
    if (error instanceof InputError) return false;
    throw error;
  }
}

function authenticationGroups(db, { agent, after, limit }) {
  let key = '';
  let bucket = '';
  if (after != null) {
    const cursor = token(after, 'invalid_cursor', 100);
    requireValue(/^[a-f0-9]{64}\|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(cursor), 'invalid_cursor');
    [key, bucket] = cursor.split('|');
  }
  const groups = db
    .prepare(
      'SELECT auth_key,auth_bucket,count(*) AS count FROM events ' +
        'WHERE agent=? AND auth_key IS NOT NULL ' +
        authSubjectSql +
        ' AND (auth_key,auth_bucket)>(?,?) ' +
        'GROUP BY auth_key,auth_bucket ORDER BY auth_key,auth_bucket LIMIT ?',
    )
    .all(agent, key, bucket, limit + 1);
  const members = db.prepare(
    'SELECT event_id FROM events WHERE agent=? AND auth_key=? AND auth_bucket=? ' +
      authSubjectSql +
      ' ORDER BY seq LIMIT 100',
  );
  const items = groups.slice(0, limit).map((group) => ({
    correlationId: digest(['authentication-group', agent, group.auth_key, group.auth_bucket]),
    agentId: agent,
    kind: 'authentication-group',
    correlationCriteria:
      'same endpoint, reporting host, account identity, logon type and remote source IP when applicable',
    timeWindow: { start: group.auth_bucket, durationSeconds: 300 },
    supportingEventIds: members.all(agent, group.auth_key, group.auth_bucket).map((row) => row.event_id),
    supportCount: group.count,
    supportTruncated: group.count > 100,
    evidenceQuality: group.count >= 2 ? 'matching_authentication_context' : 'single_observation',
    state: group.count >= 2 ? 'supported' : 'unresolved',
  }));
  const last = groups[limit - 1];
  return {
    items,
    next: groups.length > limit ? `${last.auth_key}|${last.auth_bucket}` : null,
    omittedMissingContext: db
      .prepare(`SELECT count(*) AS count FROM events WHERE agent=? AND auth_key IS NULL ${authSubjectSql}`)
      .get(agent).count,
  };
}

export function correlations(db, { kind, agent, after, limit = 50 }) {
  token(agent);
  integer(limit, 1, 500);
  if (kind === 'authentication-group') return authenticationGroups(db, { agent, after, limit });
  requireValue(['process-parent', 'process-network'].includes(kind), 'invalid_correlation_kind');
  return processRelations(db, kind, { agent, after: integer(after ?? 0), limit });
}
