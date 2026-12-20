import { createHmac } from 'node:crypto';
import { severity, validateSemantics } from './semantics.mjs';
import {
  InputError,
  boolean,
  canonicalJson,
  finite,
  guid,
  integer,
  ip,
  list,
  object,
  optionalToken,
  requireValue,
  time,
  token,
} from './validation.mjs';

const types = new Set([
  'process',
  'network',
  'winevent',
  'authentication',
  'rdp',
  'os_op',
  'service',
  'event',
]);
const categories = new Set(['Auth', 'Network', 'Sysmon']);
const sourceFingerprint = Symbol('sourceFingerprint');
const id = (value) => token(value);
const label = (value) => token(value, 'invalid_label', 128);
const optionalId = (value) => optionalToken(value, 'invalid_identifier');
const optionalTime = (value) => (value == null ? null : time(value));
const optionalInt = (value, min, max) => (value == null ? null : integer(value, min, max));
const optionalLabel = (value) => optionalToken(value, 'invalid_label', 128);

function missingTelemetry(value) {
  return (
    value == null ||
    value === '' ||
    value === '-' ||
    (typeof value === 'string' && /^\[(?:REDACTED|OMITTED)(?::[^\]]*)?\]$/.test(value))
  );
}

function address(value) {
  if (missingTelemetry(value)) return null;
  const parsed = ip(value);
  requireValue(parsed != null, 'invalid_network_address');
  return parsed;
}

function processGuid(value) {
  if (missingTelemetry(value)) return null;
  const parsed = guid(value);
  requireValue(
    parsed != null || /^\{?00000000-0000-0000-0000-000000000000\}?$/.test(value),
    'invalid_process_guid',
  );
  return parsed;
}

function protect(projected, source, key) {
  projected[sourceFingerprint] = createHmac('sha256', key)
    .update('aegispulse/source-content/v1\0')
    .update(canonicalJson(source))
    .digest('hex');
  return projected;
}

function version(value, supported) {
  integer(value);
  if (!supported.includes(value)) throw new InputError('unsupported_schema_version', 'unsupported');
  return value;
}

function processFacts(value) {
  if (value == null) return null;
  const p = object(value);
  return {
    pid: optionalInt(p.pid),
    ppid: optionalInt(p.ppid),
    guid: processGuid(p.process_guid),
    parentGuid: processGuid(p.parent_process_guid),
    startedAt: optionalTime(p.started_at),
    endedAt: optionalTime(p.ended_at),
    action: optionalLabel(p.action),
  };
}

function networkFacts(value) {
  if (value == null) return null;
  const n = object(value);
  return {
    protocol: label(n.protocol),
    direction: optionalLabel(n.direction),
    lifecycle: optionalLabel(n.lifecycle),
    state: optionalLabel(n.state),
    localIp: address(n.local_ip),
    localPort: optionalInt(n.local_port, 0, 65535),
    remoteIp: address(n.remote_ip),
    remotePort: optionalInt(n.remote_port, 0, 65535),
    pid: optionalInt(n.pid),
    guid: processGuid(n.process_guid),
    processStartedAt: optionalTime(n.process_started_at),
  };
}

function usable(value) {
  return typeof value === 'string' &&
    value.length <= 512 &&
    value.trim() &&
    !/^(?:-|unknown|n\/a)$/i.test(value.trim()) &&
    !value.includes('[') &&
    !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(value)
    ? value.trim().toLowerCase()
    : null;
}

function authFacts(value, event, key) {
  if (value == null) return null;
  const a = object(value);
  requireValue(
    id(a.source_event_id) === event.eventId && id(a.source_event_key) === event.sourceEventKey,
    'authentication_identity_mismatch',
  );
  const targetSid = usable(a.target_sid);
  const domain = usable(a.target_domain);
  const account = usable(a.target_account);
  const host = usable(a.reporting_host);
  const identity =
    targetSid && /^s-1-(?:\d+-)+\d+$/.test(targetSid) && targetSid !== 's-1-0-0'
      ? ['sid', targetSid]
      : domain && account
        ? ['name', domain, account]
        : null;
  const logonType = optionalInt(a.logon_type, 0, 4294967295);
  const remote = [3, 8, 10].includes(logonType);
  const local = [2, 4, 5, 7, 9, 11, 12, 13].includes(logonType);
  const sourceIp = address(a.source_ip);
  const usableIp = sourceIp && sourceIp !== '::' && sourceIp !== '0.0.0.0';
  const timestamp = time(a.timestamp);
  const groupKey =
    host && identity && (local || (remote && usableIp))
      ? createHmac('sha256', key)
          .update(JSON.stringify([event.agentId, host, identity, logonType, remote ? sourceIp : null]))
          .digest('hex')
      : null;
  const outcome = label(a.outcome);
  requireValue(['Success', 'Failure', 'Unknown'].includes(outcome), 'invalid_authentication_outcome');
  return {
    timestamp,
    eventCode: integer(a.event_code),
    logonType,
    outcome,
    evidence: label(a.evidence),
    sourceIp,
    sourcePort: optionalInt(a.source_port, 0, 65535),
    establishedNetworkSession:
      a.established_network_session == null ? null : boolean(a.established_network_session),
    groupKey,
  };
}

function sourceRef(value, agentId) {
  let decoded;
  try {
    decoded = JSON.parse(token(value, 'invalid_source_reference', 8192));
  } catch {
    throw new InputError('invalid_source_reference');
  }
  requireValue(Array.isArray(decoded) && decoded.length === 3, 'invalid_source_reference');
  const [scope, source, key] = decoded.map(id);
  requireValue(agentId == null || scope === agentId, 'cross_agent_evidence');
  return { agentId: scope, ref: { source, sourceEventKey: key } };
}

function references(refs) {
  const unique = new Map(refs.map((ref) => [JSON.stringify(ref), ref]));
  return [...unique.keys()].sort().map((key) => unique.get(key));
}

function mitre(value) {
  if (value == null) return null;
  const items = Array.isArray(value) ? list(value, 64) : [value];
  return items.map((item) => {
    requireValue(typeof item === 'string' && /^T\d{4}(?:\.\d{3})?$/.test(item), 'invalid_mitre_reference');
    return item;
  });
}

function baseFinding(f) {
  return {
    contractVersion: 1,
    ruleId: label(f.rule_id),
    severity: severity(f.severity),
    points: f.points == null ? null : integer(f.points, -2147483648, 2147483647),
    ruleVersion: optionalLabel(f.rule_version),
    effectivePoints: f.effective_points == null ? null : finite(f.effective_points),
    mitre: mitre(f.mitre),
    mitreSource: f.mitre == null ? null : 'Agent',
  };
}

function archive(record, key) {
  const n = object(record.normalized);
  const agentSchema = version(n.schema_version, [1, 2]);
  const category = label(record.category);
  requireValue(categories.has(category), 'invalid_archive_category');
  const event = {
    contractVersion: 1,
    agentSchema,
    agentId: id(n.agent_id),
    eventId: id(n.event_id),
    source: id(n.source),
    sourceEventKey: id(n.source_event_key),
    eventType: label(n.event_type),
    eventTime: time(n.event_time),
    observedAt: time(n.observed_at),
    category,
    snapshot: n.snapshot == null ? null : boolean(n.snapshot),
    processInstanceId: optionalId(record.process_instance_id),
    process: processFacts(n.process),
    parent: processFacts(n.parent),
    network: networkFacts(n.network),
  };
  requireValue(
    record.event_id === event.eventId &&
      record.source === event.source &&
      record.event_type === event.eventType &&
      time(record.event_time) === event.eventTime &&
      time(record.observed_at) === event.observedAt,
    'archive_envelope_mismatch',
  );
  const sourceIdentity = [event.agentId, event.source, event.sourceEventKey];
  const dedupeKey = sourceIdentity.map((part) => `${Buffer.byteLength(part)}:${part}`).join('');
  requireValue(record.dedupe_key === dedupeKey, 'archive_identity_mismatch');
  if (!types.has(event.eventType)) throw new InputError('unsupported_event_type', 'unsupported');
  event.authentication = authFacts(n.authentication, event, key);
  const rdp = n.rdp == null ? null : object(n.rdp);
  if (rdp) {
    requireValue(
      id(rdp.source_event_id) === event.eventId && id(rdp.source_event_key) === event.sourceEventKey,
      'rdp_identity_mismatch',
    );
  }
  event.rdp = rdp && {
    evidence: label(rdp.evidence),
    timestamp: time(rdp.timestamp),
    sourceIp: ip(rdp.source_ip),
    remoteTransportObserved:
      rdp.remote_transport_observed == null ? null : boolean(rdp.remote_transport_observed),
  };
  const windows = n.windows == null ? null : object(n.windows);
  event.windows = windows && {
    provider: optionalId(windows.provider),
    channel: optionalId(windows.channel),
    eventCode: optionalInt(windows.event_code),
    recordId: optionalInt(windows.record_id),
  };
  const dns = n.dns == null ? null : object(n.dns);
  event.dns = dns && {
    resolvedIps: list(dns.resolved_ips ?? [], 256)
      .map(ip)
      .filter(Boolean),
  };
  const op = n.os_op == null ? null : object(n.os_op);
  event.osOperation = op && {
    kind: label(op.kind),
    targetPid: optionalInt(op.target_pid),
    targetGuid: guid(op.target_process_guid),
  };
  const service = n.service == null ? null : object(n.service);
  event.service = service && {
    serviceType: optionalLabel(service.service_type),
    startType: optionalLabel(service.start_type),
  };
  requireValue(
    (event.eventType !== 'process' || event.process) &&
      (event.eventType !== 'network' || event.network || event.dns) &&
      (event.eventType !== 'authentication' || event.authentication) &&
      (event.eventType !== 'rdp' || event.rdp) &&
      (event.eventType !== 'service' || event.service) &&
      (event.eventType !== 'os_op' || event.osOperation),
    'missing_event_facts',
  );
  event.secretIndicator = n.secret_indicator == null ? null : boolean(n.secret_indicator);
  validateSemantics(event);

  const assessment = object(record.assessment);
  event.assessment = {
    assessmentId: id(assessment.assessment_id),
    riskScore: integer(assessment.score, -2147483648, 2147483647),
    severity: severity(assessment.severity),
    confidence: finite(assessment.confidence, 0, 1),
    track: boolean(assessment.track),
  };
  const findings = list(assessment.findings ?? [])
    .map((value) => {
      const f = object(value);
      return protect(
        {
          ...baseFinding(f),
          kind: 'assessment',
          agentId: event.agentId,
          findingId: id(f.finding_id),
          revision: null,
          eventTime: event.eventTime,
          evidence: references([
            { eventId: event.eventId },
            ...list(f.event_ids ?? []).map((eventId) => ({ eventId: id(eventId) })),
          ]),
        },
        { source: f, implicitEventId: event.eventId },
        key,
      );
    })
    .sort((a, b) => (a.findingId < b.findingId ? -1 : Number(a.findingId !== b.findingId)));
  requireValue(
    new Set(findings.map((f) => f.findingId)).size === findings.length,
    'duplicate_finding_in_event',
  );
  return protect({ event, findings }, record, key);
}

export function authExport(document, key) {
  const analysis = object(document);
  const truncated = boolean(analysis.truncated);
  const retainedEvents = integer(analysis.retained_events);
  return {
    truncated,
    retainedEvents,
    findings: list(analysis.findings, 4096).map((value) => {
      try {
        const f = object(value);
        const decoded = list(f.event_ids).map((ref) => sourceRef(ref));
        requireValue(decoded.length > 0, 'missing_agent_evidence');
        const agentId = decoded[0].agentId;
        requireValue(
          decoded.every((item) => item.agentId === agentId),
          'cross_agent_evidence',
        );
        const firstEvent = time(f.first_event);
        const lastEvent = time(f.last_event);
        requireValue(firstEvent <= lastEvent, 'invalid_finding_time_range');
        return protect(
          {
            ...baseFinding(f),
            kind: 'authentication',
            agentId,
            findingId: id(f.finding_id),
            revision: null,
            eventTime: lastEvent,
            firstEvent,
            failureCount: integer(f.failure_count),
            distinctAccounts: integer(f.distinct_accounts),
            logonClass: label(f.logon_class),
            sourceIp: ip(f.source_ip),
            supportingEventsTruncated: boolean(f.supporting_events_truncated),
            evidence: references(decoded.map((item) => item.ref)),
          },
          f,
          key,
        );
      } catch (error) {
        if (!(error instanceof InputError)) throw error;
        return error;
      }
    }),
  };
}

function suspicious(record, key) {
  const root = id(record.root_process_instance_id);
  const prefix = `suspicious:${root}:rev`;
  const dedupe = id(record.dedupe_key);
  const suffix = dedupe.slice(prefix.length);
  requireValue(dedupe.startsWith(prefix) && /^[1-9]\d*$/.test(suffix), 'invalid_mark_revision');
  const revision = integer(Number(suffix), 1, 4294967295);
  const marks = list(record.matched_rules ?? []);
  const refs = list(record.evidence_refs ?? []);
  const process = object(record.process);
  return protect(
    {
      ...baseFinding(record),
      kind: 'behavior',
      agentId: id(record.agent_id),
      findingId: `root:${root}`,
      revision,
      sourceFindingId: id(record.mark_id),
      tags: list(record.tags ?? [], 256).map(label),
      eventTime: time(record.event_time),
      detectedAt: time(record.detected_at),
      status: label(record.status),
      suspiciousBehaviorScore: finite(record.suspicious_behavior_score, 0, 10),
      diversityBonus: record.diversity_bonus == null ? null : finite(record.diversity_bonus),
      rootProcessInstanceId: root,
      process: {
        instanceId: id(process.process_instance_id),
        parentInstanceId: optionalId(process.parent_process_instance_id),
        pid: optionalInt(process.pid),
        ppid: optionalInt(process.ppid),
      },
      lineage: list(record.lineage ?? [], 64).map((value) => {
        const node = object(value);
        return { instanceId: optionalId(node.process_instance_id), pid: optionalInt(node.pid) };
      }),
      matchedRules: marks.map((value) => {
        const rule = object(value);
        return {
          ruleId: label(rule.rule_id),
          ruleVersion: optionalLabel(rule.rule_version),
          group: label(rule.group),
          linkType: label(rule.link_type),
          eventId: id(rule.event_id),
          basePoints: finite(rule.base_points),
          effectivePoints: finite(rule.effective_points),
          mitre: mitre(rule.mitre),
          mitreSource: rule.mitre == null ? null : 'Agent',
        };
      }),
      evidence: references([...refs, ...marks].map((value) => ({ eventId: id(object(value).event_id) }))),
    },
    record,
    key,
  );
}

function versionedFinding(envelope, key) {
  const f = object(envelope.payload);
  const agentId = id(f.agent_id);
  requireValue(['authentication', 'behavior'].includes(f.kind), 'invalid_finding_kind');
  const evidence = list(f.evidence).map((value) => {
    const ref = object(value);
    requireValue(ref.agent_id == null || id(ref.agent_id) === agentId, 'cross_agent_evidence');
    if (ref.event_id != null) {
      requireValue(ref.source == null && ref.source_event_key == null, 'ambiguous_evidence_reference');
      return { eventId: id(ref.event_id) };
    }
    return { source: id(ref.source), sourceEventKey: id(ref.source_event_key) };
  });
  return protect(
    {
      ...baseFinding(f),
      kind: f.kind,
      agentId,
      findingId: id(f.finding_id),
      revision: f.revision == null ? null : integer(f.revision, 0, 4294967295),
      eventTime: optionalTime(f.event_time),
      riskScore: f.risk_score == null ? null : finite(f.risk_score),
      suspiciousBehaviorScore:
        f.suspicious_behavior_score == null ? null : finite(f.suspicious_behavior_score, 0, 10),
      evidence: references(evidence),
    },
    f,
    key,
  );
}

export function decode(record, key) {
  object(record);
  if (Object.hasOwn(record, 'contract_version')) {
    version(record.contract_version, [1]);
    if (record.record_type === 'event') return archive(object(record.payload), key);
    if (record.record_type === 'finding') return { findings: [versionedFinding(record, key)] };
    throw new InputError('unsupported_record_type', 'unsupported');
  }
  if (Object.hasOwn(record, 'normalized')) return archive(record, key);
  if (Object.hasOwn(record, 'mark_id')) return { findings: [suspicious(record, key)] };
  throw new InputError('unsupported_record_type', 'unsupported');
}

export function processKey(pid, startedAt) {
  return pid > 0 && startedAt ? JSON.stringify([pid, startedAt]) : null;
}

export function fingerprint(record) {
  return record[sourceFingerprint];
}
