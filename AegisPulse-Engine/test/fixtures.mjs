export const epoch = '2024-02-29T00:00:00.123456789Z';
export const parentGuid = '12345678-1111-4111-8111-001122334455';
export const childGuid = '12345678-2222-4222-8222-001122334455';

export function event(
  eventId,
  {
    agentId = 'synthetic-A',
    source,
    sourceKey = `key:${eventId}`,
    kind = 'event',
    eventTime = epoch,
    observedAt = '2024-03-02T02:00:00+02:00',
    facts = {},
    findings = [],
    severity = 'low',
    category,
    instance = '',
    schema = 2,
  } = {},
) {
  // Model collector metadata for synthetic process lifecycle fixtures.
  // Assertions in the original tests remain unchanged.
  const lifecycle = kind === 'process' && ['create', 'terminate'].includes(facts.process?.action);
  source ??= lifecycle ? 'Microsoft-Windows-Sysmon/Operational' : 'Synthetic Channel';
  if (lifecycle && facts.windows == null)
    facts = {
      ...facts,
      windows: {
        provider: 'Microsoft-Windows-Sysmon',
        channel: source,
        event_code: facts.process.action === 'create' ? 1 : 5,
        record_id: 1,
      },
    };
  category ??= kind === 'network' && !source.toLowerCase().includes('sysmon') ? 'Network' : 'Sysmon';
  const n = {
    event_id: eventId,
    agent_id: agentId,
    source,
    source_event_key: sourceKey,
    event_type: kind,
    event_time: eventTime,
    observed_at: observedAt,
    schema_version: schema,
    ...facts,
  };
  return {
    category,
    dedupe_key: [agentId, source, sourceKey].map((part) => `${Buffer.byteLength(part)}:${part}`).join(''),
    event_id: eventId,
    source,
    event_type: kind,
    event_time: eventTime,
    observed_at: observedAt,
    process_instance_id: instance,
    normalized: n,
    assessment: {
      assessment_id: `generated-assessment:${eventId}`,
      score: 17,
      severity,
      confidence: 0.5,
      track: false,
      findings,
    },
  };
}

export function auth(eventId, options = {}) {
  const sourceKey = `key:${eventId}`;
  const authFacts = {
    source_event_id: eventId,
    source_event_key: sourceKey,
    timestamp: epoch,
    event_code: 4625,
    outcome: 'Failure',
    evidence: 'FailedLogon',
    reporting_host: 'example.invalid',
    target_account: 'example-user',
    target_domain: 'example-domain',
    source_ip: '192.0.2.8',
    source_port: 1234,
    logon_type: 3,
    established_network_session: false,
    ...options.authFacts,
  };
  return event(eventId, {
    ...options,
    sourceKey,
    kind: 'authentication',
    category: 'Auth',
    facts: { authentication: authFacts },
  });
}

export function finding(revision, changes = {}) {
  return {
    contract_version: 1,
    record_type: 'finding',
    payload: {
      agent_id: 'synthetic-A',
      kind: 'behavior',
      finding_id: 'case-1',
      revision,
      rule_id: 'synthetic-rule',
      severity: 'high',
      event_time: epoch,
      suspicious_behavior_score: 6.25,
      evidence: [{ event_id: 'parent' }],
      ...changes,
    },
  };
}

export function inputs(records) {
  return `${records.map((record) => JSON.stringify(record)).join('\n')}\n`;
}
