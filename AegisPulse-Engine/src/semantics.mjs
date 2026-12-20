import { requireValue } from './validation.mjs';

const securityProvider = 'microsoft-windows-security-auditing';
const sysmonChannel = 'microsoft-windows-sysmon/operational';
const authenticationMapping = {
  4624: ['SuccessfulLogon', 'Success'],
  4625: ['FailedLogon', 'Failure'],
  4648: ['ExplicitCredentials', 'Unknown'],
  4740: ['Lockout', 'Unknown'],
  4768: ['TicketRequest'],
  4769: ['TicketRequest'],
  4771: ['TicketRequest', 'Failure'],
  4776: ['CredentialValidation'],
};
const allowedFacts = new Map(
  Object.entries({
    process: ['process', 'parent'],
    network: ['process', 'network', 'dns'],
    authentication: ['authentication'],
    rdp: ['authentication', 'rdp'],
    os_op: ['process', 'osOperation'],
    service: ['service'],
    winevent: [],
    event: [],
  }),
);
const factNames = ['process', 'parent', 'network', 'dns', 'authentication', 'rdp', 'osOperation', 'service'];

// Auth may be present on Security RDP logon events because map_rdp runs after map_auth.
// Recheck legacy projections, including the AuthenticationFacts event mapping.
const authPath = (field) => `json_extract(body,'$.authentication.${field}')`;
const rdpPath = (field) => `json_extract(body,'$.rdp.${field}')`;
const authCode = authPath('eventCode');
const authMappingsSql = Object.entries(authenticationMapping)
  .map(([code, [evidence, outcome]]) => {
    const outcomeSql = outcome ? ` AND ${authPath('outcome')}='${outcome}'` : '';
    return `(${authCode}=${code} AND ${authPath('evidence')}='${evidence}'${outcomeSql})`;
  })
  .join(' OR ');
export const authSubjectSql = `
  AND (
    event_type='authentication' OR (
      event_type='rdp' AND ${rdpPath('timestamp')}=event_time
      AND ${authPath('logonType')}=10 AND (
        (${authCode}=4624 AND ${rdpPath('evidence')}='AuthenticationObserved')
        OR (${authCode}=4625 AND ${rdpPath('evidence')}='AuthenticationFailure')
      )
    )
  )
  AND json_type(body,'$.authentication')='object' AND ${authPath('timestamp')}=event_time
  AND (json_type(body,'$.windows')='null' OR (
    lower(source)='security' AND lower(json_extract(body,'$.windows.channel'))='security'
    AND lower(json_extract(body,'$.windows.provider'))='${securityProvider}'
    AND json_extract(body,'$.windows.eventCode')=${authCode}
  ))
  AND (${authMappingsSql})
`;

export function severity(value) {
  requireValue(['info', 'low', 'medium', 'high', 'critical'].includes(value), 'invalid_severity');
  return value;
}

export function categoryFor(event) {
  const code = event.windows?.eventCode;
  const channel = event.windows?.channel?.toLowerCase() ?? '';
  if (
    event.authentication ||
    event.rdp ||
    [4624, 4625, 4648, 4740, 4768, 4769, 4771, 4776].includes(code) ||
    channel.includes('terminalservices')
  )
    return 'Auth';
  if (channel.includes('sysmon') || event.source.toLowerCase().includes('sysmon')) return 'Sysmon';
  if (event.network || (code >= 5156 && code <= 5158)) return 'Network';
  return 'Sysmon';
}

export function lifecycleAnchor(event, action) {
  if (
    event.eventType !== 'process' ||
    event.process?.action !== action ||
    event.network ||
    !event.process?.pid ||
    event.snapshot === true
  )
    return false;
  const w = event.windows;
  const source = event.source.toLowerCase();
  const channel = w?.channel?.toLowerCase();
  const provider = w?.provider?.toLowerCase();
  const code = w?.eventCode;
  return (
    (source === channel &&
      source === 'microsoft-windows-sysmon/operational' &&
      provider === 'microsoft-windows-sysmon' &&
      code === (action === 'create' ? 1 : 5)) ||
    (source === channel &&
      source === 'security' &&
      provider === 'microsoft-windows-security-auditing' &&
      code === (action === 'create' ? 4688 : 4689))
  );
}

// Recheck persisted body as well as index flags, including databases written by 1.0.0.
export function anchorSql(action) {
  const sysmonCode = action === 'create' ? 1 : 5;
  const securityCode = action === 'create' ? 4688 : 4689;
  return (
    " AND event_type='process' AND COALESCE(json_extract(body,'$.snapshot'),0)=0 " +
    "AND json_type(body,'$.network')='null' AND pid>0 " +
    "AND json_extract(body,'$.process.action')='" +
    action +
    "' " +
    "AND lower(source)=lower(json_extract(body,'$.windows.channel')) AND (" +
    "(lower(source)='microsoft-windows-sysmon/operational' " +
    "AND lower(json_extract(body,'$.windows.provider'))='microsoft-windows-sysmon' " +
    "AND json_extract(body,'$.windows.eventCode')=" +
    sysmonCode +
    ') OR ' +
    "(lower(source)='security' " +
    "AND lower(json_extract(body,'$.windows.provider'))='microsoft-windows-security-auditing' " +
    "AND json_extract(body,'$.windows.eventCode')=" +
    securityCode +
    ')) '
  );
}

export function validateSemantics(event) {
  requireValue(event.category === categoryFor(event), 'category_event_mismatch');
  const p = event.process;
  const allowed = allowedFacts.get(event.eventType);
  requireValue(allowed != null, 'unsupported_event_type');
  requireValue(
    factNames.every((name) => event[name] == null || allowed.includes(name)),
    'event_facts_type_mismatch',
  );
  if (p) {
    requireValue(p.pid != null, 'missing_process_pid');
    requireValue(
      p.action == null ||
        [
          'create',
          'terminate',
          'baseline',
          'observed_start',
          'disappeared',
          'network',
          'dns_query',
          'create_remote_thread',
          'process_access',
          'file_create',
          'registry_set',
        ].includes(p.action),
      'invalid_process_action',
    );
    if (event.eventType === 'process')
      requireValue(
        p.action == null ||
          ['create', 'terminate', 'baseline', 'observed_start', 'disappeared'].includes(p.action),
        'process_action_type_mismatch',
      );
    if (event.eventType === 'network')
      requireValue(
        p.action == null || ['network', 'dns_query'].includes(p.action),
        'process_action_type_mismatch',
      );
  }
  const n = event.network;
  if (p?.startedAt && p.endedAt) requireValue(p.endedAt >= p.startedAt, 'process_lifecycle_time_conflict');
  const childStart = p?.startedAt ?? event.eventTime;
  const parent = event.parent;
  if (parent && p?.action === 'create')
    requireValue(
      (!parent.startedAt || parent.startedAt <= childStart) &&
        (!parent.endedAt || parent.endedAt > childStart),
      'parent_lifecycle_time_conflict',
    );
  if (n) {
    requireValue(n.pid != null, 'missing_network_pid');
    requireValue(
      (!n.processStartedAt || n.processStartedAt <= event.eventTime) &&
        (!p?.startedAt || p.startedAt <= event.eventTime) &&
        (!p?.endedAt || p.endedAt > event.eventTime),
      'process_network_temporal_conflict',
    );
    requireValue(
      n.direction == null || ['inbound', 'outbound', 'unknown'].includes(n.direction),
      'invalid_network_direction',
    );
    requireValue(
      n.lifecycle == null ||
        [
          'baseline',
          'observed',
          'closed',
          'state_changed',
          'disappeared',
          'connection_reported',
          'permitted',
        ].includes(n.lifecycle),
      'invalid_network_lifecycle',
    );
    requireValue(
      n.protocol === '' ||
        ['tcp', 'udp', 'dns'].includes(n.protocol.toLowerCase()) ||
        /^\d{1,3}$/.test(n.protocol),
      'invalid_network_protocol',
    );
    requireValue(
      !p ||
        ((!p.pid || !n.pid || p.pid === n.pid) &&
          (!p.guid || !n.guid || p.guid === n.guid) &&
          (!p.startedAt || !n.processStartedAt || p.startedAt === n.processStartedAt)),
      'process_network_identity_conflict',
    );
  }
  if (event.authentication) {
    const a = event.authentication;
    const expected = authenticationMapping[a.eventCode];
    requireValue(
      expected && expected[0] === a.evidence && (expected.length === 1 || expected[1] === a.outcome),
      'authentication_semantic_mismatch',
    );
    requireValue(a.timestamp === event.eventTime, 'authentication_timestamp_mismatch');
    requireValue(
      event.windows == null || event.windows.eventCode === a.eventCode,
      'authentication_event_code_mismatch',
    );
    requireValue(
      event.eventType !== 'rdp' ||
        (a.logonType === 10 &&
          [4624, 4625].includes(a.eventCode) &&
          event.rdp?.evidence ===
            (a.eventCode === 4624 ? 'AuthenticationObserved' : 'AuthenticationFailure')),
      'rdp_authentication_mismatch',
    );
  }
  if (event.rdp) {
    requireValue(
      [
        'AuthenticationObserved',
        'AuthenticationFailure',
        'SessionLogon',
        'ShellStart',
        'Disconnect',
        'Reconnect',
        'Logoff',
      ].includes(event.rdp.evidence),
      'invalid_rdp_evidence',
    );
    requireValue(event.rdp.timestamp === event.eventTime, 'rdp_timestamp_mismatch');
  }
  const w = event.windows;
  const channel = w?.channel?.toLowerCase();
  const provider = w?.provider?.toLowerCase();
  const source = event.source.toLowerCase();
  if (channel === sysmonChannel || channel === 'sysmon')
    requireValue(
      provider === 'microsoft-windows-sysmon' || provider === 'sysmon',
      'source_provider_mismatch',
    );
  if (event.authentication && w)
    requireValue(
      channel === 'security' && provider === securityProvider && source === channel,
      'source_provider_mismatch',
    );
  if (channel === 'security' && provider && [4688, 4689, 5156].includes(w.eventCode))
    requireValue(provider === securityProvider, 'source_provider_mismatch');
  const sysmon = channel === sysmonChannel || channel === 'sysmon';
  const security = channel === 'security';
  if (w && event.eventType === 'network')
    requireValue(
      (sysmon && [3, 22].includes(w.eventCode)) ||
        (security && provider === securityProvider && w.eventCode === 5156),
      'network_source_mismatch',
    );
  const expected = sysmon
    ? {
        1: ['process', 'create'],
        5: ['process', 'terminate'],
        3: ['network', 'network'],
        22: ['network', 'dns_query'],
        8: ['os_op', 'create_remote_thread'],
        10: ['os_op', 'process_access'],
        11: ['os_op', 'file_create'],
        12: ['os_op', 'registry_set'],
        13: ['os_op', 'registry_set'],
      }[w.eventCode]
    : security
      ? { 4688: ['process', 'create'], 4689: ['process', 'terminate'], 5156: ['network'] }[w.eventCode]
      : null;
  if (expected)
    requireValue(
      event.eventType === expected[0] && (expected[1] == null || p?.action === expected[1]),
      'source_event_semantic_mismatch',
    );
  if (expected) requireValue(source === channel, 'source_channel_mismatch');
  if (security && [4688, 4689].includes(w.eventCode))
    requireValue(
      (p?.action === 'create' ? p.startedAt : p?.endedAt) == null ||
        (p.action === 'create' ? p.startedAt : p.endedAt) === event.eventTime,
      'security_lifecycle_timestamp_mismatch',
    );
}
