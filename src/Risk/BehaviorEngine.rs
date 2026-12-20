use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use regex::Regex;
use uuid::Uuid;

use crate::{
    Config::Config,
    Model::{
        Assessment, AuthenticationOutcome, EvidenceRef, Finding, MatchedRuleContribution,
        Normalized, PersistInput, RawEnvelope, ReplayCalibrationSummary, SuspiciousMark,
        SuspiciousProcessSummary,
    },
    ProcessGraph::{ProcessGraph, Resolution},
};

use super::{
    CommandCanonicalizer::{canonicalize_command_line, extract_matched_flags},
    RuleDefinition, RuleGroup, RulePack,
};

const MAX_SEEN_HASHES: usize = 50_000;
const MAX_DNS_CACHE: usize = 20_000;
const MAX_AUTH_TRACKERS: usize = 4_096;

#[derive(Clone, Debug)]
struct TriggeredRule {
    rule_id: String,
    rule_version: String,
    group: RuleGroup,
    base_points: f64,
    quality: f64,
    link_type: String,
    tag: String,
    summary: String,
    event_id: String,
    event_time: DateTime<Utc>,
    pid: i64,
    ppid: i64,
    category: String,
    record_id: i64,
    matched_flags: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessBehaviorState {
    pub root_id: String,
    last_activity: DateTime<Utc>,
    triggered: HashMap<String, TriggeredRule>,
    discovery_hits: HashMap<String, DateTime<Utc>>,
    lan_admin_targets: HashMap<String, DateTime<Utc>>,
    emitted_revision: u32,
    emitted_rules: BTreeSet<String>,
    emitted_severity_rank: u8,
}

#[derive(Clone, Debug, Default)]
struct FailedAuthWindow {
    failures: Vec<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
struct PendingAuthSuccess {
    at: DateTime<Utc>,
    failure_count: usize,
}

#[derive(Clone, Debug)]
struct PendingLogonProcess {
    root_id: String,
    at: DateTime<Utc>,
    pid: i64,
    ppid: i64,
}

/// Lightweight per-event state delta so `AgentRuntime` only commits one mutated branch
/// instead of cloning the entire `BehaviorEngine` on every event.
#[derive(Clone, Debug, Default)]
pub struct EngineDelta {
    root_update: Option<(String, ProcessBehaviorState)>,
    secondary_root_update: Option<(String, ProcessBehaviorState)>,
    dns_entries: Vec<(String, DateTime<Utc>)>,
    new_seen_hash: Option<(String, DateTime<Utc>)>,
    auth_failure_update: Option<(String, FailedAuthWindow)>,
    auth_success_insert: Option<(String, PendingAuthSuccess)>,
    logon_process_insert: Option<(String, PendingLogonProcess)>,
    prune_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct EvaluationOutput {
    pub assessment: Assessment,
    pub suspicious_behavior_score: f64,
    pub suspicious_mark: Option<SuspiciousMark>,
    pub delta: EngineDelta,
}

#[derive(Clone)]
pub struct BehaviorEngine {
    pack: RulePack,
    compiled_patterns: HashMap<String, Vec<Regex>>,
    self_pid: i64,
    states: HashMap<String, ProcessBehaviorState>,
    dns_cache: HashMap<String, DateTime<Utc>>,
    seen_hashes: HashMap<String, DateTime<Utc>>,
    auth_failures: HashMap<String, FailedAuthWindow>,
    bf_success_by_logon: HashMap<String, PendingAuthSuccess>,
    recent_process_by_logon: HashMap<String, PendingLogonProcess>,
}

impl BehaviorEngine {
    pub fn new(pack: RulePack, self_pid: i64) -> Result<Self, String> {
        pack.validate()?;
        let mut compiled_patterns = HashMap::new();
        for rule in &pack.rules {
            let mut list = Vec::with_capacity(rule.params.patterns.len());
            for pattern in &rule.params.patterns {
                let re = Regex::new(pattern)
                    .map_err(|err| format!("rule '{}' invalid regex: {err}", rule.id))?;
                list.push(re);
            }
            compiled_patterns.insert(rule.id.to_ascii_uppercase(), list);
        }
        Ok(Self {
            pack,
            compiled_patterns,
            self_pid,
            states: HashMap::new(),
            dns_cache: HashMap::new(),
            seen_hashes: HashMap::new(),
            auth_failures: HashMap::new(),
            bf_success_by_logon: HashMap::new(),
            recent_process_by_logon: HashMap::new(),
        })
    }

    pub fn rule_pack(&self) -> &RulePack {
        &self.pack
    }

    /// Reconstructs the sliding window (last `window_seconds`) on startup without emitting
    /// duplicate `SuspiciousMark` records for already-committed history.
    pub fn warm_reload<'a>(
        &mut self,
        events: impl IntoIterator<Item = &'a PersistInput>,
        graph: &ProcessGraph,
    ) {
        let collected: Vec<&PersistInput> = events.into_iter().collect();
        let Some(latest_time) = collected.iter().map(|e| e.normalized.event_time).max() else {
            return;
        };
        let cutoff = latest_time - chrono::Duration::seconds(self.pack.scoring.window_seconds);
        for item in collected {
            if item.normalized.event_time < cutoff {
                continue;
            }
            let resolution = Resolution {
                instance_id: item.process_instance_id.clone(),
                parent_id: item.parent_process_instance_id.clone(),
                missing_parent: false,
                ambiguous_pid: false,
                new_instance: false,
            };
            let cmd = item
                .normalized
                .process
                .as_ref()
                .and_then(|p| p.command_line.as_deref());
            let mut out = self.evaluate_readonly(&item.normalized, cmd, graph, &resolution);
            // Mark historical states as already emitted so restart won't spam Suspicious.log.
            if let Some((_, ref mut state)) = out.delta.root_update
                && out.suspicious_behavior_score >= self.pack.scoring.medium_threshold
            {
                state.emitted_revision = state.emitted_revision.max(1);
                state.emitted_rules = state.triggered.keys().cloned().collect();
                state.emitted_severity_rank =
                    severity_rank(self.pack.severity_for(out.suspicious_behavior_score));
            }
            self.commit(out.delta);
        }
    }

    pub fn evaluate_and_commit(
        &mut self,
        event: &Normalized,
        cmdline_for_analysis: Option<&str>,
        graph: &ProcessGraph,
        resolution: &Resolution,
    ) -> EvaluationOutput {
        let mut out = self.evaluate_readonly(event, cmdline_for_analysis, graph, resolution);
        let delta = std::mem::take(&mut out.delta);
        self.commit(delta);
        out
    }

    /// Evaluates one event using copy-on-write for at most 1–2 `ProcessBehaviorState`
    /// entries, returning an `EngineDelta` to commit only after durable storage succeeds.
    pub fn evaluate_readonly(
        &self,
        event: &Normalized,
        cmdline_for_analysis: Option<&str>,
        graph: &ProcessGraph,
        resolution: &Resolution,
    ) -> EvaluationOutput {
        let now = event.event_time;
        let mut delta = EngineDelta {
            prune_at: Some(now),
            ..Default::default()
        };

        // Self-exclusion: ignore crystal-agent.exe itself and its collector child tree.
        if self.self_pid > 0 && graph.is_self_or_descendant(&resolution.instance_id, self.self_pid)
        {
            return neutral_output(resolution, delta);
        }
        if let Some(p) = &event.process
            && self.self_pid > 0
            && (p.pid == self.self_pid || p.ppid == self.self_pid)
        {
            return neutral_output(resolution, delta);
        }

        // Update host-wide DNS cache from Sysmon Event 22 (even if resolved by svchost/Dnscache).
        if let Some(dns) = &event.dns {
            for ip in &dns.resolved_ips {
                delta.dns_entries.push((ip.clone(), now));
            }
        }

        // Track authentication brute-force failures & bidirectional logon_id join.
        if let Some(auth) = &event.authentication {
            return self.evaluate_auth(event, auth, graph, delta);
        }

        let root_id = self.resolve_root_id(event, graph, resolution);
        if root_id.is_empty() {
            return neutral_output(resolution, delta);
        }

        let mut state =
            self.states
                .get(&root_id)
                .cloned()
                .unwrap_or_else(|| ProcessBehaviorState {
                    root_id: root_id.clone(),
                    last_activity: now,
                    ..Default::default()
                });
        state.last_activity = now;
        prune_state(&mut state, now, self.pack.scoring.window_seconds);

        let (link_type, quality) = self.evidence_quality(event, graph, resolution);
        let record_id = event.windows.as_ref().map_or(0, |w| w.record_id);
        let category = category_label(event);
        let (pid, ppid) = event_pids(event, graph, resolution);

        let raw_cmd = cmdline_for_analysis.or_else(|| {
            event
                .process
                .as_ref()
                .and_then(|p| p.command_line.as_deref())
        });
        let canonical_cmd = raw_cmd.map(canonicalize_command_line);

        let mut event_findings = Vec::new();
        let mut newly_matched_rules: Vec<(&RuleDefinition, Vec<String>)> = Vec::new();

        // 1. Secret indicator in command line (compatibility with existing privacy risk rule)
        if event.secret_indicator {
            event_findings.push(Finding {
                finding_id: Uuid::new_v4().to_string(),
                rule_id: "secret_in_commandline".into(),
                points: 35,
                severity: "high".into(),
                reason: "Command line contained credential-like arguments; value was redacted."
                    .into(),
                event_ids: vec![event.event_id.clone()],
                rule_version: Some("1.0".into()),
                group: Some("PRC".into()),
                evidence_quality: Some(link_type.to_owned()),
                effective_points: Some(3.5),
                matched_flags: vec!["[REDACTED]".into()],
            });
        }

        // 2. Process-based rules
        if let Some(p) = &event.process {
            let image_path = p.image_path.as_deref().unwrap_or("");
            let image_path_norm = image_path.replace('/', "\\").to_ascii_lowercase();
            let image_name = p
                .image_name
                .as_deref()
                .or_else(|| image_path.rsplit(['\\', '/']).next())
                .unwrap_or("")
                .to_ascii_lowercase();
            let parent_image_norm = p
                .parent_image
                .as_deref()
                .unwrap_or("")
                .replace('/', "\\")
                .to_ascii_lowercase();
            let parent_name = parent_image_norm
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_owned();
            let is_create = !event.snapshot && p.action.as_deref() == Some("create");
            let is_trusted_path = self.pack.is_trusted_path(&image_path_norm);
            let is_trusted_name = self
                .pack
                .exclusions
                .trusted_image_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&image_name));

            // CTX-ZONE-C
            let mut in_zone_c = false;
            if let Some(rule) = self.pack.rule("CTX-ZONE-C")
                && !is_trusted_path
                && !is_trusted_name
                && rule
                    .params
                    .paths
                    .iter()
                    .any(|frag| image_path_norm.contains(&frag.to_ascii_lowercase()))
            {
                in_zone_c = true;
                newly_matched_rules.push((rule, Vec::new()));
            }

            // CTX-FIRST-SEEN
            if let Some(sha) = p.sha256.as_deref().filter(|s| !s.is_empty()) {
                let sha_low = sha.to_ascii_lowercase();
                if !self.seen_hashes.contains_key(&sha_low) {
                    delta.new_seen_hash = Some((sha_low, now));
                    if let Some(rule) = self.pack.rule("CTX-FIRST-SEEN")
                        && !is_trusted_path
                        && !is_trusted_name
                    {
                        newly_matched_rules.push((rule, Vec::new()));
                    }
                }
            }

            // PRC-01: System binary executed outside standard OS directories
            if let Some(rule) = self.pack.rule("PRC-01")
                && !image_path_norm.is_empty()
                && rule
                    .params
                    .names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&image_name))
            {
                let excluded = rule
                    .params
                    .excluded_prefixes
                    .iter()
                    .any(|pre| image_path_norm.starts_with(&pre.to_ascii_lowercase()));
                let allowed = if image_name == "explorer.exe" {
                    image_path_norm == r"c:\windows\explorer.exe"
                } else {
                    rule.params
                        .allowed_prefixes
                        .iter()
                        .any(|pre| image_path_norm.starts_with(&pre.to_ascii_lowercase()))
                };
                if !excluded && !allowed {
                    newly_matched_rules.push((rule, vec![image_name.clone()]));
                }
            }

            // PRC-02: Core Windows system process created by unexpected parent (create events only)
            if let Some(rule) = self.pack.rule("PRC-02")
                && is_create
                && !parent_name.is_empty()
                && rule
                    .params
                    .names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&image_name))
            {
                let bad_parent = match image_name.as_str() {
                    "svchost.exe" => parent_name != "services.exe",
                    "lsass.exe" | "services.exe" => parent_name != "wininit.exe",
                    "taskhostw.exe" => parent_name != "svchost.exe",
                    _ => false,
                };
                if bad_parent {
                    newly_matched_rules.push((rule, vec![format!("{parent_name}->{image_name}")]));
                }
            }

            // PRC-03: OriginalFileName mismatch for sensitive Windows tools
            if let Some(rule) = self.pack.rule("PRC-03")
                && let Some(orig) = p.original_file_name.as_deref()
            {
                let orig_low = orig.trim().to_ascii_lowercase();
                if !orig_low.is_empty()
                    && !image_name.is_empty()
                    && orig_low != image_name
                    && rule
                        .params
                        .names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(&orig_low))
                {
                    newly_matched_rules.push((rule, vec![format!("{orig_low}!={image_name}")]));
                }
            }

            // PRC-04: Office/PDF -> shell or script engine
            if let Some(rule) = self.pack.rule("PRC-04")
                && !parent_name.is_empty()
                && rule
                    .params
                    .parents
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&parent_name))
                && rule
                    .params
                    .children
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&image_name))
            {
                newly_matched_rules.push((rule, vec![format!("{parent_name}->{image_name}")]));
            }

            // PRC-05: Browser -> script/download utility
            if let Some(rule) = self.pack.rule("PRC-05")
                && !parent_name.is_empty()
                && rule
                    .params
                    .parents
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&parent_name))
                && rule
                    .params
                    .children
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&image_name))
            {
                newly_matched_rules.push((rule, vec![format!("{parent_name}->{image_name}")]));
            }

            // Command-line rules (using canonicalized CMD in RAM)
            if let Some(cmd) = canonical_cmd.as_deref() {
                // CTX-HIDDEN
                if let Some(rule) = self.pack.rule("CTX-HIDDEN")
                    && (rule.params.names.is_empty()
                        || rule
                            .params
                            .names
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(&image_name)))
                    && let Some(patterns) = self.compiled_patterns.get("CTX-HIDDEN")
                {
                    let flags = extract_matched_flags(cmd, patterns);
                    if !flags.is_empty() {
                        newly_matched_rules.push((rule, flags));
                    }
                }

                // PRC-06: LOLBins + curl downloading into Zone C
                if let Some(rule) = self.pack.rule("PRC-06") {
                    let matches_binary = rule.params.names.is_empty()
                        || rule
                            .params
                            .names
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(&image_name));
                    if matches_binary {
                        let mut flags = self
                            .compiled_patterns
                            .get("PRC-06")
                            .map(|pats| extract_matched_flags(cmd, pats))
                            .unwrap_or_default();
                        let cmd_low = cmd.to_ascii_lowercase();
                        if image_name == "curl.exe"
                            && (cmd_low.contains("http://") || cmd_low.contains("https://"))
                            && [
                                r"\users\public\",
                                r"\windows\temp\",
                                r"\appdata\local\temp\",
                                r"\downloads\",
                            ]
                            .iter()
                            .any(|z| cmd_low.contains(z))
                        {
                            flags.push("curl_zone_c_download".into());
                        }
                        if image_name == "rundll32.exe"
                            && [
                                r"\users\public\",
                                r"\windows\temp\",
                                r"\appdata\local\temp\",
                                r"\downloads\",
                            ]
                            .iter()
                            .any(|z| cmd_low.contains(z))
                        {
                            flags.push("rundll32_zone_c".into());
                        }
                        if !flags.is_empty() {
                            newly_matched_rules.push((rule, flags));
                        }
                    }
                }

                // PRC-07: Defense evasion / shadow delete / recovery disable
                if let Some(rule) = self.pack.rule("PRC-07")
                    && let Some(patterns) = self.compiled_patterns.get("PRC-07")
                {
                    let flags = extract_matched_flags(cmd, patterns);
                    if !flags.is_empty() {
                        newly_matched_rules.push((rule, flags));
                    }
                }

                // SYS-01 via schtasks.exe /create pointing to Zone C or LOLBins
                if image_name == "schtasks.exe"
                    && cmd.to_ascii_lowercase().contains("/create")
                    && let Some(rule) = self.pack.rule("SYS-01")
                {
                    let cmd_low = cmd.to_ascii_lowercase();
                    let zone_hit = rule
                        .params
                        .paths
                        .iter()
                        .any(|z| cmd_low.contains(&z.to_ascii_lowercase()));
                    let pat_flags = self
                        .compiled_patterns
                        .get("SYS-01")
                        .map(|pats| extract_matched_flags(cmd, pats))
                        .unwrap_or_default();
                    if zone_hit || !pat_flags.is_empty() {
                        let mut flags = pat_flags;
                        if zone_hit {
                            flags.push("schtasks_zone_c".into());
                        }
                        newly_matched_rules.push((rule, flags));
                    }
                }
            }

            // PRC-08: Discovery burst on the same process tree within window_seconds
            if let Some(rule) = self.pack.rule("PRC-08")
                && is_create
                && rule
                    .params
                    .names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&image_name))
            {
                let win = rule.params.window_seconds.unwrap_or(60);
                let threshold = rule.params.threshold_count.unwrap_or(3);
                state.discovery_hits.insert(image_name.clone(), now);
                state
                    .discovery_hits
                    .retain(|_, seen| (now - *seen).num_seconds() <= win);
                if state.discovery_hits.len() >= threshold {
                    let mut cmds: Vec<String> = state.discovery_hits.keys().cloned().collect();
                    cmds.sort();
                    newly_matched_rules.push((rule, cmds));
                }
            }

            // PRC-09: Zone C + SYSTEM integrity or account
            if let Some(rule) = self.pack.rule("PRC-09")
                && in_zone_c
            {
                let is_system_integrity = p
                    .integrity_level
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("system"));
                let is_system_user = p
                    .user
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains("nt authority\\system"));
                if is_system_integrity || is_system_user {
                    newly_matched_rules.push((rule, vec!["system_in_zone_c".into()]));
                }
            }

            // Bidirectional BF-01 join: process created under a logon_id with recent BF success
            if let Some(logon_id) = p.logon_id.as_deref() {
                delta.logon_process_insert = Some((
                    logon_id.to_owned(),
                    PendingLogonProcess {
                        root_id: root_id.clone(),
                        at: now,
                        pid,
                        ppid,
                    },
                ));
                if let Some(bf) = self.bf_success_by_logon.get(logon_id)
                    && (now - bf.at).num_seconds().abs()
                        <= self.pack.scoring.auth_join_window_seconds
                    && let Some(rule) = self.pack.rule("BF-01")
                {
                    newly_matched_rules.push((
                        rule,
                        vec![format!("logon_id={logon_id};failures={}", bf.failure_count)],
                    ));
                }
            }
        }

        // 3. Network rules (outbound only for NET-01 / NET-02 / CTX-UNCOMMON-PORT)
        if let Some(net) = &event.network
            && net.direction.as_deref() != Some("inbound")
            && let Some(remote_ip_str) = net.remote_ip.as_deref()
            && let Ok(remote_ip) = remote_ip_str.parse::<IpAddr>()
        {
            let remote_canonical = canonical_ip(remote_ip);
            let trusted_ip = self
                .pack
                .exclusions
                .trusted_remote_ips
                .iter()
                .any(|ip| ip == &remote_canonical);

            if !trusted_ip && !remote_ip.is_loopback() && !remote_ip.is_unspecified() {
                // CTX-UNCOMMON-PORT
                if let Some(rule) = self.pack.rule("CTX-UNCOMMON-PORT")
                    && rule.params.ports.contains(&net.remote_port)
                {
                    newly_matched_rules.push((rule, vec![format!("port:{}", net.remote_port)]));
                }

                // NET-01: Conservative Direct-IP (public IP, non-web/DNS port, absent from host-wide DNS cache)
                if let Some(rule) = self.pack.rule("NET-01")
                    && is_public_ip(remote_ip)
                    && !rule.params.excluded_ports.contains(&net.remote_port)
                    && !self
                        .pack
                        .exclusions
                        .ignored_ports
                        .contains(&net.remote_port)
                {
                    let resolved_recently =
                        self.dns_cache.get(&remote_canonical).is_some_and(|seen| {
                            (now - *seen).num_seconds().abs()
                                <= self.pack.scoring.dns_cache_ttl_seconds
                        });
                    if !resolved_recently {
                        newly_matched_rules.push((
                            rule,
                            vec![format!("{remote_canonical}:{}", net.remote_port)],
                        ));
                    }
                }

                // NET-02: Internal LAN admin-port lateral scan
                if let Some(rule) = self.pack.rule("NET-02")
                    && is_private_lan_ip(remote_ip)
                    && rule.params.ports.contains(&net.remote_port)
                {
                    let win = rule.params.window_seconds.unwrap_or(60);
                    let threshold = rule.params.threshold_count.unwrap_or(5);
                    state
                        .lan_admin_targets
                        .insert(remote_canonical.clone(), now);
                    state
                        .lan_admin_targets
                        .retain(|_, seen| (now - *seen).num_seconds() <= win);
                    if state.lan_admin_targets.len() >= threshold {
                        newly_matched_rules.push((
                            rule,
                            vec![format!(
                                "targets={};port={}",
                                state.lan_admin_targets.len(),
                                net.remote_port
                            )],
                        ));
                    }
                }
            }
        }

        // 4. Service installation rule (System Event 7045)
        if let Some(svc) = &event.service
            && let Some(rule) = self.pack.rule("SYS-01")
            && let Some(path) = svc.image_path.as_deref()
        {
            let canonical_path = canonicalize_command_line(path);
            let path_low = canonical_path.replace('/', "\\").to_ascii_lowercase();
            let zone_hit = rule
                .params
                .paths
                .iter()
                .any(|z| path_low.contains(&z.to_ascii_lowercase()));
            let pat_flags = self
                .compiled_patterns
                .get("SYS-01")
                .map(|pats| extract_matched_flags(&canonical_path, pats))
                .unwrap_or_default();
            if zone_hit || !pat_flags.is_empty() {
                let mut flags = pat_flags;
                if let Some(name) = svc.service_name.as_deref() {
                    flags.push(format!("service:{name}"));
                }
                newly_matched_rules.push((rule, flags));
            }
        }

        // 5. Optional Sysmon 8/10/11/13 OS operation rules
        if let Some(op) = &event.os_op {
            match op.kind.as_str() {
                "process_access" => {
                    if let Some(rule) = self.pack.rule("SYS-02")
                        && let Some(target) = op.target_image.as_deref()
                    {
                        let target_name = target.rsplit(['\\', '/']).next().unwrap_or("");
                        let mask = op.granted_access.as_deref().unwrap_or("");
                        if rule
                            .params
                            .names
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(target_name))
                            && rule
                                .params
                                .granted_access_masks
                                .iter()
                                .any(|m| m.eq_ignore_ascii_case(mask))
                        {
                            newly_matched_rules.push((rule, vec![format!("{target_name}:{mask}")]));
                        }
                    }
                }
                "create_remote_thread" => {
                    if let Some(rule) = self.pack.rule("SYS-03")
                        && let Some(target) = op.target_image.as_deref()
                    {
                        let src_trusted = event
                            .process
                            .as_ref()
                            .and_then(|p| p.image_path.as_deref())
                            .is_some_and(|p| self.pack.is_trusted_path(p));
                        let target_name = target.rsplit(['\\', '/']).next().unwrap_or("");
                        if !src_trusted
                            && rule
                                .params
                                .names
                                .iter()
                                .any(|n| n.eq_ignore_ascii_case(target_name))
                        {
                            newly_matched_rules
                                .push((rule, vec![format!("inject->{target_name}")]));
                        }
                    }
                }
                "registry_set" => {
                    if let Some(rule) = self.pack.rule("SYS-04")
                        && let Some(obj) = op.target_path.as_deref()
                    {
                        let obj_low = obj.replace('/', "\\").to_ascii_lowercase();
                        if rule
                            .params
                            .registry_keys
                            .iter()
                            .any(|k| obj_low.contains(&k.to_ascii_lowercase()))
                        {
                            let details_low = op
                                .details
                                .as_deref()
                                .unwrap_or("")
                                .replace('/', "\\")
                                .to_ascii_lowercase();
                            let suspicious_target = [
                                r"\users\public\",
                                r"\windows\temp\",
                                r"\appdata\local\temp\",
                                r"\downloads\",
                                "powershell",
                                "cmd.exe",
                                "mshta",
                                "wscript",
                            ]
                            .iter()
                            .any(|m| details_low.contains(m));
                            if suspicious_target {
                                newly_matched_rules.push((rule, vec!["autorun_key".into()]));
                            }
                        }
                    }
                }
                "file_create" => {
                    if let Some(rule) = self.pack.rule("SYS-05")
                        && let Some(target) = op.target_path.as_deref()
                    {
                        let target_low = target.replace('/', "\\").to_ascii_lowercase();
                        let path_hit = rule
                            .params
                            .paths
                            .iter()
                            .any(|p| target_low.contains(&p.to_ascii_lowercase()));
                        let ext_hit = rule
                            .params
                            .extensions
                            .iter()
                            .any(|e| target_low.ends_with(&e.to_ascii_lowercase()));
                        if path_hit && ext_hit {
                            newly_matched_rules.push((rule, vec!["startup_drop".into()]));
                        }
                    }
                }
                _ => {}
            }
        }

        // Insert/refresh unique triggered rules on this process tree state.
        for (rule, flags) in newly_matched_rules {
            let key = rule.id.to_ascii_uppercase();
            let entry = TriggeredRule {
                rule_id: rule.id.clone(),
                rule_version: rule.version.clone(),
                group: rule.group,
                base_points: rule.points,
                quality,
                link_type: link_type.to_owned(),
                tag: rule
                    .tag
                    .clone()
                    .unwrap_or_else(|| rule.id.to_ascii_lowercase()),
                summary: rule.summary.clone(),
                event_id: event.event_id.clone(),
                event_time: now,
                pid,
                ppid,
                category: category.to_owned(),
                record_id,
                matched_flags: flags.clone(),
            };
            let preserved_quality = state
                .triggered
                .get(&key)
                .map_or(quality, |prev| prev.quality.max(quality));
            let mut merged = entry;
            merged.quality = preserved_quality;
            if preserved_quality >= self.pack.scoring.observed_quality {
                merged.link_type = "OBSERVED".into();
            }
            state.triggered.insert(key, merged);

            event_findings.push(Finding {
                finding_id: Uuid::new_v4().to_string(),
                rule_id: rule.id.clone(),
                points: (rule.points * 10.0).round() as i32,
                severity: self.pack.severity_for(rule.points).to_owned(),
                reason: rule.summary.clone(),
                event_ids: vec![event.event_id.clone()],
                rule_version: Some(rule.version.clone()),
                group: Some(rule.group.as_str().to_owned()),
                evidence_quality: Some(link_type.to_owned()),
                effective_points: Some(round_1(rule.points * quality)),
                matched_flags: flags,
            });
        }

        let (score_10, diversity_bonus, contributions) = self.compute_tree_score(&state, now);
        let severity = self.pack.severity_for(score_10).to_owned();
        let suspicious_mark = self.maybe_build_mark(
            &mut state,
            event,
            graph,
            resolution,
            score_10,
            diversity_bonus,
            &severity,
            contributions,
        );

        let score_100 = (score_10 * 10.0).round().clamp(0.0, 100.0) as i32;
        let assessment = Assessment {
            assessment_id: Uuid::new_v4().to_string(),
            score: score_100,
            severity: severity.clone(),
            confidence: quality,
            track: matches!(severity.as_str(), "medium" | "high" | "critical"),
            findings: event_findings,
        };

        delta.root_update = Some((root_id, state));
        EvaluationOutput {
            assessment,
            suspicious_behavior_score: score_10,
            suspicious_mark,
            delta,
        }
    }

    pub fn commit(&mut self, delta: EngineDelta) {
        if let Some((root_id, state)) = delta.root_update {
            self.states.insert(root_id, state);
        }
        if let Some((root_id, state)) = delta.secondary_root_update {
            self.states.insert(root_id, state);
        }
        for (ip, ts) in delta.dns_entries {
            self.dns_cache.insert(ip, ts);
        }
        if let Some((sha, ts)) = delta.new_seen_hash {
            self.seen_hashes.entry(sha).or_insert(ts);
        }
        if let Some((key, window)) = delta.auth_failure_update {
            self.auth_failures.insert(key, window);
        }
        if let Some((logon_id, success)) = delta.auth_success_insert {
            self.bf_success_by_logon.insert(logon_id, success);
        }
        if let Some((logon_id, proc_ref)) = delta.logon_process_insert {
            self.recent_process_by_logon.insert(logon_id, proc_ref);
        }
        if let Some(now) = delta.prune_at {
            self.prune_global_tables(now);
        }
    }

    fn evaluate_auth(
        &self,
        event: &Normalized,
        auth: &crate::Model::AuthenticationFacts,
        graph: &ProcessGraph,
        mut delta: EngineDelta,
    ) -> EvaluationOutput {
        let now = event.event_time;
        let record_id = event.windows.as_ref().map_or(0, |w| w.record_id);
        let auth_key = format!(
            "{}|{}",
            auth.target_account
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            auth.source_ip.as_deref().unwrap_or("")
        );
        // Ignore pure local console failures (LogonType 2) for network brute force correlation.
        let is_remote_class = matches!(auth.logon_type, Some(3 | 8 | 10))
            || auth.remote_interactive
            || auth.established_network_session;

        if auth.outcome == AuthenticationOutcome::Failure && is_remote_class {
            let mut win = self
                .auth_failures
                .get(&auth_key)
                .cloned()
                .unwrap_or_default();
            win.failures.push(now);
            win.failures.retain(|ts| (now - *ts).num_seconds() <= 300);
            delta.auth_failure_update = Some((auth_key, win));
            return neutral_output(&Resolution::default(), delta);
        }

        if auth.outcome == AuthenticationOutcome::Success
            && is_remote_class
            && let Some(logon_id) = crate::Normalize::normalize_logon_id(auth.logon_id.clone())
        {
            let recent_failures = self.auth_failures.get(&auth_key).map_or(0, |win| {
                win.failures
                    .iter()
                    .filter(|ts| (now - **ts).num_seconds().abs() <= 300)
                    .count()
            });
            if recent_failures >= 5 {
                delta.auth_success_insert = Some((
                    logon_id.clone(),
                    PendingAuthSuccess {
                        at: now,
                        failure_count: recent_failures,
                    },
                ));

                // Bidirectional join: if a process with this logon_id already arrived slightly
                // earlier due to channel round-robin, attach BF-01 to its existing tree now!
                if let Some(proc_ref) = self.recent_process_by_logon.get(&logon_id)
                    && (now - proc_ref.at).num_seconds().abs()
                        <= self.pack.scoring.auth_join_window_seconds
                    && let Some(rule) = self.pack.rule("BF-01")
                {
                    let mut state =
                        self.states
                            .get(&proc_ref.root_id)
                            .cloned()
                            .unwrap_or_else(|| ProcessBehaviorState {
                                root_id: proc_ref.root_id.clone(),
                                last_activity: now,
                                ..Default::default()
                            });
                    state.last_activity = now;
                    prune_state(&mut state, now, self.pack.scoring.window_seconds);
                    state.triggered.insert(
                        "BF-01".into(),
                        TriggeredRule {
                            rule_id: rule.id.clone(),
                            rule_version: rule.version.clone(),
                            group: rule.group,
                            base_points: rule.points,
                            quality: self.pack.scoring.observed_quality,
                            link_type: "OBSERVED".into(),
                            tag: rule.tag.clone().unwrap_or_else(|| "bf_success".into()),
                            summary: rule.summary.clone(),
                            event_id: event.event_id.clone(),
                            event_time: now,
                            pid: proc_ref.pid,
                            ppid: proc_ref.ppid,
                            category: "Auth".into(),
                            record_id,
                            matched_flags: vec![format!(
                                "logon_id={logon_id};failures={recent_failures}"
                            )],
                        },
                    );
                    let (score_10, diversity_bonus, contributions) =
                        self.compute_tree_score(&state, now);
                    let severity = self.pack.severity_for(score_10).to_owned();
                    let synthetic_res = Resolution {
                        instance_id: proc_ref.root_id.clone(),
                        ..Default::default()
                    };
                    let mark = self.maybe_build_mark(
                        &mut state,
                        event,
                        graph,
                        &synthetic_res,
                        score_10,
                        diversity_bonus,
                        &severity,
                        contributions,
                    );
                    delta.secondary_root_update = Some((proc_ref.root_id.clone(), state));
                    return EvaluationOutput {
                        assessment: Assessment {
                            assessment_id: Uuid::new_v4().to_string(),
                            score: (score_10 * 10.0).round().clamp(0.0, 100.0) as i32,
                            severity: severity.clone(),
                            confidence: 1.0,
                            track: matches!(severity.as_str(), "medium" | "high" | "critical"),
                            findings: vec![Finding {
                                finding_id: Uuid::new_v4().to_string(),
                                rule_id: rule.id.clone(),
                                points: (rule.points * 10.0).round() as i32,
                                severity,
                                reason: rule.summary.clone(),
                                event_ids: vec![event.event_id.clone()],
                                rule_version: Some(rule.version.clone()),
                                group: Some("BF".into()),
                                evidence_quality: Some("OBSERVED".into()),
                                effective_points: Some(rule.points),
                                matched_flags: vec![format!("failures={recent_failures}")],
                            }],
                        },
                        suspicious_behavior_score: score_10,
                        suspicious_mark: mark,
                        delta,
                    };
                }
            }
        }

        neutral_output(&Resolution::default(), delta)
    }

    fn resolve_root_id(
        &self,
        event: &Normalized,
        graph: &ProcessGraph,
        resolution: &Resolution,
    ) -> String {
        if !resolution.instance_id.is_empty() {
            return graph.bounded_root_of(&resolution.instance_id, |name| {
                self.pack.is_root_stopper(name)
            });
        }
        if let Some(svc) = &event.service {
            let name = svc
                .service_name
                .as_deref()
                .unwrap_or(&event.event_id)
                .to_ascii_lowercase();
            return format!("service:{name}");
        }
        String::new()
    }

    fn evidence_quality(
        &self,
        event: &Normalized,
        graph: &ProcessGraph,
        resolution: &Resolution,
    ) -> (&'static str, f64) {
        let has_guid = event
            .process
            .as_ref()
            .and_then(|p| p.process_guid.as_deref())
            .is_some_and(|g| !g.trim().is_empty())
            || event
                .network
                .as_ref()
                .and_then(|n| n.process_guid.as_deref())
                .is_some_and(|g| !g.trim().is_empty());
        let confirmed_slot = graph
            .slot_metadata(&resolution.instance_id)
            .is_some_and(|m| m.confirmed);
        let is_service = event.service.is_some();
        if !event.snapshot && (has_guid || confirmed_slot || is_service) {
            ("OBSERVED", self.pack.scoring.observed_quality)
        } else {
            ("INFERRED", self.pack.scoring.inferred_quality)
        }
    }

    fn compute_tree_score(
        &self,
        state: &ProcessBehaviorState,
        now: DateTime<Utc>,
    ) -> (f64, f64, Vec<MatchedRuleContribution>) {
        let s = &self.pack.scoring;
        let ln2 = std::f64::consts::LN_2;
        let mut sum = 0.0;
        let mut active_groups = HashSet::new();
        let mut contributions = Vec::with_capacity(state.triggered.len());

        let mut rules: Vec<&TriggeredRule> = state.triggered.values().collect();
        rules.sort_by(|a, b| {
            a.event_time
                .cmp(&b.event_time)
                .then(a.rule_id.cmp(&b.rule_id))
        });

        for r in rules {
            let dt = (now - r.event_time).num_seconds().max(0) as f64;
            let decay = (-ln2 * dt / s.half_life_seconds).exp();
            let effective = round_1(r.base_points * r.quality * decay);
            sum += r.base_points * r.quality * decay;
            if r.base_points >= s.diversity_min_weight
                && (now - r.event_time).num_seconds().max(0) <= s.diversity_window_seconds
            {
                active_groups.insert(r.group);
            }
            contributions.push(MatchedRuleContribution {
                rule_id: r.rule_id.clone(),
                rule_version: r.rule_version.clone(),
                group: r.group.as_str().to_owned(),
                base_points: r.base_points,
                effective_points: effective,
                link_type: r.link_type.clone(),
                event_id: r.event_id.clone(),
                matched_flags: r.matched_flags.clone(),
            });
        }

        let diversity_bonus = match active_groups.len() {
            0 | 1 => 0.0,
            2 => s.diversity_bonus_two,
            _ => s.diversity_bonus_three,
        };
        let total = round_1(sum + diversity_bonus).min(10.0);
        (total, diversity_bonus, contributions)
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_build_mark(
        &self,
        state: &mut ProcessBehaviorState,
        event: &Normalized,
        graph: &ProcessGraph,
        resolution: &Resolution,
        score_10: f64,
        diversity_bonus: f64,
        severity: &str,
        contributions: Vec<MatchedRuleContribution>,
    ) -> Option<SuspiciousMark> {
        if score_10 < self.pack.scoring.medium_threshold || contributions.is_empty() {
            return None;
        }
        let current_rules: BTreeSet<String> = state.triggered.keys().cloned().collect();
        let rank = severity_rank(severity);
        let has_new_rule = current_rules
            .iter()
            .any(|r| !state.emitted_rules.contains(r));
        let escalated = rank > state.emitted_severity_rank;
        if state.emitted_revision > 0 && !has_new_rule && !escalated {
            return None;
        }

        state.emitted_revision = state.emitted_revision.saturating_add(1);
        state.emitted_rules = current_rules;
        state.emitted_severity_rank = state.emitted_severity_rank.max(rank);

        let primary_rule = state
            .triggered
            .values()
            .max_by(|a, b| {
                a.base_points
                    .partial_cmp(&b.base_points)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(a.event_time.cmp(&b.event_time))
            })
            .cloned()?;

        let mut tags = Vec::new();
        let mut summaries = Vec::new();
        let mut evidence_refs = Vec::new();
        let mut seen_events = HashSet::new();
        let mut sorted: Vec<&TriggeredRule> = state.triggered.values().collect();
        sorted.sort_by(|a, b| {
            a.event_time
                .cmp(&b.event_time)
                .then(a.rule_id.cmp(&b.rule_id))
        });
        for r in sorted {
            if !tags.contains(&r.tag) {
                tags.push(r.tag.clone());
            }
            if !summaries.contains(&r.summary) && summaries.len() < 3 {
                summaries.push(r.summary.clone());
            }
            if seen_events.insert(r.event_id.clone()) {
                evidence_refs.push(EvidenceRef {
                    event_id: r.event_id.clone(),
                    pid: r.pid,
                    ppid: r.ppid,
                    category: r.category.clone(),
                    record_id: r.record_id,
                    link_type: r.link_type.clone(),
                });
            }
        }

        let target_instance = if !resolution.instance_id.is_empty() {
            resolution.instance_id.as_str()
        } else {
            state.root_id.as_str()
        };
        let meta = graph.slot_metadata(target_instance);
        let proc_summary = SuspiciousProcessSummary {
            pid: event
                .process
                .as_ref()
                .map(|p| p.pid)
                .filter(|pid| *pid > 0)
                .or_else(|| meta.as_ref().map(|m| m.pid))
                .unwrap_or(0),
            ppid: event
                .process
                .as_ref()
                .map(|p| p.ppid)
                .filter(|ppid| *ppid > 0)
                .or_else(|| meta.as_ref().map(|m| m.ppid))
                .unwrap_or(0),
            image_name: event
                .process
                .as_ref()
                .and_then(|p| p.image_name.clone())
                .or_else(|| meta.as_ref().and_then(|m| m.image_name.clone())),
            image_path: event
                .process
                .as_ref()
                .and_then(|p| p.image_path.clone())
                .or_else(|| meta.as_ref().and_then(|m| m.image_path.clone()))
                .or_else(|| event.service.as_ref().and_then(|s| s.image_path.clone())),
            parent_image: event
                .process
                .as_ref()
                .and_then(|p| p.parent_image.clone())
                .or_else(|| meta.as_ref().and_then(|m| m.parent_image.clone())),
            process_instance_id: target_instance.to_owned(),
            parent_process_instance_id: if !resolution.parent_id.is_empty() {
                resolution.parent_id.clone()
            } else {
                meta.as_ref()
                    .map(|m| m.parent_id.clone())
                    .unwrap_or_default()
            },
            sha256: event
                .process
                .as_ref()
                .and_then(|p| p.sha256.clone())
                .or_else(|| meta.as_ref().and_then(|m| m.sha256.clone())),
            logon_id: event
                .process
                .as_ref()
                .and_then(|p| p.logon_id.clone())
                .or_else(|| meta.as_ref().and_then(|m| m.logon_id.clone())),
        };

        let rule_label = if state.triggered.len() >= 2 && diversity_bonus > 0.0 {
            format!("CHAIN-{}", primary_rule.rule_id)
        } else {
            primary_rule.rule_id.clone()
        };
        let dedupe_key = format!("suspicious:{}:rev{}", state.root_id, state.emitted_revision);
        let mark_id = format!(
            "mk-{}",
            &Uuid::new_v5(&Uuid::NAMESPACE_OID, dedupe_key.as_bytes())
                .simple()
                .to_string()[..12]
        );

        Some(SuspiciousMark {
            mark_id,
            dedupe_key,
            detected_at: Utc::now(),
            event_time: event.event_time,
            agent_id: event.agent_id.clone(),
            status: "SUSPICIOUS".into(),
            suspicious_behavior_score: score_10,
            severity: severity.to_owned(),
            rule_id: rule_label,
            rule_version: self.pack.version.clone(),
            tags,
            summary: summaries.join("; "),
            matched_rules: contributions,
            diversity_bonus,
            root_process_instance_id: state.root_id.clone(),
            process: proc_summary,
            lineage: graph.lineage_of(target_instance, 8),
            evidence_refs,
        })
    }

    fn prune_global_tables(&mut self, now: DateTime<Utc>) {
        let win = self.pack.scoring.window_seconds;
        self.states
            .retain(|_, s| (now - s.last_activity).num_seconds() <= win);
        let dns_ttl = self.pack.scoring.dns_cache_ttl_seconds;
        if self.dns_cache.len() > MAX_DNS_CACHE {
            self.dns_cache
                .retain(|_, ts| (now - *ts).num_seconds() <= dns_ttl);
        }
        if self.seen_hashes.len() > MAX_SEEN_HASHES {
            let cutoff = now - chrono::Duration::days(7);
            self.seen_hashes.retain(|_, ts| *ts >= cutoff);
        }
        if self.auth_failures.len() > MAX_AUTH_TRACKERS {
            self.auth_failures
                .retain(|_, w| w.failures.iter().any(|ts| (now - *ts).num_seconds() <= 300));
        }
        let join_win = self.pack.scoring.auth_join_window_seconds * 2;
        self.bf_success_by_logon
            .retain(|_, v| (now - v.at).num_seconds() <= join_win);
        self.recent_process_by_logon
            .retain(|_, v| (now - v.at).num_seconds() <= join_win);
    }
}

fn prune_state(state: &mut ProcessBehaviorState, now: DateTime<Utc>, window_seconds: i64) {
    state
        .triggered
        .retain(|_, r| (now - r.event_time).num_seconds() <= window_seconds);
    state
        .discovery_hits
        .retain(|_, ts| (now - *ts).num_seconds() <= window_seconds);
    state
        .lan_admin_targets
        .retain(|_, ts| (now - *ts).num_seconds() <= window_seconds);
}

fn neutral_output(resolution: &Resolution, delta: EngineDelta) -> EvaluationOutput {
    EvaluationOutput {
        assessment: Assessment {
            assessment_id: Uuid::new_v4().to_string(),
            score: 0,
            severity: "info".into(),
            confidence: if resolution.instance_id.is_empty() {
                0.8
            } else {
                1.0
            },
            track: false,
            findings: Vec::new(),
        },
        suspicious_behavior_score: 0.0,
        suspicious_mark: None,
        delta,
    }
}

fn round_1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn category_label(event: &Normalized) -> &'static str {
    if event.authentication.is_some() || event.rdp.is_some() {
        "Auth"
    } else if event.network.is_some()
        && !event
            .windows
            .as_ref()
            .is_some_and(|w| w.channel.to_ascii_lowercase().contains("sysmon"))
    {
        "Network"
    } else {
        "Sysmon"
    }
}

fn event_pids(event: &Normalized, graph: &ProcessGraph, resolution: &Resolution) -> (i64, i64) {
    let meta = graph.slot_metadata(&resolution.instance_id);
    let pid = event
        .process
        .as_ref()
        .map(|p| p.pid)
        .filter(|v| *v > 0)
        .or_else(|| event.network.as_ref().map(|n| n.pid).filter(|v| *v > 0))
        .or_else(|| meta.as_ref().map(|m| m.pid))
        .unwrap_or(0);
    let ppid = event
        .process
        .as_ref()
        .map(|p| p.ppid)
        .filter(|v| *v > 0)
        .or_else(|| meta.as_ref().map(|m| m.ppid))
        .unwrap_or(0);
    (pid, ppid)
}

fn canonical_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private() || v4.is_link_local();
            }
            v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_private_lan_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return !v4.is_broadcast();
            }
            true
        }
    }
}

/// Replays local `.xml`, `.jsonl`, or directory samples through `Normalize -> ProcessGraph -> BehaviorEngine`
/// to calibrate rule weights and false-positive rates without mutating production storage.
pub fn replay_behavior_path(path: &Path, cfg: &Config) -> Result<ReplayCalibrationSummary, String> {
    let pack = cfg.load_rule_pack()?;
    let version = pack.version.clone();
    let mut engine = BehaviorEngine::new(pack, 0)?;
    let mut graph = ProcessGraph::default();
    let mut events = load_replay_events(path, cfg)?;
    events.sort_by_key(|(ev, _)| ev.event_time);

    let mut rule_hit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut marks = Vec::new();
    let total = events.len();

    for (ev, transient_cmd) in events {
        let resolution = graph.observe(&ev);
        let out = engine.evaluate_and_commit(&ev, transient_cmd.as_deref(), &graph, &resolution);
        for f in &out.assessment.findings {
            *rule_hit_counts.entry(f.rule_id.clone()).or_insert(0) += 1;
        }
        if let Some(mark) = out.suspicious_mark {
            *severity_counts.entry(mark.severity.clone()).or_insert(0) += 1;
            marks.push(mark);
        }
    }

    Ok(ReplayCalibrationSummary {
        rule_pack_version: version,
        events_replayed: total,
        suspicious_marks_emitted: marks.len(),
        rule_hit_counts,
        severity_counts,
        marks,
    })
}

fn load_replay_events(
    path: &Path,
    cfg: &Config,
) -> Result<Vec<(Normalized, Option<String>)>, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    if path.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                    matches!(ext.to_ascii_lowercase().as_str(), "xml" | "jsonl" | "log")
                })
            {
                files.push(p);
            }
        }
        files.sort();
    } else if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        return Err(format!("replay path not found: {}", path.display()));
    }

    let mut out = Vec::new();
    for (file_idx, file_path) in files.iter().enumerate() {
        let text = fs::read_to_string(file_path)
            .map_err(|e| format!("failed reading '{}': {e}", file_path.display()))?;
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "xml" {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event_time = crate::Normalize::event_metadata(trimmed)
                .ok()
                .and_then(|(_, _, ts)| ts)
                .unwrap_or_else(Utc::now);
            let transient_cmd = crate::Normalize::parse_event_xml(trimmed)
                .ok()
                .and_then(|(_, data)| data.get("CommandLine").cloned())
                .map(|c| crate::Privacy::redact(&c).0);
            let raw = RawEnvelope {
                event_id: format!("replay-xml-{file_idx}"),
                agent_id: "replay".into(),
                source: "replay.xml".into(),
                source_event_key: format!("replay.xml|{file_idx}"),
                event_time,
                observed_at: event_time,
                schema_version: 1,
                kind: "winevent".into(),
                xml: Some(trimmed.to_owned()),
                ..Default::default()
            };
            let norm = crate::Normalize::normalize(&raw, cfg)?;
            out.push((
                norm,
                if cfg.collect_command_line {
                    None
                } else {
                    transient_cmd
                },
            ));
        } else {
            for (line_idx, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let value: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                    format!(
                        "invalid JSON in '{}' line {}: {e}",
                        file_path.display(),
                        line_idx + 1
                    )
                })?;
                if let Some(norm_val) = value.get("normalized") {
                    let norm: Normalized =
                        serde_json::from_value(norm_val.clone()).map_err(|e| {
                            format!("invalid normalized record line {}: {e}", line_idx + 1)
                        })?;
                    out.push((norm, None));
                } else if value.get("xml").is_some() || value.get("payload").is_some() {
                    let raw: RawEnvelope = serde_json::from_value(value)
                        .map_err(|e| format!("invalid raw envelope line {}: {e}", line_idx + 1))?;
                    let norm = crate::Normalize::normalize(&raw, cfg)?;
                    out.push((norm, None));
                } else if value.get("event_id").is_some() && value.get("event_time").is_some() {
                    let norm: Normalized = serde_json::from_value(value).map_err(|e| {
                        format!("invalid normalized event line {}: {e}", line_idx + 1)
                    })?;
                    out.push((norm, None));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Model::{
        AuthenticationEvidence, AuthenticationFacts, DnsFacts, NetworkFacts, OsOpFacts,
        ProcessFacts, ServiceFacts, WindowsFacts,
    };

    fn engine(self_pid: i64) -> BehaviorEngine {
        BehaviorEngine::new(RulePack::embedded_default().unwrap(), self_pid).unwrap()
    }

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_000_000 + secs, 0).unwrap()
    }

    fn sysmon_proc(
        id: &str,
        secs: i64,
        pid: i64,
        guid: &str,
        ppid: i64,
        parent_guid: &str,
        image: &str,
        parent_image: &str,
        cmd: Option<&str>,
    ) -> Normalized {
        Normalized {
            event_id: id.into(),
            agent_id: "host-1".into(),
            event_type: "process".into(),
            source: "Microsoft-Windows-Sysmon/Operational".into(),
            source_event_key: format!("Sysmon|{id}"),
            event_time: t(secs),
            observed_at: t(secs),
            schema_version: 1,
            windows: Some(WindowsFacts {
                provider: "Microsoft-Windows-Sysmon".into(),
                channel: "Microsoft-Windows-Sysmon/Operational".into(),
                event_code: 1,
                record_id: secs,
                ..Default::default()
            }),
            process: Some(ProcessFacts {
                pid,
                ppid,
                process_guid: Some(guid.into()),
                parent_process_guid: (!parent_guid.is_empty()).then(|| parent_guid.into()),
                image_path: Some(image.into()),
                image_name: image.rsplit('\\').next().map(str::to_owned),
                parent_image: Some(parent_image.into()),
                command_line: cmd.map(str::to_owned),
                action: Some("create".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn downloads_installer_alone_does_not_alert_and_sibling_apps_stay_isolated() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();

        // Explorer spawns two unrelated apps: Downloads installer & another app connecting to raw IP.
        let explorer = sysmon_proc(
            "e0",
            0,
            1200,
            "11111111-1111-1111-1111-111111111111",
            980,
            "",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\userinit.exe",
            None,
        );
        let res0 = graph.observe(&explorer);
        assert!(
            eng.evaluate_and_commit(&explorer, None, &graph, &res0)
                .suspicious_mark
                .is_none()
        );

        let installer = sysmon_proc(
            "e1",
            10,
            4001,
            "22222222-2222-2222-2222-222222222222",
            1200,
            "11111111-1111-1111-1111-111111111111",
            r"C:\Users\Alice\Downloads\setup.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let res1 = graph.observe(&installer);
        let out1 = eng.evaluate_and_commit(&installer, None, &graph, &res1);
        assert_eq!(out1.suspicious_behavior_score, 1.5);
        assert!(
            out1.suspicious_mark.is_none(),
            "zone_c alone must stay below 4.0"
        );

        // Sibling app under same explorer.exe opens raw public non-web connection: must NOT merge with setup.exe!
        let sibling = sysmon_proc(
            "e2",
            15,
            4002,
            "33333333-3333-3333-3333-333333333333",
            1200,
            "11111111-1111-1111-1111-111111111111",
            r"C:\Program Files\ChatApp\chat.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let res2 = graph.observe(&sibling);
        eng.evaluate_and_commit(&sibling, None, &graph, &res2);

        let net = Normalized {
            event_id: "e3".into(),
            agent_id: "host-1".into(),
            event_type: "network".into(),
            source: "Microsoft-Windows-Sysmon/Operational".into(),
            event_time: t(20),
            observed_at: t(20),
            network: Some(NetworkFacts {
                protocol: "tcp".into(),
                direction: Some("outbound".into()),
                remote_ip: Some("198.51.100.10".into()),
                remote_port: 8443,
                pid: 4002,
                process_guid: Some("33333333-3333-3333-3333-333333333333".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let res3 = graph.observe(&net);
        let out3 = eng.evaluate_and_commit(&net, None, &graph, &res3);
        assert_eq!(out3.suspicious_behavior_score, 1.5);
        assert!(out3.suspicious_mark.is_none());
    }

    #[test]
    fn zone_c_plus_direct_ip_and_discovery_burst_escalates_and_dedupes() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();

        let root_proc = sysmon_proc(
            "e101",
            0,
            4820,
            "22222222-2222-2222-2222-222222222222",
            1200,
            "",
            r"C:\Users\Public\updater.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let r1 = graph.observe(&root_proc);
        let o1 = eng.evaluate_and_commit(&root_proc, None, &graph, &r1);
        assert_eq!(o1.suspicious_behavior_score, 1.5);
        assert!(o1.suspicious_mark.is_none());

        // 10s later: outbound direct IP on non-web port (NET-01=1.5 + diversity=1.5 => ~4.5 => medium)
        let net = Normalized {
            event_id: "e102".into(),
            agent_id: "host-1".into(),
            event_type: "network".into(),
            source: "Microsoft-Windows-Sysmon/Operational".into(),
            event_time: t(10),
            observed_at: t(10),
            windows: Some(WindowsFacts {
                channel: "Microsoft-Windows-Sysmon/Operational".into(),
                event_code: 3,
                record_id: 88425,
                ..Default::default()
            }),
            network: Some(NetworkFacts {
                protocol: "tcp".into(),
                direction: Some("outbound".into()),
                remote_ip: Some("198.51.100.77".into()),
                remote_port: 8443,
                pid: 4820,
                process_guid: Some("22222222-2222-2222-2222-222222222222".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let r2 = graph.observe(&net);
        let o2 = eng.evaluate_and_commit(&net, None, &graph, &r2);
        assert!(o2.suspicious_behavior_score >= 4.0);
        let mark1 = o2.suspicious_mark.expect("must emit medium mark");
        assert_eq!(mark1.severity, "medium");
        assert_eq!(mark1.process.pid, 4820);
        assert_eq!(mark1.process.ppid, 1200);
        assert!(mark1.dedupe_key.ends_with(":rev1"));

        // Repeating the exact same direct IP connection must NOT spam a duplicate mark.
        let mut net_repeat = net.clone();
        net_repeat.event_id = "e103".into();
        net_repeat.event_time = t(15);
        let r2b = graph.observe(&net_repeat);
        assert!(
            eng.evaluate_and_commit(&net_repeat, None, &graph, &r2b)
                .suspicious_mark
                .is_none()
        );

        // Spawn 3 distinct discovery commands under updater.exe within 60s -> PRC-08 (+4.5) -> high/critical rev2!
        let mut final_mark = None;
        for (idx, bin) in ["whoami.exe", "ipconfig.exe", "nltest.exe"]
            .iter()
            .enumerate()
        {
            let child = sysmon_proc(
                &format!("e11{idx}"),
                20 + idx as i64 * 5,
                5100 + idx as i64,
                &format!("44444444-4444-4444-4444-44444444444{idx}"),
                4820,
                "22222222-2222-2222-2222-222222222222",
                &format!(r"C:\Windows\System32\{bin}"),
                r"C:\Users\Public\updater.exe",
                None,
            );
            let rc = graph.observe(&child);
            let oc = eng.evaluate_and_commit(&child, None, &graph, &rc);
            if oc.suspicious_mark.is_some() {
                final_mark = oc.suspicious_mark;
            }
        }
        let mark2 = final_mark.expect("discovery burst must emit escalated mark");
        assert!(mark2.suspicious_behavior_score >= 8.0);
        assert!(mark2.dedupe_key.ends_with(":rev2"));
        assert!(mark2.lineage.len() >= 3);
        assert_eq!(mark2.lineage[0].image_name.as_deref(), Some("explorer.exe"));
        assert_eq!(mark2.lineage[1].image_name.as_deref(), Some("updater.exe"));
    }

    #[test]
    fn host_wide_dns_cache_from_svchost_suppresses_direct_ip_false_positive() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();

        // svchost/Dnscache resolves 198.51.100.99 first
        let dns = Normalized {
            event_id: "dns-1".into(),
            agent_id: "host-1".into(),
            event_type: "network".into(),
            event_time: t(0),
            observed_at: t(0),
            dns: Some(DnsFacts {
                query_name: Some("service.example.com".into()),
                resolved_ips: vec!["198.51.100.99".into()],
                query_status: Some("0".into()),
            }),
            ..Default::default()
        };
        let rd = graph.observe(&dns);
        eng.evaluate_and_commit(&dns, None, &graph, &rd);

        let app = sysmon_proc(
            "p1",
            5,
            4100,
            "55555555-5555-5555-5555-555555555555",
            1200,
            "",
            r"C:\Users\Public\app.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let rp = graph.observe(&app);
        eng.evaluate_and_commit(&app, None, &graph, &rp);

        let net = Normalized {
            event_id: "n1".into(),
            agent_id: "host-1".into(),
            event_type: "network".into(),
            event_time: t(10),
            observed_at: t(10),
            network: Some(NetworkFacts {
                protocol: "tcp".into(),
                direction: Some("outbound".into()),
                remote_ip: Some("198.51.100.99".into()),
                remote_port: 8443,
                pid: 4100,
                process_guid: Some("55555555-5555-5555-5555-555555555555".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rn = graph.observe(&net);
        let out = eng.evaluate_and_commit(&net, None, &graph, &rn);
        assert!(out.suspicious_mark.is_none());
        assert!(out.suspicious_behavior_score < 2.0);
    }

    #[test]
    fn canonicalizer_catches_obfuscated_lolbins_even_when_cmdline_not_persisted() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();
        // Normalized has command_line = None (PBRA_COLLECT_CMDLINE=false),
        // while cmdline_for_analysis is supplied transiently in RAM.
        let ps = sysmon_proc(
            "ps1",
            0,
            6010,
            "66666666-6666-6666-6666-666666666666",
            1200,
            "",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let rp = graph.observe(&ps);
        let out = eng.evaluate_and_commit(
            &ps,
            Some(r"p^o^w^e^r^s^h^e^l^l -w h -e`c SQBFAFgA"),
            &graph,
            &rp,
        );
        let mark = out
            .suspicious_mark
            .expect("must detect obfuscated PowerShell");
        assert!(mark.suspicious_behavior_score >= 6.0);
        assert!(mark.tags.contains(&"lolbin_exec".into()));
        assert!(mark.tags.contains(&"hidden_window".into()));
    }

    #[test]
    fn self_exclusion_ignores_agent_and_wevtutil_children() {
        let mut eng = engine(7777);
        let mut graph = ProcessGraph::default();
        let child = sysmon_proc(
            "agent-child",
            0,
            8001,
            "77777777-7777-7777-7777-777777777777",
            7777,
            "",
            r"C:\Users\Public\powershell.exe",
            r"C:\Program Files\CrystaL\crystal-agent.exe",
            Some("vssadmin delete shadows /all"),
        );
        let rc = graph.observe(&child);
        let out = eng.evaluate_and_commit(&child, None, &graph, &rc);
        assert_eq!(out.suspicious_behavior_score, 0.0);
        assert!(out.suspicious_mark.is_none());
    }

    #[test]
    fn lan_scan_masquerading_service_and_optional_lsass_rules_fire() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();

        // 1. Masquerading svchost outside System32
        let fake = sysmon_proc(
            "m1",
            0,
            7001,
            "88888888-8888-8888-8888-888888888888",
            1200,
            "",
            r"C:\Users\Public\svchost.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let rf = graph.observe(&fake);
        let of = eng.evaluate_and_commit(&fake, None, &graph, &rf);
        assert!(of.suspicious_mark.is_some());
        assert!(of.suspicious_behavior_score >= 6.5);

        // 2. Internal LAN scan across 5 private IPs on SMB 445
        let scanner = sysmon_proc(
            "s0",
            10,
            7002,
            "99999999-9999-9999-9999-999999999999",
            1200,
            "",
            r"C:\Tools\scanner.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let rs = graph.observe(&scanner);
        eng.evaluate_and_commit(&scanner, None, &graph, &rs);
        let mut scan_mark = None;
        for host in 1..=5 {
            let n = Normalized {
                event_id: format!("scan-{host}"),
                agent_id: "host-1".into(),
                event_type: "network".into(),
                event_time: t(15 + host),
                observed_at: t(15 + host),
                network: Some(NetworkFacts {
                    protocol: "tcp".into(),
                    direction: Some("outbound".into()),
                    remote_ip: Some(format!("192.168.1.{host}")),
                    remote_port: 445,
                    pid: 7002,
                    process_guid: Some("99999999-9999-9999-9999-999999999999".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let rn = graph.observe(&n);
            let on = eng.evaluate_and_commit(&n, None, &graph, &rn);
            if on.suspicious_mark.is_some() {
                scan_mark = on.suspicious_mark;
            }
        }
        let sm = scan_mark.expect("5 LAN admin targets must fire NET-02");
        assert!(sm.tags.contains(&"lan_scan".into()));

        // 3. System 7045 service pointing to Zone C
        let svc = Normalized {
            event_id: "svc-1".into(),
            agent_id: "host-1".into(),
            event_type: "service".into(),
            event_time: t(30),
            observed_at: t(30),
            service: Some(ServiceFacts {
                service_name: Some("EvilSvc".into()),
                image_path: Some(r"cmd.exe /c C:\Users\Public\run.exe".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rsvc = graph.observe(&svc);
        let osvc = eng.evaluate_and_commit(&svc, None, &graph, &rsvc);
        assert!(osvc.suspicious_mark.is_some());
        assert_eq!(osvc.suspicious_behavior_score, 6.5);

        // 4. Optional Sysmon 10 LSASS access -> critical 9.0
        let lsass = Normalized {
            event_id: "op-10".into(),
            agent_id: "host-1".into(),
            event_type: "os_op".into(),
            event_time: t(40),
            observed_at: t(40),
            process: Some(ProcessFacts {
                pid: 7002,
                process_guid: Some("99999999-9999-9999-9999-999999999999".into()),
                image_path: Some(r"C:\Tools\scanner.exe".into()),
                action: Some("process_access".into()),
                ..Default::default()
            }),
            os_op: Some(OsOpFacts {
                kind: "process_access".into(),
                target_image: Some(r"C:\Windows\System32\lsass.exe".into()),
                granted_access: Some("0x1010".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rl = graph.observe(&lsass);
        let ol = eng.evaluate_and_commit(&lsass, None, &graph, &rl);
        assert_eq!(ol.suspicious_mark.unwrap().severity, "critical");
    }

    #[test]
    fn bidirectional_logon_join_links_bf_success_even_when_process_arrives_first() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();

        // 5 remote auth failures
        for i in 0..5 {
            let fail = Normalized {
                event_id: format!("bf-{i}"),
                agent_id: "host-1".into(),
                event_type: "winevent".into(),
                event_time: t(i * 5),
                observed_at: t(i * 5),
                authentication: Some(AuthenticationFacts {
                    event_code: 4625,
                    target_account: Some("admin".into()),
                    source_ip: Some("203.0.113.5".into()),
                    logon_type: Some(10),
                    outcome: AuthenticationOutcome::Failure,
                    evidence: AuthenticationEvidence::FailedLogon,
                    ..Default::default()
                }),
                ..Default::default()
            };
            eng.evaluate_and_commit(&fail, None, &graph, &Resolution::default());
        }

        // Process with logon_id 0xa1 arrives BEFORE 4624 due to channel round-robin
        let mut p = sysmon_proc(
            "p-early",
            30,
            8100,
            "aaaaaaaa-1111-1111-1111-111111111111",
            1200,
            "",
            r"C:\Users\Public\payload.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        p.process.as_mut().unwrap().logon_id = Some("0xa1".into());
        let rp = graph.observe(&p);
        let op = eng.evaluate_and_commit(&p, None, &graph, &rp);
        assert!(op.suspicious_mark.is_none());

        // 4624 success arrives 5s later with logon_id 0x00A1
        let ok = Normalized {
            event_id: "auth-ok".into(),
            agent_id: "host-1".into(),
            event_type: "winevent".into(),
            event_time: t(35),
            observed_at: t(35),
            authentication: Some(AuthenticationFacts {
                event_code: 4624,
                target_account: Some("admin".into()),
                source_ip: Some("203.0.113.5".into()),
                logon_type: Some(10),
                logon_id: Some("0x00A1".into()),
                outcome: AuthenticationOutcome::Success,
                evidence: AuthenticationEvidence::SuccessfulLogon,
                remote_interactive: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let oa = eng.evaluate_and_commit(&ok, None, &graph, &Resolution::default());
        let mark = oa
            .suspicious_mark
            .expect("bidirectional join must fire BF-01 + zone_c");
        assert!(mark.suspicious_behavior_score >= 7.0);
        assert!(mark.tags.contains(&"bf_success_session".into()));
        assert!(mark.tags.contains(&"zone_c".into()));
    }

    #[test]
    fn event_time_decay_and_inferred_quality_reduce_old_weak_signals() {
        let mut eng = engine(9999);
        let mut graph = ProcessGraph::default();
        let p = sysmon_proc(
            "old-1",
            0,
            8200,
            "bbbbbbbb-2222-2222-2222-222222222222",
            1200,
            "",
            r"C:\Users\Public\tool.exe",
            r"C:\Windows\explorer.exe",
            None,
        );
        let rp = graph.observe(&p);
        eng.evaluate_and_commit(&p, None, &graph, &rp);

        // 480s (8 min) later, an INFERRED snapshot network event arrives -> decayed + 0.7 factor + 0 diversity
        let snap_net = Normalized {
            event_id: "snap-net".into(),
            agent_id: "host-1".into(),
            event_type: "network".into(),
            event_time: t(480),
            observed_at: t(480),
            snapshot: true,
            network: Some(NetworkFacts {
                protocol: "tcp".into(),
                direction: Some("outbound".into()),
                remote_ip: Some("198.51.100.88".into()),
                remote_port: 8443,
                pid: 8200,
                process_guid: Some("bbbbbbbb-2222-2222-2222-222222222222".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rn = graph.observe(&snap_net);
        let out = eng.evaluate_and_commit(&snap_net, None, &graph, &rn);
        assert!(out.suspicious_behavior_score < 2.5);
        assert!(out.suspicious_mark.is_none());
    }

    #[test]
    fn replay_behavior_path_evaluates_sysmon_xml_testdata() {
        let sample_dir = Path::new("testdata/sysmon");
        if !sample_dir.is_dir() {
            return;
        }
        let cfg = Config {
            data_dir: PathBuf::from("."),
            json_path: PathBuf::from("pbra.json"),
            log_dir: PathBuf::from("logs"),
            fallback_log_dirs: vec![],
            log_min_free_bytes: 0,
            events_file: PathBuf::from("events.yaml"),
            event_groups: vec![],
            snapshot_every: std::time::Duration::from_secs(30),
            queue_size: 64,
            collect_command_line: true,
            redact_command_line: true,
            raw_retention_days: 14,
            normalized_retention_days: 30,
            resolved_retention_days: 90,
            track_medium: true,
        };
        let summary = replay_behavior_path(sample_dir, &cfg).unwrap();
        assert!(summary.events_replayed >= 4);
        assert!(summary.suspicious_marks_emitted >= 1);
    }
}
