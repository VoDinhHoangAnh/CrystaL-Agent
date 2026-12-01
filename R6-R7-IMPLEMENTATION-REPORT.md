# R6�R7 implementation report

Baseline: `5a4d9bda7f0791d9209550f6c55c779ad8433f32`; branch `feat/rust-r6-r7-authentication-rdp`. Entry HEAD matched and worktree was clean. Baseline 138-test regression and Windows PASS within tested scope are accepted operator evidence, not rerun claims. Read the latest independent acceptance report at `../CrystaL-Rust-Review/R2-LIVE-REACCEPTANCE-V2-REPORT.md`.

| Phase | Commit |
|---|---|
| Privacy | `06ce4fa29749027673067ad3e3094017805acf34` |
| R6 | `6b21761cb17611734a861d9e15d92c043844d077` |
| R7 | `393ed8e5a542234bb0ed92db1a3926cb752fff73` |

## Changes and contracts

- `TelemetryPrivacy::escaped_json_prefix`: require backslashes followed by a quote before invoking the existing strict CLI JSON decoder. The five regex/NT-path/UNC boundary probes preserve safe text; malformed quote carriers still fail closed and secrets remain redacted.
- `Model/{AuthenticationFacts,EventModels,ModelModule}` and `NetworkLogin/Authentication::map_auth`: optional additive typed authentication facts, UTC source timestamp, source identity, reporting host, subject/target identities, logon metadata and typed evidence/outcomes. Unknown fields remain absent, while original protected source fields remain in WindowsFacts. Matching Security events require valid record identity/time; provider/channel/ID must match before typed classification.
- `Model/RdpFacts`, `NetworkLogin/RdpAnalysis::{map_rdp,analyze_sessions}`, `EventNormalizer::{parse_event_xml,append_field,normalize}`: typed RDP evidence; namespaced UserData/EventXML and named EventData; System Correlation ActivityID in empty/paired forms. Malformed source metadata is rejected. Console/unknown transport evidence remains distinguishable using `remote_transport_observed`.
- `SourceProtocol::provider`, `events.yaml`: add Security 4778/4779 and LSM Operational 21�25; network-login validation includes all R6 IDs. Existing overlapping groups continue to use the shared collector/archive deduplication.
- `CategoryLogStore::category_for`: typed authentication/RDP evidence routes to Auth.log before other categories, using the existing journal and durable dedup key. Legacy routing remains compatible.
- `JsonStore::rdp_sessions`, `JsonSnapshot::rdp_sessions`, `Controller::NetworkLogin::analyze_sessions`: reconstruct analysis from committed normalized evidence, including a read-only snapshot API. No separate mutable session state, storage format migration, checkpoint advancement or new alert engine.

## Event-to-field mapping

All typed facts carry source event ID/key and UTC timestamp; Computer supplies reporting host. Authentication uses exact `Microsoft-Windows-Security-Auditing` / `Security` identity.

| Event | Evidence/outcome | Source fields mapped where present |
|---|---|---|
| 4624 | SuccessfulLogon / Success | SubjectUserName/DomainName/UserSid/LogonId; TargetUserName/DomainName/UserSid/LogonId; LogonType, LogonGuid, AuthenticationPackageName, IpAddress, IpPort, WorkstationName |
| 4625 | FailedLogon / Failure | Subject/Target identity fields, LogonType, AuthenticationPackageName, IpAddress/IpPort, WorkstationName, Status/SubStatus |
| 4648 | ExplicitCredentials / Unknown | Subject/Target identity fields, SubjectLogonId, LogonGuid, IpAddress/IpPort; no inferred credential success or established session |
| 4740 | Lockout / Unknown authentication outcome | Subject/Target identity fields, SubjectLogonId, CallerComputerName |
| 4768/4769 | TicketRequest / Status-derived | TargetUserName/DomainName, TargetSid where emitted, IpAddress/IpPort, LogonGuid where emitted, Status |
| 4771 | TicketRequest / Failure | TargetUserName/TargetSid, IpAddress/IpPort, Status |
| 4776 | CredentialValidation / Status-derived | TargetUserName, PackageName, Workstation, Status; reporting authority is not an inferred destination |
| Security 4624/4625 Type 10 | AuthenticationObserved / AuthenticationFailure | TargetUserName/DomainName/LogonId, IpAddress, LogonType from AuthenticationFacts |
| Security 4778/4779 | Reconnect / Disconnect | AccountName, AccountDomain, LogonID, SessionName, ClientAddress |
| RCM Operational 1149 | AuthenticationObserved | Param1=user, Param2=domain, Param3=source address |
| LSM Operational 21/22/24/25 | SessionLogon / ShellStart / Disconnect / Reconnect | User, SessionID, Address |
| LSM Operational 23 | Logoff | User, SessionID; no invented address |

Only 4624 Types 3/8/10 mark an established network session; Type 10 separately marks remote-interactive evidence. Types 2/5/7/9/11 do not. Tickets, explicit credentials and validation do not establish sessions. Status zero means success for 4768/4769/4776, nonzero means failure, missing/invalid means Unknown. IPv4/IPv6 and loopback are retained, mapped IPv4 is canonicalized, unavailable/unspecified/invalid IPs become absent; protected original fields remain available. Ports use checked u16 parsing.

RDP provider names/templates were checked read-only against installed Windows provider metadata (`Get-WinEvent -ListProvider`, Events.Template and Description). Independent Windows manifest extracts confirm [LSM templates](https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-18990/Microsoft-Windows-TerminalServices-LocalSessionManager.xml) and [RCM templates](https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-18990/Microsoft-Windows-TerminalServices-RemoteConnectionManager.xml). Microsoft documents [4778 fields and console/Hyper-V applicability](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4778), [4624 logon evidence](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) and [4776 authority semantics](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776). Provider inspection is not live acceptance of the new runtime.

## Correlation and retention limitations

1149 and Security Type 10 authentication alone never establish a complete desktop. SessionLogon and ShellStart remain distinct. Disconnect does not mean logoff. Analysis sorts source timestamps, preserves evidence, and is deterministic across delivery order/restart.

Association requires a unique SessionLogon anchor with matching nonzero UUID ActivityId, SessionId, reporting host, agent, source/channel and collector-provided source_generation. Multiple logon anchors for a reused key make the group unresolved. Evidence preceding the anchor, after logoff or more than 24 hours after the anchor stays unresolved. Username and IP are never correlation keys. LogonId is preserved as evidence and never joined across events: no reliable boot scope is collected. Source generation describes the log, not a boot; ActivityId supplies the additional operation identity. A per-event v2 UUID is never treated as source generation.

Many Windows records omit ActivityId or use different activities between providers. Such records remain individually unresolved, including cross-provider authentication/session associations. No time/username heuristic fills these gaps. LSM includes console events, and remote transport alone does not prove a full desktop.

Analysis considers at most the newest 4096 retained input RDP records (by committed input order), marks truncation explicitly, and bounds each association to 24 hours. Existing normalized retention can remove anchors; missing historical evidence reduces reconstruction. The archive remains under existing R5 capacity/acknowledgement contracts. Restart reconstructs from retained typed facts, without backfilling pre-upgrade events. Old documents deserialize without the optional facts; older binaries can discard new fields if used to rewrite state. Schema/dependencies/Cargo.lock remain unchanged.

## Verification

Every Cargo invocation used jobs=1, incremental=0 and `D:\DACN\Agent\BuildCache\CrystaL-Codex`. No full suite, expensive 502-event test or release build was run.

| Focused command/filter | Result |
|---|---|
| `cargo test --locked -j 1 --test privacy_live` (privacy phase and final regression) | 7 passed; all five boundary probes, malformed carriers and mandatory redaction |
| `--test authentication` (R6 phase and R7 regression) | 4 passed; eight IDs, eight logon types, outcomes, metadata, addresses, restart/dedup and privacy |
| `--test rdp` | 6 passed; sources/templates, authentication-only, lifecycle, ordering, reuse/host/generation isolation, missing fields, bounds, restart/replay/privacy, actual collector envelopes and read-only restoration |
| `--test privacy_pipeline` | 18 passed |
| `--lib Normalize::` | 5 passed |
| `--lib Store::CategoryLogStore::` | 4 passed |
| `--lib Store::JsonFileStore::` | 20 passed (child helper invocations not double-counted) |
| `--lib Collector::source::` | 8 passed |
| `--lib Agent::AgentRuntime::privacy_tests::r5_` | 2 passed; archive acknowledgement/failure and replay/checkpoint ordering |
| `cargo check --locked --all-targets -j 1` | exit 0 |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | exit 0 |
| `cargo fmt --all -- --check` | exit 0 |
| `git diff --check` | exit 0 |

All listed test commands use `--locked -j 1`; library filters also use `--lib`. Final source is identified by the R7 commit above. Tests added: one privacy, four authentication and six RDP; full-suite total has not been measured. One initial runtime test filter matched zero tests; the corrected filter above ran and passed both intended tests. Recursive RDP fixture scanning covers persisted raw/normalized state, Auth.log and archive control artifacts; read-only analysis output is also checked for canary leakage.

Development corrections: test fixtures initially assumed Config::default (not implemented); corrected to explicit configuration. An initial generation-key assumption was replaced by collector source_generation and covered by real SourceProtocol envelope tests before final verification. A final added test helper required cargo fmt; formatting was corrected. These are separate from final gate results.

Pending operator work: full regression suite and release build once on final source; live Windows R6/R7 acceptance covering actual source availability/version differences, success/failure, disconnect/reconnect/logoff, restart/replay, privacy and checkpoint ordering. No push, merge, audit/firewall policy change, RDP enablement, service installation or R8 implementation occurred.
