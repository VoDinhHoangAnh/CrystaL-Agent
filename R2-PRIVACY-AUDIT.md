# R2 — Privacy & Data Protection

Ngày kiểm toán: 2026-11-27. Workspace: `D:\DACN\Agent\CrystaL-Rust-Codex`.

## Baseline và phạm vi

- Origin đã đối chiếu: `https://github.com/VoDinhHoangAnh/CrystaL-Agent.git`.
- Branch ban đầu và khi bàn giao: `fix/rust-r2-privacy-protection`; working tree ban đầu sạch.
- Full HEAD/baseline R1: `08e314fdb6d64c437496545c79764348662b3182`, trùng local và remote-tracking tip `fix/rust-r1-store-integrity`.
- `git merge-base --is-ancestor 08e314fdb6d64c437496545c79764348662b3182 HEAD` thành công; symmetric difference R1...HEAD là `0 0` trước patch chưa commit. Parent R1 là `914f2ee6748108dd342012e44a81212465910571`; không checkout/reset hoặc dựng patch từ baseline đó.
- Toolchain thực tế: rustc `1.100.0 (0ef1bc386 2026-11-09)`, `x86_64-pc-windows-msvc`. Không đổi Cargo.toml/Cargo.lock/dependency.
- Đọc `R0-R1-AUDIT.md`, toàn bộ các source được yêu cầu, Repository trait, CLI và các service liên quan output. Trong audit R1, dòng tổng kết “S01–S11 đã xử lý” không áp dụng cho S06: bảng finding và phạm vi R1 ghi rõ S06 còn backlog.

Chỉ dùng fixture synthetic và subprocess test. Không cài service, không thu thập telemetry thật, không sửa dữ liệu vận hành hoặc log lịch sử, không push/commit.

## Tái hiện trước khi sửa

Thêm ba regression tests trong `tests/privacy_pipeline.rs`, chạy trên code R1 chưa sửa:

| Finding | Test | Kết quả baseline |
|---|---|---|
| B09, nhận diện secret | `r2_b09_redacts_bearer_quoted_and_spaced_arguments` | FAIL: Bearer/giá trị quoted hoặc tham số cách bằng space chưa được che hết |
| B09, opt-out | `r2_b09_disabled_command_line_covers_event_data` | FAIL: parent command line còn trong `windows.event_data` |
| S06, sink bypass | `r2_s06_direct_storage_and_archive_protect_raw_and_normalized` | FAIL: raw XML/payload còn secret trong JSON dù normalized command line đã che |

Lệnh: `cargo test --locked --test privacy_pipeline -j 1`; 0 pass, 3 fail. Assertion chỉ in thông báo cố định, không in payload. Khi mở rộng fixture Authorization quoted chứa khoảng trắng và secret không quoted có ký tự `&`, `<`, `;`, test cũng tái hiện suffix còn sót; rule đã sửa để che toàn bộ giá trị quoted hoặc toàn token không quoted. Cách này có thể che cả query/connection metadata liền token để tránh giữ lại một phần secret.

## R2.1 — Data flow audit

| Source | Transformation | Persistence / output | Risk | Mitigation R2 |
|---|---|---|---|---|
| Windows Event Log: XML System, EventData, UserData, text, attributes, CDATA | wevtutil stdout → collector RawEnvelope.xml → normalize | `raw_events[].envelope.xml` trong pbra.json | Secret còn trong raw dù normalized đã che; entity escaping hoặc nested tags chia secret | Parse XML bằng quick-xml, decode references/CDATA, sanitize node và attribute, nối text để phát hiện split secret, Writer escape lại; không lưu XML gốc chưa xử lý |
| Event Log batch bị lỗi/cắt cụt | collector tách `<Event>` | Event/checkpoint sau batch | Tách bằng tìm chuỗi có thể bỏ event chưa hoàn chỉnh | Tách theo parser/depth, xác thực từng event; batch lỗi hoặc record ID không hợp lệ trả lỗi cố định trước khi trả records cho runtime |
| PowerShell CIM process, TCP snapshot | stdout JSON → ProcessFacts/NetworkFacts → RawEnvelope.payload | `raw_events[].envelope.payload` | Nested payload giữ command/secret; stderr có thể echo dữ liệu | Payload JSON được duyệt đệ quy; opt-out bỏ CommandLine khỏi PowerShell selection và mọi sink; stderr không được đưa vào error message |
| RawEnvelope metadata: event/agent ID, source/key, times, schema, kind/snapshot | normalize clone metadata; policy sanitize các chuỗi | Raw + normalized + dedupe/archive metadata | Chuỗi metadata có thể chứa secret dạng policy nhận diện | Cùng policy xử lý chuỗi và key; giữ các ID/time/source an toàn để nhận diện/replay event |
| XML mapped event và snapshot facts | EventNormalizer map → process/parent, network, windows/event_data | `analyzed_events[].data.normalized` | Chỉ che process.command_line bỏ sót parent, event_data, image/user hoặc secret field có tên riêng | Sanitize toàn bộ DTO và map theo key; named Name/Key entries được xử lý; normalize trả Result, không nuốt parse/type lỗi |
| RawStore + Repository API trực tiếp | RawStore là alias JsonStore; `append_raw`, `persist`, `commit_event` | State JSON và `.tmp` | Bypass runtime privacy policy | Mỗi entrypoint sanitize trước mutation/dedupe; sink giữ policy riêng; default API bỏ command line, runtime truyền policy Config tường minh |
| AgentRuntime ingestion | normalize có validation → sanitize raw → graph/risk → archive → commit | Category archive rồi state/checkpoint | Archive/state không nhất quán; checkpoint vượt event sanitize lỗi | Boundary trước graph/archive; sanitize lỗi trả Err, không commit/ack; archive lỗi chỉ giữ event đã sanitize và giữ checkpoint để retry |
| Risk findings và tracking | fixed rule reasons + event IDs → Assessment → entity/findings/transitions | JSON analyzed/tracked/findings/transitions | Findings/reason hoặc caller trực tiếp có thể mang secret | Sanitize PersistInput trước upsert; toàn document trước serialize; close-case reason được xử lý trước ghi temporary |
| JsonStore save/recovery | serialize document → sync temporary → atomic replace | pbra.json, pbra.json.tmp, pbra.json.privacy.tmp | Temporary/recovery có thể tái lưu dữ liệu legacy chưa bảo vệ | Sanitize document trước serialize; recovery ghi staging đã sanitize + sync + replace rồi mới xóa temporary gốc; giữ recovery source khi replace lỗi |
| FileLogArchive primary/fallback | sanitize input → category/dedupe → serialize JSONL → append/sync | Auth.log, Network.log, Sysmon.log ở mọi destination | Gọi append trực tiếp, parent/finding hoặc fallback bypass | Sanitize trước serialize và trước I/O/dedupe; cùng policy trên cả primary/fallback, giữ writer lock/fsync R1 |
| Collector/SCM stderr, serde/parser failures, archive error | health/error handling | `collectors[].last_error`, CLI stderr/status | Payload có thể xuất hiện trong diagnostics, kể cả không có nhãn secret | last_error chỉ giữ thông báo cố định; snapshot/SCM không trả raw stderr; parser/type errors không echo input; archive warning cố định; main redacts error text như lớp bảo vệ bổ sung |
| ProcessGraph | PID/GUID/time → UUID/parent slots trong RAM | Không có serializer hoặc file writer độc lập | GUID/input identity có thể truyền đến graph/trace | Runtime nhận normalized đã sanitize trước resolve; graph không giữ command line; trace DTO được sanitize |
| Process trace/status, kể cả state legacy | JsonSnapshot read → sanitize bản trong RAM → trace/stats | stdout JSON/text | Legacy command/health errors bị in lại; selector bị echo khi không match | Policy từ Config; sanitize snapshot/trace, không sửa file; selector phải là PID/GUID, errors cố định |
| Debug/temporary command buffers | RawEnvelope, facts có Debug derive; stdout/stderr buffers trong RAM | Không tìm thấy dbg!, debug!, trace! hoặc output Debug của payload trong source | Việc thêm debug log raw sau này có thể tạo sink mới | Không thêm output raw; bảo vệ ở sink hiện tại. Debug/Serialize model công khai không phải kiểu dữ liệu đã bảo vệ tự động cho code bên ngoài |
| Agent enrollment/configuration | agent-id UUID file, host/env, paths | agent-id, agents trong JSON, startup/status metadata | Host/user/IP/path là dữ liệu định danh được giữ theo chức năng | agent-id tạo mới là UUID; document sanitizer áp dụng khi ghi agents. Không thêm anonymization/ACL/encryption; config paths và metadata vận hành vẫn được hiển thị |

Normalized chứa: event_id, agent_id, event_type, source, source_event_key, event_time, observed_at, schema_version, snapshot, secret_indicator; process/parent gồm PID/PPID/GUID, image path/name, command_line, user, timestamps, action, sha256, parent_image; network gồm protocol/direction/IP/port/state/PID/GUID; windows gồm provider/channel/event code/record ID/computer/event_data. PersistInput còn có process-instance/parent-instance IDs, Assessment/findings, tracking flags và ip_key. Tất cả đi qua cùng sanitizer trước các sink được triển khai.

## R2.2 — Policy và contract

`PrivacyPolicy` là policy bất biến của JsonStore/JsonSnapshot; FileLogArchive nhận policy trước khi dùng. Config cung cấp `privacy_policy()`. `PBRA_COLLECT_CMDLINE=false` loại bỏ các key commandline/cmdline (không phân biệt case, dấu phân cách/namespace), bao gồm parent và các đối tượng lồng nhau. XML command elements/named Data được bỏ cả subtree; command attributes mang marker `[OMITTED]`. JSON named Name/Key command entries bỏ các field giá trị. Đây là loại bỏ dữ liệu command, không chỉ che secret trong command.

Secret protection luôn bật, kể cả `PBRA_REDACT_CMDLINE=false`; biến này giữ khả năng tương thích cấu hình cũ. Default constructors của các sink bỏ command line; muốn giữ command đã sanitize phải truyền policy `collect_command_line=true`. Command an toàn được giữ khi collection bật. Secret indicator/risk rule hiện có được giữ cho command line có secret khi collection bật.

Phạm vi secret: các key password/passwd/pwd, token/access/refresh/id/session token, API key/client secret, authorization/Bearer, credentials, private key, connection string, cookie, signature/SAS-related keys, AWS credential keys và các tên kết thúc password/secret; free text assignment/CLI arguments `:`/`=`/space, quoted values có space/escaped quotes, Bearer/Basic authorization, URL userinfo, PEM private key, recognizable AWS access IDs/GitHub tokens/JWT. Redaction thay cả giá trị/fragment bằng marker, không lưu hash hoặc bản sao secret. JSON key có secret dạng recognized text cũng được xử lý; key collision sau xử lý trả lỗi.

XML dùng parser và Writer, giữ qualified names/cấu trúc an toàn, escape lại attributes/text. Numeric/built-in entities được decode trước detection; CDATA và text liền nhau được nối. Nếu secret chia qua nested nodes, subtree nhỏ nhất có text ghép còn nhạy cảm được thay bằng text đã che; envelope metadata vẫn được giữ. Comments/processing instructions/declaration không được lưu như payload carriers. DTD và custom entity bị từ chối. JSON dùng serde_json Value traversal, không dùng regex để parse cấu trúc. Chuỗi bắt đầu như XML/JSON được parse tiếp; UUID có braces được giữ như metadata.

Payload XML > 4 MiB, nesting vượt budget 64, XML/embedded JSON sai cấu trúc, unknown entity hoặc DTO không deserialize được đều trả privacy error cố định. Budget gồm cả các lớp document/DTO; không cam kết hỗ trợ mọi payload hợp lệ tùy ý lớn/sâu. Không fallback sang original. Normalize là API trả `Result<Normalized, String>`; caller phải xử lý lỗi.

Trình tự runtime: validation/normalization + raw sanitization thành công trước graph/archive; archive đồng bộ thành công mới cho checkpoint eventlog. `commit_event` từ chối checkpoint khi archive_written=false, sanitize cả raw/input trước mutation. Sanitize lỗi không tạo temporary/archive hoặc tiến checkpoint cho event đó; runtime trả lỗi để upstream Event Log có thể replay. Archive I/O lỗi giữ event đã sanitize trong state, không checkpoint, trả false để dừng batch; retry sau khôi phục archive không nhân đôi raw. Các API administrative `save_checkpoint` vẫn giữ contract monotonic của R1, không phải đường ingestion.

R1 writer lock, read-only snapshots, commit failure poisoning, fsync, replace retry, checkpoint monotonicity và schema checks được giữ. Recovery thêm một staging file đã bảo vệ để không ghi đè bản temporary recoverable trước khi main replacement thành công. Nếu staging/replace lỗi, giữ source temporary để retry; staging còn lại chỉ chứa dữ liệu đã sanitize.

## Regression và validation

Tổng cuối: **32 tests pass** (19 library + 11 privacy integration + 2 CLI integration; helper child process không cộng lại). R1 ban đầu 18 tests vẫn pass; thêm 14 R2 tests. Ngoài ba tests tái hiện ban đầu:

- XML escaping/numeric entities/CDATA/nested fields/attributes/comments, idempotence, giữ record metadata và decoded image/computer.
- Opt-out trên nested JSON, embedded documents, XML command attributes/named entries và parent facts.
- Malformed XML/JSON, duplicate attributes, multiple roots, DTD/custom entities/depth: state/archive/checkpoint không thay đổi.
- Ma trận collect true/false × legacy redact true/false; giữ command an toàn và risk indicator đúng policy.
- Direct raw/persist/commit/archive paths, fallback, tracked findings/entities, health errors, close-case reasons và trace.
- Main replace lỗi: temporary chỉ chứa dữ liệu đã bảo vệ, writer bị poison theo R1, reopen recovery giữ checkpoint.
- Legacy snapshot/CLI read-only không sửa bytes và không in command/secret/stderr; recovery không promote dữ liệu chưa xử lý.
- Runtime privacy error trước persist; archive failure giữ checkpoint; retry thành công; collector không bỏ qua batch bị cắt cụt.

Chạy với `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, build output trong `target/` của workspace. Không cần tải hoặc đổi dependency.

| Kiểm tra cuối | Kết quả |
|---|---|
| `cargo check --locked --all-targets -j 1` | PASS |
| `cargo test --locked --all-targets -j 1` | PASS, 32 tests |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | PASS |
| `cargo build --locked --release -j 1` | PASS |
| `git diff --check` | PASS |

## Giới hạn bàn giao

- Đây là secret policy có phạm vi xác định, không phải bộ DLP chứng minh phát hiện mọi secret. Opaque/encoded/encrypted data, secret không nhãn/không signature hoặc schema alias chưa biết cần policy mới và regression. User/host/IP/path an toàn vẫn được giữ phục vụ endpoint telemetry.
- Không sửa lại category archives, backup hoặc main file lịch sử chỉ bằng thao tác đọc. Main legacy được sanitize trong RAM lúc mở; lần ghi document tiếp theo ghi dữ liệu đã bảo vệ; temporary được sanitize trước recovery promotion. Log/backup cũ có thể còn secret và cần quy trình xử lý lịch sử riêng.
- Không có live collection/service validation hoặc kiểm thử mất điện vật lý. Snapshot delta vẫn có giới hạn B03 của R1: không có durable source/replay cho snapshot khi process dừng. R2 không tuyên bố delivery exactly-once hay khôi phục snapshot chưa commit; failure được trả về, không được báo thành công giả.
- Một event không sanitize được có thể chặn channel/batch để tránh checkpoint vượt dữ liệu chưa xử lý; cần operator sửa nguồn/policy hoặc replay. Không tự bỏ event độc hại để tiếp tục.
- Parser/DOM và toàn-document save thêm CPU/RAM; R1 scalability backlog vẫn còn. Không thay ACL, encryption at rest hay quyền đọc Windows Event Log; dữ liệu raw còn tồn tại tạm thời trong collector/RAM trước boundary.
- Các model công khai vẫn cho phép code bên ngoài Serialize/Debug trực tiếp. Các sink hiện tại đã kiểm toán được bảo vệ; sink mới phải gọi PrivacyPolicy trước persistence. Không có output Debug raw trong source hiện tại.
