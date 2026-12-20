# AegisPulse Engine Phase 1

Engine offline cho category logs và findings của CrystaL Agent. Chạy bằng Node.js 24.14 trở lên trong nhánh 24, với SQLite đi kèm Node. Runtime chỉ dùng module chuẩn của Node. Biome là dependency phát triển được khóa trong package-lock.json.

## Build và kiểm thử

Chạy PowerShell từ thư mục Engine. Chọn thư mục bằng chứng đã tồn tại ngoài source.

~~~powershell
npm.cmd ci --ignore-scripts
npm.cmd run check
npm.cmd test
npm.cmd run format:check
npm.cmd run lint
npm.cmd run build -- --pack-destination ..\Engine-Phase1-Evidence
~~~

Gói release chứa CLI, các module và schema SQLite. Có thể chạy trực tiếp từ thư mục gói đã giải nén với Node bằng cùng lệnh dưới đây. Lệnh kiểm tra biên dịch cú pháp JavaScript và xác nhận dependency lock. Bộ test mặc định kiểm tra cả CLI và SQLite trên đĩa.

## Vận hành

Dùng bản xuất offline từ các category log mà vận hành đã xác nhận archive commit hoàn tất. Một dòng kết thúc bằng LF vẫn có thể đang chờ receipt phía Agent. Trạng thái accepted xác nhận việc ghi tại Engine. Các segment log có thể nhập theo bất kỳ thứ tự nào. Tệp JSONL cần UTF-8 và LF ở cuối từng bản ghi. CRLF được chấp nhận.

~~~powershell
$db = 'C:\path\to\protected\pulse.sqlite'
node src/cli.mjs init --db $db
node src/cli.mjs import --db $db --input C:\path\to\Auth.log
node src/cli.mjs import --db $db --input C:\path\to\Network.log
node src/cli.mjs import --db $db --input C:\path\to\Sysmon.log
node src/cli.mjs import --db $db --input C:\path\to\Suspicious.log
node src/cli.mjs import --db $db --input C:\path\to\auth-findings.json --format auth-export
node src/cli.mjs status --db $db
node src/cli.mjs outcomes --db $db --run 1 --limit 50
node src/cli.mjs events --db $db --agent AGENT_ID --type process --limit 25
node src/cli.mjs events --db $db --agent AGENT_ID --from 2026-01-01T00:00:00Z --to 2026-02-01T00:00:00Z
node src/cli.mjs findings --db $db --agent AGENT_ID --finding FINDING_ID --history
node src/cli.mjs evidence --db $db --agent AGENT_ID --finding FINDING_ID
node src/cli.mjs correlations --db $db --agent AGENT_ID --kind process-parent
node src/cli.mjs correlations --db $db --agent AGENT_ID --kind process-network
node src/cli.mjs correlations --db $db --agent AGENT_ID --kind authentication-group
node src/cli.mjs stats --db $db --agent AGENT_ID
node src/cli.mjs health --db $db
~~~

- CLI xuất một đối tượng JSON mỗi lệnh. Import hoàn tất trả số lượng của năm trạng thái và tổng đối chiếu. Tra cứu theo số dòng 1-based bằng outcomes. Với auth-export, ordinal là vị trí trong mảng findings. Nếu cả tài liệu lỗi, Engine ghi một outcome ở cấp tài liệu. Import lỗi I/O hoặc SQLite trả mã thoát 1 và rollback toàn bộ tệp. Import hoàn tất có bản ghi bị từ chối vẫn trả mã 0 để người dùng đọc summary. Health trả 2 khi kiểm tra toàn vẹn thất bại.
- events hỗ trợ --source, --type, --event, --severity, --from, --to và --process. Process selector nhận Agent instance ID, GUID hoặc cặp JSON gồm PID và start time UTC chuẩn của kết quả Engine. --from bao gồm và --to loại trừ.
- findings hỗ trợ --finding, --kind, --rule, --severity, --evidence, --from, --to và --history. Mặc định trả revision lớn nhất theo Agent, kind và finding ID. --evidence nhận event ID hoặc source event key. Lệnh evidence trả từng reference và trạng thái resolved hoặc missing.
- Truy vấn phân trang dùng --limit 1–500, mặc định 50. Chuyển giá trị next sang --after. Cursor kết thúc là null. Một lần gọi CLI chạy trong một snapshot SQLite. Nếu có import giữa các trang, findings mới và correlations có thể thay đổi.
- Import giữ lại một dòng trạng thái in_progress nếu tiến trình chết giữa chừng. Sau khi xác nhận tiến trình đã kết thúc, có thể nhập lại tệp ngay. SQLite rollback trước khi ghi lại và các khóa định danh bảo đảm idempotence. Kiểm tra số lượt dang dở bằng health, và lịch sử bằng status. ID lượt cũ vẫn được giữ để truy vết.
- Đặt DB, file journal và bản sao nguồn trong thư mục cục bộ có ACL phù hợp và chỉ cấp quyền cho người vận hành. Dữ liệu lưu vẫn có thể chứa IP, định danh thiết bị và sự kiện. Quản lý thời hạn giữ theo từng DB và bộ export đi kèm. Phase 1 chưa có tự động xóa theo tuổi, quản lý người dùng hay mã hóa DB.

## Data contract

| Dạng đầu vào | Khóa định danh và phiên bản |
|---|---|
| Category JSONL | Bản ghi Agent có normalized và assessment. Hỗ trợ normalized.schema_version 1 và 2. Đối chiếu event ID, source, event type và hai mốc thời gian với lớp ngoài, cùng dedupe key đếm byte UTF-8. |
| Suspicious JSONL | Agent cung cấp mark_id, agent_id, root_process_instance_id và dedupe_key. Engine dùng root:<instance ID> làm khóa ổn định trong kind behavior. Revision đọc từ hậu tố revN của dedupe_key. Mark ID gốc vẫn truy vấn được. |
| JSON auth-findings | Đối tượng của lệnh Agent auth-findings với findings, truncated và retained_events. Scope mỗi finding lấy từ bộ ba được Agent encode trong event_ids. Revision nguồn vắng mặt thì giữ null. |
| JSONL contract v1 | Mỗi dòng có contract_version: 1, record_type: event hoặc finding, và payload. Với event, payload là category record. Với finding, payload cần agent_id, kind (authentication hoặc behavior), finding_id, rule_id, severity và evidence. Các trường revision, event_time, points, effective_points, rule_version, risk_score, suspicious_behavior_score và mitre là tùy chọn. Mỗi evidence chứa event_id hoặc cặp source và source_event_key. |

Agent cung cấp event time và observed time. Engine chuẩn hóa về UTC có chín chữ số phần lẻ và thêm ingestedAt theo thời điểm bắt đầu import. Snapshot có thể có cùng event time và observed time do Agent tạo. Việc nhập lại lịch sử không đổi các mốc gốc. Event ID và bộ (Agent, source, source key) đều duy nhất. Finding được định danh bằng (Agent, kind, finding ID, revision). Bản ghi có cùng khóa và nội dung JSON tương đương được đánh dấu duplicate. Engine nhận ra xung đột ngay cả khi nội dung thay đổi nằm trong phần bị loại khỏi lưu trữ. Chữ ký HMAC dùng khóa sinh riêng trong mỗi DB, được giữ với cùng chế độ bảo vệ của DB.

Process facts, network facts, authentication/RDP context, revision, score và MITRE metadata có thể vắng tùy nguồn. Engine giữ lại các trường đã chọn theo allowlist, cùng references và provenance do Engine tạo. Command line, raw XML, message, free-text reason, tên tài khoản và đường dẫn image bị loại khỏi kết quả và bản ghi lưu. Account và host dùng trong nhóm auth dưới dạng khóa HMAC theo Agent. Metadata MITRE chỉ được giữ khi source mang mã kỹ thuật rõ ràng. Source generation cho mọi event, signed export manifest, exporter identity đã xác thực và revision ổn định do Agent cấp là các ứng viên cho hợp đồng tương lai.

## Correlation và giới hạn

Process-parent và process-network yêu cầu một process creation duy nhất, cùng Agent và cùng GUID hoặc cùng PID với thời điểm tạo tường minh. Parent phải xảy ra trước child. Network chấp nhận cùng timestamp với creation. Xung đột định danh, termination đã biết hoặc evidence thiếu dẫn đến unresolved. Auth group dùng cùng Agent, host báo cáo, account identity, logon type và source IP với logon từ xa. Cửa sổ cố định năm phút UTC dựa trên timestamp nguồn. Nhóm lớn trả tối đa 100 supporting IDs cùng tổng chính xác. Correlation giữ nguyên severity/score của nguồn khi trả theo event và không tạo incident.

Engine đọc tối đa 4 MiB mỗi dòng, 16 MiB cho tài liệu auth, độ sâu JSON 32 và tối đa 500.000 node JSON mỗi đơn vị parser. Khóa JSON trùng, UTF-8 lỗi và số nguyên ngoài khoảng an toàn bị từ chối. Stream giữ bộ đệm theo kích thước bản ghi. Engine yêu cầu tệp thường trên đường dẫn local, từ chối junction/symlink, hardlink, thiết bị và alternate data stream. Thư mục tạm và DB vẫn cần quyền hệ điều hành phù hợp để tránh tranh chấp đường dẫn với tiến trình cùng quyền.

pbra.json, index.json, reverse.idx và journal là trạng thái nội bộ của Agent. Engine không dùng các đường dẫn hoặc offset từ chúng. Phase 1 cung cấp CLI offline. Agent-to-Engine transport, incident confirmation, Active Response và mở rộng MITRE nằm ngoài phạm vi.

## Tái lập benchmark

~~~powershell
node tools/benchmark.mjs 10000 ..\Engine-Phase1-Evidence\new-10000
node tools/benchmark.mjs 100000 ..\Engine-Phase1-Evidence\new-100000
node tools/benchmark.mjs 1000000 ..\Engine-Phase1-Evidence\new-1000000
~~~

Dùng đường dẫn mới cho mỗi lần đo. Benchmark tạo log và DB tổng hợp trong thư mục đã chỉ định. Nó kiểm tra số lượng import, duplicate, correlations và integrity trước khi ghi kết quả.

## Remediation 1.0.1

Lệnh findings và evidence dùng cùng selector. Stable finding ID hoặc mark ID của bất kỳ revision đều resolve về lifecycle trong cùng Agent và kind. Mặc định trả revision lớn nhất. --history trả mọi revision theo thứ tự nhập. --revision N chọn đúng revision, đồng thời --history bị từ chối. evidence nhận thêm --kind để tránh mơ hồ giữa các kind. Bằng chứng đã có trong DB 1.0.0 được kiểm tra lại ở thời điểm correlation bằng metadata nguồn, loại event và timestamp. Source chưa đủ bằng chứng vẫn truy vấn được với kết quả unresolved. Các cờ index cũ tự chúng không đủ tạo supported correlation.

Process anchor yêu cầu process event với PID dương, không mang network facts, source/channel/provider của Sysmon 1/5 hoặc Security 4688/4689 và action tương ứng. Snapshot baseline/observed_start/disappeared là quan sát lifecycle và vẫn được lưu. Engine giới hạn correlation dựa trên event creation/termination rõ ràng. PID 0, start time vắng, GUID null hoặc nil và context bị Agent redaction được bảo toàn dưới dạng thiếu chứng cứ. Process PID bắt buộc khi có process facts. GUID và IP sai cú pháp bị từ chối. Severity hỗ trợ info, low, medium, high, critical theo Agent. Category routing theo đúng CategoryLogStore, bao gồm ưu tiên Sysmon cho Sysmon network events. Với finding assessment UUIDv4, implicit event evidence thuộc identity của finding. Dùng cùng finding ID trong event khác báo conflicting. Explicit evidence được resolve khi supporting event đến muộn.

Authentication.timestamp và normalized.event_time cùng biểu diễn source SystemTime. Engine yêu cầu bằng nhau sau chuẩn hóa UTC với độ chính xác nanosecond. Chênh lệch dù một nanosecond bị rejected với authentication_timestamp_mismatch. Clock skew giữa observation/ingestion và event time được phép. Historical replay giữ nguyên source time và cửa sổ năm phút theo UTC. RDP.timestamp áp dụng cùng kiểm tra. Engine không tự hiệu chỉnh clock.

Auth export hỗ trợ tối đa 4096 findings, 256 evidence references mỗi finding, tài liệu 16 MiB, depth 32 và 500.000 JSON nodes. Agent f2d9470 phát tối đa 256 findings và đánh dấu truncated khi chạm giới hạn. Engine xử lý 257–4096 findings có schema tương thích trong các giới hạn tài liệu. Tài liệu vượt count/byte/depth/node bị từ chối nguyên tài liệu với một outcome và zero accepted. Trường truncated và retained_events được ghi rõ ở metadata import. Finding hỏng trong tài liệu hợp lệ được phân loại theo ordinal riêng.

Health phân biệt ok cho integrity/ledger và ready cho vận hành. Import còn in_progress cho ready=false và CLI health exit 2. Lịch sử dang dở vẫn được giữ sau restart và retry dùng lượt mới. Ledger kiểm tra cả tổng trạng thái và provenance của event/finding phải trỏ outcome accepted trong import hoàn tất.

Identifier và label chứa mẫu credential tường minh như password=, token=, secret=, API key hoặc bearer token bị rejected. Các giá trị định danh opaque vẫn cần ACL và rà soát của người vận hành vì parser không thể chứng minh một chuỗi tùy ý không chứa credential.

## Đối soát archive commit và staging offline

accepted trong import xác nhận schema và giao dịch tại Engine. provenance.agentCommit trả unverified, vì category record không chứa receipt được xác thực. Trạng thái schema-valid, Engine-accepted và Agent-confirmed committed cần dựa trên bằng chứng tương ứng.

Công cụ chẩn đoán dưới đây đọc bundle evidence offline bất biến theo schema archive-control của revision f2d9470. Nó dùng index.json v1 để đối chiếu UUIDv5 receipt của dedupe key, và append.pending để phân loại bản ghi pending. Kết quả chỉ gồm tổng, tên segment và hash. Index có thể thiếu thì lệnh thất bại rõ ràng. allRecordsAgentCommitted=false khi còn pending hoặc unverified. Đây là đối soát local receipt của source đã chỉ định. Tính xác thực nguồn vẫn phụ thuộc việc bảo vệ bundle bằng ACL và chain of custody.

~~~powershell
node tools/receipt-audit.mjs C:\path\to\immutable\offline-bundle
~~~

Staging cần một bản sao nhất quán của log segments cùng archive-control sau khi writer đã hoàn tất acknowledgement, do người vận hành quản lý. Chạy receipt audit trên bản sao bất biến và giữ JSON kết quả/hash cùng bundle. Chỉ đưa các segment có toàn bộ receipt vào tập export được đánh dấu committed. Nếu segment còn pending/unverified, giữ riêng để điều tra hoặc chờ một bản export mới đã được xác nhận. Import có thể dùng bản sao đó với provenance unverified khi mục tiêu là kiểm tra schema hoặc lịch sử. pbra.json và reverse.idx không tham gia định nghĩa transport/export. Công cụ audit đọc index chẩn đoán bằng adapter phụ thuộc revision. Source Agent và dịch vụ đang chạy không được công cụ thay đổi.

## Remediation 1.0.2

### Lifecycle and typed evidence

For Sysmon 1 and 5, the normalizer uses Windows TimeCreated for event time and prefers the payload UtcTime for lifecycle boundaries. Correlation uses the explicit process start/end when present and falls back to event time otherwise. Parent start must strictly precede child start. A connection may coincide with its process start, but connections and children at or after a matching termination remain unresolved. Security 4688/4689 lifecycle times share the event SystemTime when supplied. No tolerance window or arrival order is used as process identity. Ingestion preserves observations with distinct Sysmon timestamps and rejects contradictions inside one record such as inverted lifecycle bounds or network context starting after its event.

Network subjects require type network and network facts. A DNS-only network observation has no connection subject. Authentication groups accept type authentication and the documented Security RDP logon overlap (4624/4625 with logon type 10). Conflicting event types and typed facts are rejected. Windows metadata, when present on these subjects, must agree with the source mapping. Missing optional identity and snapshot context are preserved. Queries recheck stored eligibility in older databases and do not delete previously imported records.

### Acknowledge interrupted imports

Upgrade all Engine writers for a database before using recovery. Stop pre-1.0.2 writers first. Version 1.0.2 writers acquire a SQLite lock in the adjacent <database>-import-lock file before writing the durable marker and hold it through commit or rollback. Keep the database and lock file in the same protected local directory. The OS releases the lock when a writer exits. Do not remove or swap the lock file while any Engine process can access the database.

After an interrupted import, inspect status and outcomes, re-import the same protected input, and verify the retry summary and evidence. Then run:

~~~powershell
node src/cli.mjs recover --db $db --run 3 --retry 4
node src/cli.mjs health --db $db
~~~

The numbers identify the interrupted import and its later completed retry. The command records the operator's acknowledgement that the retry covered the original input. Prior records do not contain a source file digest, so the operator checks input equivalence. The command requires a later completed run of the same format and no outcomes for the interrupted run. Recovery returns exit 1 with import_writer_busy if a 1.0.2 writer holds the lock. A successful acknowledgement records the retry ID and UTC acknowledgement time and displays the interrupted run as abandoned in status. Repeating the same acknowledgement is idempotent. The original marker and retry outcomes are retained. Unacknowledged markers appear as in_progress and keep readiness false. The additive ledger is created on first acknowledgement and supported with existing schema 1 databases.

### Receipt audit acceptance

Exit 0 means a nonempty archive reconciled completely. Exit 2 means the audit completed but the bundle has a pending/unverified record, a conflict, or no records. Exit 1 means the audit could not complete. The JSON result also includes exitCode for completed scans.

Receipt matches count physical rows whose dedupe key has an index receipt. Equivalent JSON bodies are compared after canonicalizing object member order. IdenticalDuplicates counts repeat occurrences of the same identity and payload. ContentConflicts counts additional distinct payload variants after the first, and conflictingRecords counts all rows for those identities across segments. Such rows are excluded from agentConfirmedCommitted even if their identity has a receipt. Receipt matching provides an identity acknowledgement. Payload authenticity still depends on the provenance of the immutable bundle.

The audit uses a temporary disk-backed SQLite index of hashes and segment numbers. It buffers one bounded record at a time plus the capped receipt index and segment list. It accepts up to 10,000 matching bundle files, 32 directory levels, 200,000 index receipts subject to the existing 16 MiB and JSON complexity limits, and 4 MiB per archive row. Temporary scratch space grows with the number of rows and is cleaned up on normal completion or handled failure.
