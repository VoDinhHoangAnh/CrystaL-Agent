# CrystaL Agent

Agent viết bằng Rust chạy trên Windows để thu thập Windows Event Log, theo dõi tiến trình và phát hiện hành vi bất thường theo bộ luật (đề tài SRS-TTTN-N20, Nhóm 21). Agent hoạt động ở chế độ chỉ quan sát (`observe-only`), không dùng ML/DL hay LLM, mà đánh dấu nghi ngờ dựa trên rule cấu hình được cùng điểm rủi ro thang 0 đến 10 để dễ kiểm tra lại bằng chứng gốc.

## AegisPulse Engine 1.0.2

CrystaL Agent thu thập và lưu telemetry tại endpoint. AegisPulse Engine nhập bản xuất offline đã commit để truy vấn event, finding và tương quan process–network. Xem [hướng dẫn Engine](AegisPulse-Engine/README.md) để chuẩn bị bản xuất và chạy CLI.

## Môi trường và dữ liệu lưu trữ

Dự án được build trên Windows 10/11 64-bit (máy lab cô lập) bằng Rust Edition 2024 (`rustc 1.100.0`, `cargo 1.100.0`) và Visual Studio Build Tools (`x86_64-pc-windows-msvc`).

Khi chạy trực tiếp trên Windows, agent đọc các kênh Event Log (`Security`, `System`, `Sysmon`, `TerminalServices`) khai báo trong `events.yaml` và lưu dữ liệu về `%ProgramData%\PBRA\`:
- `pbra.json` giữ toàn bộ trạng thái, raw event (mặc định 14 ngày) và normalized event (30 ngày).
- Thư mục `logs\` chứa các file JSON Lines tách theo nhóm gồm `Auth.log`, `Network.log`, `Sysmon.log` và `Suspicious.log`. Khi ổ đĩa còn dưới 512 MiB, log mới sẽ tự chuyển sang thư mục dự phòng trong `.env`.
- `archive-control\reverse.idx` lưu vị trí byte của từng bản ghi đã ghi ra file `.log` để phục vụ tra ngược nhanh.

## Chuẩn bị cấu hình và build

Clone repo về xong, bạn có thể tạo bản cấu hình cục bộ từ các file mẫu (nếu chưa copy, agent vẫn tự đọc fallback từ `events.example.yaml` và `rules.example.yaml` để chạy thử):

```powershell
Copy-Item .env.example .env
Copy-Item events.example.yaml events.yaml
Copy-Item rules.example.yaml rules.yaml
```

Trong đó `.env` và `rules.yaml` đã được chặn trong `.gitignore` để bạn chỉnh đường dẫn, ngưỡng điểm hoặc danh sách loại trừ riêng của máy mà không đẩy nhầm lên Git. Nếu máy lab có bật lọc Sysmon cho các rule `SYS-02..05`, bạn có thể thêm mã `8, 10, 11, 13` vào nhóm Sysmon trong `events.yaml`.

Build bản release trong PowerShell (nếu báo thiếu `link.exe`, mở bằng Developer PowerShell for VS hoặc gọi `vcvars64.bat` trước):

```powershell
cargo build --release
```

File chạy sẽ nằm ở `.\target\release\crystal-agent.exe`.

## Chạy agent trên Windows

Mở PowerShell bằng quyền Administrator tại thư mục dự án:

```powershell
.\target\release\crystal-agent.exe validate-sources
.\target\release\crystal-agent.exe run
```

Một vài lệnh dùng thường xuyên khi agent đang chạy hoặc sau khi thu log:

```powershell
.\target\release\crystal-agent.exe status
.\target\release\crystal-agent.exe auth-findings
```

Nếu muốn cài thành Windows Service tự khởi động cùng máy:

```powershell
.\target\release\crystal-agent.exe install
.\target\release\crystal-agent.exe start
Get-Service CrystaLAgent
```

Khi cần dừng hoặc gỡ service:

```powershell
.\target\release\crystal-agent.exe stop
.\target\release\crystal-agent.exe uninstall
```

## Xem cảnh báo nghi ngờ và truy vấn ngược log

Mỗi khi một cây tiến trình chạm mức `suspicious_behavior_score >= 4.0` (thang 10), agent ghi một dòng JSON vào `Suspicious.log` kèm `pid`, `ppid`, chuỗi gọi tiến trình `lineage`, danh sách rule đã khớp và `evidence_refs`.

```powershell
# Xem danh sách tiến trình bị đánh dấu nghi ngờ trong Suspicious.log
.\target\release\crystal-agent.exe suspicious --min-score 4.0 --limit 20

# Truy vấn ngược cả cây tiến trình (cha -> con), findings và XML gốc theo PID, GUID hoặc process_instance_id
.\target\release\crystal-agent.exe process trace <PID|GUID|INSTANCE_ID> --raw

# Xem chi tiết 1 event cụ thể kèm bản ghi trong archive và các sự kiện lân cận trong ±60 giây
.\target\release\crystal-agent.exe event show <event_id> --raw --context 60

# Phát lại dữ liệu mẫu (.xml, .jsonl hoặc cả thư mục) để xem thống kê rule và cân chỉnh trọng số
.\target\release\crystal-agent.exe replay testdata/sysmon
```

## Chạy phát lại dữ liệu mẫu N20

Bộ dữ liệu mẫu cho bài toán chuỗi phiên N20 nằm ở `sample_data_N20/`. Chạy phát lại và xuất nhật ký bằng chứng:

```powershell
.\target\release\crystal-agent.exe replay-n20 `
  sample_data_N20/events.yaml `
  sample_data_N20/phat_lai/binh_thuong_huan_luyen.jsonl `
  sample_data_N20/phat_lai/kiem_thu_tron.jsonl `
  evidence/FR-06/evidence_journal.json
```

Xem lại bằng chứng của một phiên cụ thể sau khi chạy xong:

```powershell
.\target\release\crystal-agent.exe review-n20 evidence/FR-06/evidence_journal.json D-TEST-DV1
```

Kết quả đối chiếu với `sample_data_N20/dap_an_phien.csv` sẽ bỏ 44 sự kiện ngoài danh sách ở tập huấn luyện bình thường và 11 sự kiện ngoài danh sách ở tập kiểm thử trộn (`KEYSTROKE`, `SCREEN_CAPTURE`, `CLIPBOARD_READ`). Cả 5 phiên `N-TEST-01..05` trả về `binh_thuong` (0 phản ứng), còn 3 phiên `D-TEST-DV1..DV3` trả về `bat_thuong` với đúng 1 phản ứng và 1 bản ghi bằng chứng cho mỗi phiên.

## Chạy test

```powershell
# Chạy toàn bộ test trong dự án
cargo test

# Chạy riêng bộ test N20 (FR-01..FR-08, NFR-02, NFR-04, D-TEST-DV1..DV3)
cargo test --test n20_dtest

# Chạy riêng test bộ luật hành vi, Suspicious.log và truy vấn ngược
cargo test --test reverse_query_and_rules
```
