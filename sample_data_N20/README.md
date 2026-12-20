# Dữ liệu mẫu — SRS-TTTN-N20: Phát hiện chuỗi hành vi bất thường và phản ứng có bằng chứng trên thiết bị

> Toàn bộ dữ liệu là giả lập, sinh bằng chương trình với hạt giống cố định. Không có người, tổ chức hay hệ thống thật.

## Mục đích

Cung cấp danh sách loại sự kiện đóng, tệp phát lại 30 phiên bình thường để học mẫu, tệp kiểm thử trộn 5 phiên bình thường và 3 phiên lệch (thứ tự bị xáo, có lẫn sự kiện ngoài danh sách) và đáp án từng phiên.

## Danh mục tệp

| Tệp | Nội dung | Phục vụ |
|---|---|---|
| `events.yaml` | 12 loại sự kiện được phép | FR-01, FR-02, NFR-02 |
| `phat_lai/binh_thuong_huan_luyen.jsonl` | 230 sự kiện, 30 phiên (44 sự kiện ngoài danh sách) | FR-03 |
| `phat_lai/kiem_thu_tron.jsonl` | 58 sự kiện, 8 phiên, thứ tự xáo (11 ngoài danh sách) | FR-01..FR-06 |
| `dap_an_phien.csv` | Kết quả kỳ vọng và số phản ứng mỗi phiên | FR-04, FR-05 |

## Cách sử dụng

1. Học mẫu bình thường từ binh_thuong_huan_luyen.jsonl (sau khi lọc theo events.yaml).
2. Phát lại kiem_thu_tron.jsonl: bộ thu phải sắp theo ts trong từng session_id và bỏ sự kiện ngoài danh sách.
3. So kết quả phiên với dap_an_phien.csv; mỗi phiên D-TEST-* đúng 1 phản ứng và 1 bản ghi bằng chứng; phiên N-TEST-* không phản ứng.
4. Xóa phiên D-TEST-DV1 → cờ cách ly biến mất (NFR-04).
5. Khi có thiết bị lab (VM + auditd), ánh xạ sự kiện audit sang tên trong events.yaml và tạo thêm tệp phát lại thật.

## Kết quả mong đợi (đáp án để kiểm thử)

| Kiểm tra | Kết quả mong đợi |
|---|---|
| Sự kiện ngoài danh sách bị bỏ trong tệp kiểm thử | 11 |
| Phiên N-TEST-01..05 | binh_thuong, 0 phản ứng |
| Phiên D-TEST-DV1..DV3 | bat_thuong, đúng 1 phản ứng mỗi phiên |
| Nhật ký bằng chứng | Chỉ có mã sự kiện, thời điểm bắt đầu, lý do |

## Lưu ý

- Tên sự kiện là trừu tượng hóa; không thu nội dung tệp, URL hay phím gõ.

## Sinh lại dữ liệu

`python gen_data.py <thư mục đầu ra>` trong thư mục `_build` — cùng hạt giống cho cùng kết quả.
