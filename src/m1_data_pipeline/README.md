# Module 1: Data Pipeline (`src/m1_data_pipeline`)

- **Đáp ứng:** SP1 (Log Parsing, Ẩn danh IP & bảng phiên Apache Parquet)
- **Phụ trách:** Phong (A) – Cowrie parser, anonymizer, splitter · Tài (B) – Honey for the Agent / Dionaea loader, chạy split, EDA

## Các tệp trong Module
- `anonymizer.py`: `hash_ip()` (HMAC-SHA256, salt lấy từ `T15_IP_SALT` hoặc file `.ip_salt` đã git-ignore, **không nằm trong code**) và `sanitize_command()` (che URL → `<URL>`, IPv4 → `<IP>`).
- `schema.py`: Danh sách 24 cột chuẩn `SESSION_COLUMNS`. Loader của B phải xuất đúng schema này.
- `cowrie_parser.py`: Đọc `.json`/`.jsonl`/`.gz` và log xoay vòng theo ngày `cowrie.json.YYYY-MM-DD` (bỏ qua `cowrie.log*`), xử lý cuốn chiếu theo từng thư mục máy chủ để tiết kiệm RAM, tự lấy tên thư mục cha khi `sensor="localhost"`, gom theo `(sensor, session)`, tách `command.input` và `command.failed`, tự tính `duration_sec` nếu thiếu `session.closed`, thêm `first_cmd_delay_sec`, xuất Parquet. Báo số dòng JSON hỏng (`df.attrs["corrupted_lines"]`).
- `honey_agent_loader.py` *(B – Tài)*: Chuẩn hóa dữ liệu *Honey for the Agent* / `palisaderesearch/LLM-Honeypot-Logs` (tự nhận diện Cowrie JSON/GZ, wrapped `{"events": [...]}` hoặc JSONL/CSV) về đúng 24 cột `SESSION_COLUMNS`, tái sử dụng `hash_ip()` / `sanitize_command()`, gán nhãn `5: llm_agent` an toàn và hỗ trợ cập nhật Data Card tự động (`--write-card`). *(Lưu ý: `dionaea_parser.py` đã hạ ưu tiên cho MVP 1 tuần để tập trung trục SSH/Telnet).*
- `splitter.py`: `group_split()` chia train/val/test theo `src_ip_hash` (`StratifiedGroupKFold(n_splits=7)`, fallback `GroupShuffleSplit`), `split_report()` xem phân bố lớp, `save_splits()`/`load_splits()` lưu danh sách phiên cố định.

## Lưu ý quan trọng
- `rule_hint_label_id` chỉ là gợi ý để lọc nhanh. **Không dùng làm nhãn huấn luyện/đánh giá** (nhãn vòng tròn). Nhãn thật (`label_id`) lấy từ lab của C và Honey for the Agent.
- Parser xử lý cuốn chiếu từng thư mục máy chủ bằng bộ tích lũy gọn (`_SessionAccumulator`), parse ~1.4 GB JSON (518.192 phiên) trong ~49 giây thành file Parquet ~24.7 MB.
- `download_urls` giữ nguyên làm IoC cho Analyst Utility; đó là hạ tầng mã độc, không phải IP nguồn tấn công.

## Chạy nhanh
```powershell
# Parse log Cowrie (A)
python -m src.m1_data_pipeline.cowrie_parser `
  -i data/raw/cowrie/logs `
  -o data/interim/sessions_parquet/cowrie_kaggle.parquet `
  --source cowrie_kaggle

# Nạp Honey for the Agent & cập nhật Data Card (B)
python -m src.m1_data_pipeline.honey_agent_loader `
  -i data/raw/honey_for_the_agent `
  -o data/interim/sessions_parquet/honey_agent.parquet `
  --write-card data/data_cards/honey_agent_card.md
```
Thêm `--auto-label` cho `cowrie_parser.py` chỉ khi muốn xem nhanh phân bố gợi ý.
