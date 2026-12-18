# Module 2: Feature Engineering (`src/m2_feature_engineering`)

- **Đáp ứng:** SP1b (Trích xuất ma trận đặc trưng phiên & từ điển đặc trưng, cam kết không chứa IP)
- **Phụ trách:** Phong (A)

## Các tệp trong Module
- `command_tfidf.py`: Tách lệnh ghép (`;`, `&&`, `||`, `|`), lược bỏ tham số nhiễu để giữ cấu trúc chuỗi tên lệnh (`normalize_command_sequence`) và trích vector n-gram TF-IDF (`CommandTfidfExtractor`).
- `session_stats.py`: Trích xuất 20 đặc trưng số (`active_duration_sec` không cộng thời gian treo socket chờ timeout để đồng nhất giữa train offline và sandbox thời gian thực, `command_count`, `cmd_rate_per_sec`, `failed_cmd_ratio`, `iat_mean/std/min/max/cv`, `first_cmd_delay_sec` + cờ hiện diện, thống kê đăng nhập & truyền tệp), xử lý sạch `NaN`/`Inf`.
- `behavior_flags.py`: Trích xuất 7 cờ hành vi nhị phân (`has_download_cmd`, `has_chmod_or_exec`, `has_sensitive_access`, `has_recon_cmd`, `has_persistence_or_cleanup`, `has_interactive_nav`, `is_telnet`) trước khi lược bỏ tham số.
- `feature_pipeline.py`:
  - Class `SessionFeatureExtractor`: Hợp nhất 3 nhóm đặc trưng thành ma trận `scipy.sparse.csr_matrix`; chỉ `fit()` (`StandardScaler` + `TfidfVectorizer`) trên tập `train`; chốt chặn `FORBIDDEN_FEATURE_TOKENS` chống rò rỉ `src_ip_hash`/`label_id`/`rule_hint_label_id`.
  - Hỗ trợ `transform_single(session_dict)` (`< 1 ms`/phiên) để dùng trực tiếp trong cầu nối Cowrie sandbox ở Bước 6.
  - Xuất `X_train.npz` / `X_val.npz` / `X_test.npz` (hoặc `features.npz`), `feature_dictionary.json` và `feature_extractor.joblib`.

## Chạy nhanh từ dòng lệnh
```powershell
# Khi đã có file chia tập cố định splits.json (khuyên dùng để fit đúng trên train):
python -m src.m2_feature_engineering.feature_pipeline `
  -i data/interim/sessions_parquet/cowrie_kaggle.parquet `
  -o data/processed/features `
  --splits data/splits/splits.json
```
