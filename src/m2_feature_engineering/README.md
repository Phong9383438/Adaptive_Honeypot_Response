# Module 2: Feature Engineering (`src/m2_feature_engineering`)

- **Đáp ứng:** SP1 (nửa sau – Trích xuất đặc trưng phiên)
- **Phụ trách:** Phong (A)

## Các tệp dự kiến triển khai
- `command_tfidf.py`: Chuẩn hóa chuỗi lệnh (lược bỏ tham số nhiễu, giữ cấu trúc tên lệnh) và trích vector n-gram TF-IDF.
- `session_stats.py`: Tính số lượng lệnh, thời lượng phiên, trung bình & độ lệch chuẩn khoảng nghỉ giữa các lệnh, tỉ lệ lệnh lỗi, số lần thử đăng nhập & số credential duy nhất.
- `behavior_flags.py`: Trích xuất các cờ hành vi (`wget`/`curl`, `chmod +x`, truy cập `/etc/passwd`, lệnh dò thông tin hệ thống).
- `feature_pipeline.py`: Hợp nhất các nhóm đặc trưng (đảm bảo **không chứa IP**) và xuất ma trận đặc trưng kèm `feature_dictionary.json` vào `data/processed/features/`.
