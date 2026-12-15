# Module 3: Behavior Classifier (`src/m3_behavior_classifier`)

- **Đáp ứng:** SP2 (Mô hình phân loại hành vi 6 lớp & đánh giá `macro-F1`)
- **Phụ trách:** Phong (A) & Tài (B)

## Các tệp dự kiến triển khai
- `baselines.py`: Huấn luyện Logistic Regression, Random Forest, XGBoost với trọng số lớp (`class_weight`).
- `imbalance.py`: Xử lý mất cân bằng dữ liệu (oversampling chỉ áp dụng trên tập `train`) và so sánh ablation trước/sau.
- `sequence_models.py`: *(Mở rộng Tuần 2)* Mô hình chuỗi LSTM / Transformer nhẹ trên chuỗi lệnh để đối chiếu với đặc trưng thống kê.
- `evaluate_classifier.py`: Tính `macro-F1`, F1 từng lớp, ma trận nhầm lẫn, feature importance và xuất mẫu dự đoán sai phục vụ phân tích lỗi.
