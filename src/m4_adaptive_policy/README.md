# Module 4: Adaptive Response Policy (`src/m4_adaptive_policy`)

- **Đáp ứng:** SP3 (nửa đầu – Chính sách chọn phản hồi thích ứng & Bộ mô phỏng)
- **Phụ trách:** Phong (A)

## Các tệp dự kiến triển khai
- `state_action_space.py`: Định nghĩa vector trạng thái (lớp dự đoán, độ tin cậy, bước hiện tại trong phiên, cờ đã tải file) và 4 hành động phản hồi MVP (`static_default`, `tarpit_delay`, `mock_rich_output`, `early_terminate`).
- `rule_policy.py`: Chính sách phản hồi dựa trên tập luật chuyên gia SOC.
- `bandit_policy.py`: Chính sách học trực tuyến nhẹ (Contextual Bandit) tối ưu phần thưởng thông tin thu được.
- `attacker_simulator.py`: Môi trường mô phỏng xác suất tiếp tục phiên của từng lớp kẻ tấn công để kiểm thử & làm ablation trước khi đưa vào sandbox thật.
