# Module 4: Adaptive Response Policy (`src/m4_adaptive_policy`)

- **Đáp ứng:** SP3 (nửa đầu – Chính sách chọn phản hồi thích ứng & Bộ mô phỏng)
- **Phụ trách:** Khánh (C)

## Các tệp trong Module
- `state_action_space.py`: Định nghĩa trạng thái `State(predicted_class, confidence, n_commands, file_downloaded)` và 4 hành động phản hồi MVP đọc từ `configs/project_config.yaml` (`static_default`, `tarpit_delay`, `mock_rich_output`, `early_terminate`), kèm chốt an toàn `ensure_sandbox_only()`.
- `static_policy.py`: Baseline tĩnh — luôn trả về `static_default`.
- `rule_policy.py`: Chính sách phản hồi dựa trên tập luật chuyên gia SOC (`confidence < 0.6` hoặc `file_downloaded=True` → `static_default`).
- `attacker_simulator.py`: Môi trường mô phỏng xác suất tiếp tục phiên và phần thưởng (`info_gain - action_cost`) với tham số giả định của nhóm trong `configs/project_config.yaml`.
- `bandit_policy.py`: Chính sách Contextual Bandit dạng bảng (`Epsilon-Greedy`, cập nhật theo *return-to-go* của cả phiên).
- `run_policy_ablation.py`: Chạy đối chứng `static` vs `rule` vs `bandit_untrained` vs `bandit` qua nhiều mức độ chính xác của classifier và đo độ trễ chọn hành động (`p50/p95/p99`).

## Chạy nhanh & Đầu ra
```powershell
python -m src.m4_adaptive_policy.run_policy_ablation
```
- Đầu ra: `artifacts/metrics/policy_ablation.csv`, `artifacts/metrics/policy_ablation.json`, `artifacts/metrics/policy_latency.json` và `artifacts/models/bandit_policy.json`.
- **Lưu ý:** Đây là số liệu **mô phỏng offline với tham số giả định**, phải trình bày tách biệt với kết quả thực nghiệm trên Cowrie sandbox thật (M5).
