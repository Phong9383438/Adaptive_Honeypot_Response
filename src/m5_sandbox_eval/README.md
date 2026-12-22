# Module 5: Sandbox Integration & Evaluation (`src/m5_sandbox_eval`)

- **Đáp ứng:** SP3 (triển khai trong sandbox, đo độ trễ) & SP4 (so sánh với baseline tĩnh, đánh giá Analyst Utility)
- **Phụ trách:** Khánh (C) & Phong (A)

## Cấu trúc con & tệp triển khai
- **`cowrie_bridge/decision_engine.py`** *(A đã hoàn thành)*: Cầu nối trọn gói nối **M1 → M2 → M3 → M4** thành 1 lời gọi duy nhất cho Cowrie sandbox:
  - Nhận sự kiện JSON thô của phiên (`decide_from_events()`) hoặc dict phiên đã gom (`decide_from_session()`).
  - Gọi `ClassifierBundle` (M2+M3) đoán lớp hành vi + độ tin cậy, tạo `State` và gọi chính sách M4 (`static`, `rule`, hoặc `bandit`) trả về JSON gọn gồm `action`, `action_scope`, `parse_ms`, `classifier_ms`, `policy_ms`, `total_inference_ms`, `total_e2e_ms`.
- `lab_traffic_gen/`: Kịch bản tự động sinh phiên tấn công có nhãn (recon, brute-force, dummy payload download, bot, kịch bản gõ tay) **chỉ chạy nội bộ trong mạng `host-only` `t15-lab`**.
- `latency_benchmark.py`: Đo độ trễ suy luận và độ trễ phản hồi SSH end-to-end (`p50`, `p95`, `p99`) giữa bản tĩnh và bản thích ứng.
- `analyst_utility.py`: Tính toán tự động 4 chỉ số Analyst Utility từ log thu được sau thực nghiệm đối chứng.

## Cách Khánh (C) gọi `DecisionEngine` trong Python hoặc CLI

```python
from src.m5_sandbox_eval.cowrie_bridge.decision_engine import DecisionEngine

engine = DecisionEngine(policy_name="rule")  # hoặc "static", "bandit"
result = engine.decide_from_events(raw_session_id, events_list)
action = result["action"]  # "static_default" | "tarpit_delay" | "mock_rich_output" | "early_terminate"
```

```powershell
python -m src.m5_sandbox_eval.cowrie_bridge.decision_engine `
  --log tests/fixtures/sample_cowrie.jsonl `
  --policy rule
```
