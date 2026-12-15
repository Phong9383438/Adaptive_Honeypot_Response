# Module 5: Sandbox Integration & Evaluation (`src/m5_sandbox_eval`)

- **Đáp ứng:** SP3 (triển khai trong sandbox, đo độ trễ) & SP4 (so sánh với baseline tĩnh, đánh giá Analyst Utility)
- **Phụ trách:** Khánh (C) & Phong (A)

## Cấu trúc con & tệp dự kiến triển khai
- `cowrie_bridge/`: Cầu nối cho phép Cowrie gọi bộ phân loại (`m3`) + chính sách (`m4`) theo thời gian thực và thực thi hành động phản hồi đã chọn.
- `lab_traffic_gen/`: Kịch bản tự động sinh phiên tấn công có nhãn (recon, brute-force, dummy payload download, bot, kịch bản gõ tay) **chỉ chạy nội bộ trong mạng `host-only` `t15-lab`**.
- `latency_benchmark.py`: Đo độ trễ suy luận và độ trễ phản hồi SSH end-to-end (`p50`, `p95`, `p99`) giữa bản tĩnh và bản thích ứng.
- `analyst_utility.py`: Tính toán tự động 4 chỉ số Analyst Utility từ log thu được sau thực nghiệm đối chứng.
