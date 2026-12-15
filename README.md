# T15 – Adaptive Honeypot Response with Machine Learning (Group G06)

> **Môn học:** NT522 (HK1 2026–2027) · **Nhóm chủ đề:** Deception / SOC  
> **Thành viên (Group G06):** Nguyễn Thanh Phong (A) · Cao Tài (B) · Trương Quốc Khánh (C)  
> **Nguyên tắc an toàn:** Toàn bộ thực nghiệm chỉ chạy trong mạng cô lập `host-only` (`t15-lab`), ẩn danh/băm địa chỉ IP và tuyệt đối không phát tán mã độc hay tấn công ra ngoài lab.

---

## 1. Kiến trúc thư mục theo Module (SP1 → SP4)

Dự án được chia thành **5 module mã nguồn độc lập** trong `src/` ánh xạ trực tiếp tới 4 Sản phẩm tối thiểu (SP1–SP4) và các thư mục dữ liệu, thực nghiệm, báo cáo theo chuẩn tái lập của Rubric NT522:

```text
Project/
├── configs/                        # Cấu hình tập trung (seed, 6 lớp hành vi, actions, tham số mô hình)
│   └── project_config.yaml
├── data/                           # Vòng đời dữ liệu (Raw -> Parquet -> Features -> Splits)
│   ├── raw/                        # Log gốc (không đẩy file nặng lên Git)
│   │   ├── cowrie/                 # Log JSON từ Cowrie public
│   │   ├── dionaea/                # Log kết nối / mã băm mẫu từ Dionaea public
│   │   ├── honey_for_the_agent/    # Dataset tác nhân tấn công LLM
│   │   └── lab_labeled/            # Log có nhãn sinh từ mạng host-only t15-lab
│   ├── interim/sessions_parquet/   # Bảng phiên chuẩn hóa lưu dạng Apache Parquet (IP đã băm)
│   ├── processed/features/         # Ma trận đặc trưng & từ điển đặc trưng (feature dictionary)
│   ├── splits/                     # Danh sách mã phiên cố định (train/val/test group-stratified)
│   └── data_cards/                 # Bảng mô tả dataset (Data Card)
├── src/                            # Mã nguồn chia theo Module để kiểm soát tiến độ
│   ├── common/                     # Tiện ích dùng chung (seed, I/O Parquet, logging, constants)
│   ├── m1_data_pipeline/           # [Module 1 - SP1a] Parser Cowrie/Dionaea/LLM & gộp phiên Parquet
│   ├── m2_feature_engineering/     # [Module 2 - SP1b] Trích xuất TF-IDF lệnh, thống kê phiên, cờ hành vi
│   ├── m3_behavior_classifier/     # [Module 3 - SP2] Huấn luyện LR, RF, XGBoost (+ chuỗi), tính macro-F1
│   ├── m4_adaptive_policy/         # [Module 4 - SP3a] Chính sách phản hồi (Rule / Bandit) & Simulator
│   └── m5_sandbox_eval/            # [Module 5 - SP3b & SP4] Cầu nối Cowrie, đo Latency & Analyst Utility
│       ├── cowrie_bridge/          # Hook/plugin gọi bộ phân loại & thực thi phản hồi trong Cowrie
│       └── lab_traffic_gen/        # Script sinh kịch bản tấn công có nhãn (CHỈ chạy trong host-only lab)
├── sandbox/                        # Cấu hình hạ tầng VM t15-lab & đối chứng
│   ├── cowrie_static/              # Cấu hình Cowrie mặc định (Baseline tĩnh)
│   ├── cowrie_adaptive/            # Cấu hình Cowrie tích hợp chính sách thích ứng
│   └── network_isolation/          # Checklist cô lập mạng host-only & quản lý snapshot sạch
├── notebooks/                      # Notebook khám phá, huấn luyện, mô phỏng và Demo end-to-end
├── artifacts/                      # Kết quả thực nghiệm (models, bảng CSV metrics, biểu đồ, log đo trễ)
│   ├── models/
│   ├── metrics/
│   ├── figures/
│   └── logs_benchmark/
├── tests/                          # Unit tests kiểm tra chống rò rỉ IP, chia tập dữ liệu & độ trễ
├── docs/                           # Tài liệu kỹ thuật nội bộ & theo dõi tiến độ
│   ├── progress_tracker.md         # Bảng theo dõi tiến độ theo Module & Phân công A - B - C
│   ├── labeling_guide.md           # Hướng dẫn gán nhãn 6 lớp hành vi
│   ├── analyst_utility_spec.md     # Định nghĩa 4 chỉ số Analyst Utility & MITRE ATT&CK mapping
│   └── safety_and_threat_model.md  # Threat model & cam kết an toàn nghiên cứu
├── deliverables/                   # Sản phẩm bắt buộc nộp theo quy định môn NT522
│   ├── proposal/                   # Đề cương 1 trang
│   ├── milestones/                 # Báo cáo tiến độ Milestone A, B
│   ├── report_acm/                 # Báo cáo cuối kỳ chuẩn ACM (tối đa 8 trang)
│   ├── slides/                     # Slide thuyết trình
│   ├── poster/                     # Poster tổng kết
│   └── demo/                       # Kịch bản & video/notebook demo tái lập
├── requirements.txt
└── .gitignore
```

---

## 2. Ánh xạ Module ↔ Sản phẩm tối thiểu ↔ Phụ trách

| Module | Thư mục chính | Sản phẩm đáp ứng | Phụ trách chính | Đầu ra kiểm tra (Deliverable) |
| :--- | :--- | :--- | :---: | :--- |
| **M1 – Data Pipeline** | `src/m1_data_pipeline/`, `data/` | **SP1** (Parser & Parquet) | **A (Phong)** & **B (Tài)** | Hàm `parse_sessions()`, file `.parquet`, Data Card, bộ `splits/` cố định |
| **M2 – Feature Engineering** | `src/m2_feature_engineering/` | **SP1** (Bộ đặc trưng) | **A (Phong)** | Ma trận đặc trưng (TF-IDF + stats + flags, không chứa IP) & từ điển đặc trưng |
| **M3 – Behavior Classifier** | `src/m3_behavior_classifier/` | **SP2** (Phân loại 6 lớp) | **A (Phong)** & **B (Tài)** | LR, RF, XGBoost (+ xử lý lệch lớp), bảng **macro-F1**, confusion matrix, error analysis |
| **M4 – Adaptive Policy** | `src/m4_adaptive_policy/` | **SP3** (Chọn response) | **A (Phong)** | Không gian state/action, Rule policy, Contextual Bandit, Attacker Simulator, độ trễ suy luận |
| **M5 – Sandbox & Evaluation** | `src/m5_sandbox_eval/`, `sandbox/` | **SP3 & SP4** (Sandbox & Đánh giá) | **C (Khánh)** & **A (Phong)** | Cầu nối Cowrie trong `t15-lab`, bảng đo **Response Latency** (p50/p95/p99) & **Analyst Utility** |

Chi tiết checklist công việc theo từng tuần xem tại [`docs/progress_tracker.md`](docs/progress_tracker.md).
