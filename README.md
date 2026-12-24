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
| **M1 – Data Pipeline** | `src/m1_data_pipeline/`, `data/` | **SP1** (Parser & Parquet) | **A (Phong)** & **B (Tài)** | `cowrie_parser.py`, `anonymizer.py`, `schema.py`, `splitter.py` (A); `honey_agent_loader.py` (B, *Dionaea hạ ưu tiên cho MVP 1 tuần*); Data Card & `data/splits/splits.json` |
| **M2 – Feature Engineering** | `src/m2_feature_engineering/` | **SP1** (Bộ đặc trưng) | **A (Phong)** | Ma trận đặc trưng 227 chiều (20 thống kê + 7 cờ + 200 TF-IDF, cấm IP) & từ điển đặc trưng |
| **M3 – Behavior Classifier** | `src/m3_behavior_classifier/` | **SP2** (Phân loại 6 lớp) | **A (Phong)** & **B (Tài)** | LR, RF, XGBoost + `ClassifierBundle` (`train_pipeline.py` – A); `imbalance_ablation.py` & `03_error_analysis.ipynb` (B); bảng **macro-F1** & confusion matrix |
| **M4 – Adaptive Policy** | `src/m4_adaptive_policy/` | **SP3** (Chọn response) | **C (Khánh)** | `state_action_space.py`, `static_policy.py`, `rule_policy.py`, `attacker_simulator.py`, `bandit_policy.py`, `run_policy_ablation.py` + kết quả mô phỏng |
| **M5 – Sandbox & Evaluation** | `src/m5_sandbox_eval/`, `sandbox/` | **SP3 & SP4** (Sandbox & Đánh giá) | **A (Phong)** & **C (Khánh)** | `cowrie_bridge/decision_engine.py` & `notebooks/05_end_to_end_demo.ipynb` (A); VM `t15-lab`, sinh traffic có nhãn, đo **End-to-End SSH Latency** & **Analyst Utility** (C) |

Chi tiết checklist công việc theo từng tuần xem tại [`docs/progress_tracker.md`](docs/progress_tracker.md).

---

## 3. Hướng dẫn cài đặt & Tái lập thí nghiệm từng bước (PowerShell)

### 3.1. Cài đặt môi trường & kiểm thử
```powershell
# 1. Tạo và kích hoạt môi trường ảo (Python 3.14)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt gói phụ thuộc đã ghim phiên bản và cài project dạng editable
pip install -r requirements.txt
pip install -e .

# 3. Chạy toàn bộ unit tests (78/78 pass)
pytest -v
```

> **Lưu ý về salt ẩn danh IP:** `anonymizer.py` đọc salt từ biến môi trường `T15_IP_SALT` hoặc file cục bộ `.ip_salt` (đã `.gitignore`, tuyệt đối không commit). Nếu 3 thành viên parse cùng log thô trên 3 máy khác nhau và cần khớp `src_ip_hash`, hãy trao đổi riêng để dùng chung cùng một giá trị `T15_IP_SALT`.

### 3.2. Chạy từng Module (M1 → M5)

```powershell
# [M1 - Cowrie Parser (A)] Chuyển log JSON thô sang Parquet 24 cột (không lộ IP)
python -m src.m1_data_pipeline.cowrie_parser `
  -i data/raw/cowrie/logs `
  -o data/interim/sessions_parquet/cowrie_kaggle.parquet `
  --source cowrie_kaggle

# [M1 - Honey for the Agent Loader (B)] Chuẩn hóa lớp 5 (llm_agent) & cập nhật Data Card
python -m src.m1_data_pipeline.honey_agent_loader `
  -i data/raw/honey_for_the_agent `
  -o data/interim/sessions_parquet/honey_agent.parquet `
  --write-card data/data_cards/honey_agent_card.md

# [M2 - Feature Engineering (A)] Trích ma trận 227 đặc trưng (fit chỉ trên tập train)
python -m src.m2_feature_engineering.feature_pipeline `
  -i data/interim/sessions_parquet/cowrie_kaggle.parquet `
  -o data/processed/features `
  --splits data/splits/splits.json

# [M3 - Train chính thức (A)] Khi đã có nhãn thật lab_labeled.parquet + honey_agent.parquet
python -m src.m3_behavior_classifier.train_pipeline `
  -i data/interim/sessions_parquet/lab_labeled.parquet `
     data/interim/sessions_parquet/honey_agent.parquet `
  --save-splits data/splits/splits.json

# [M3 - Kiểm thử pipeline kỹ thuật (A)] Chế độ --dev-smoke CHỈ kiểm tra code,
# sinh file *_dev.* (git-ignore). TUYỆT ĐỐI KHÔNG báo cáo macro-F1 từ chế độ này.
python -m src.m3_behavior_classifier.train_pipeline `
  -i data/interim/sessions_parquet/cowrie_kaggle.parquet `
  --dev-smoke

# [M3 - Ablation mất cân bằng lớp (B)] So sánh 4 chiến lược trên dữ liệu có nhãn thật
python -m src.m3_behavior_classifier.imbalance_ablation `
  -i data/interim/sessions_parquet/lab_labeled.parquet `
     data/interim/sessions_parquet/honey_agent.parquet `
  --splits data/splits/splits.json

# [M4 - Ablation chính sách mô phỏng (C)] Xuất policy_ablation.{csv,json} & policy_latency.json
python -m src.m4_adaptive_policy.run_policy_ablation

# [M5 - Cầu nối DecisionEngine CLI (A)] Test trọn chuỗi M1 -> M4 trên file log mẫu
python -m src.m5_sandbox_eval.cowrie_bridge.decision_engine `
  --log tests/fixtures/sample_cowrie.jsonl `
  --policy rule
```

Notebook minh họa xuyên suốt: `notebooks/05_end_to_end_demo.ipynb` (A), `notebooks/01_eda_and_imbalance.ipynb` và `notebooks/03_error_analysis.ipynb` (B).

> **Lưu ý trung thực khoa học:** Các kết quả trong `artifacts/metrics/policy_ablation.{csv,json}` và `policy_latency.json` đến từ **bộ mô phỏng M4 với tham số giả định** (tách biệt với số liệu thực nghiệm trên VM Cowrie `t15-lab`). Các file `*_dev.*` chỉ dùng kiểm thử kỹ thuật.
