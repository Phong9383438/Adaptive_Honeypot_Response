# Data Card: Honey for the Agent / LLM-Agent Honeypot Traces

> **Trạng thái hiện tại:** `[PENDING LOCAL DATASET]` — Thư mục `data/raw/honey_for_the_agent/` trên máy hiện chưa có dữ liệu gốc. Không có số liệu giả lập nào được điền vào bảng dưới đây. Sau khi tải dataset về `data/raw/honey_for_the_agent/`, chạy lệnh tái lập bên dưới để xuất `honey_agent.parquet` và tự động điền số liệu đo thực tế vào file này.
>
> **File Parquet đầu ra dự kiến:** `data/interim/sessions_parquet/honey_agent.parquet`  
> **Lệnh tái lập & cập nhật Data Card tự động:**  
> ```powershell
> python -m src.m1_data_pipeline.honey_agent_loader `
>   -i data/raw/honey_for_the_agent `
>   -o data/interim/sessions_parquet/honey_agent.parquet `
>   --write-card data/data_cards/honey_agent_card.md
> ```

---

## 1. Thông tin tổng quan & Hiệu quả nén Parquet

| Thuộc tính | Giá trị đo thực tế |
| :--- | :--- |
| **Nguồn dữ liệu mục tiêu** | *Honey for the Agent* / `palisaderesearch/LLM-Honeypot-Logs` (`data/raw/honey_for_the_agent/`) |
| **Vai trò trong bài toán 6 lớp** | Nguồn ground-truth xác thực cho lớp hiếm **`5` – `llm_agent`** (không xuất hiện trong `cowrie_kaggle.parquet`) |
| **Định dạng hỗ trợ bởi loader** | Tự động nhận diện (`auto`): Cowrie JSON/JSONL/GZ sự kiện (`cowrie.*`), file Cowrie bọc theo phiên (`{"events": [...]}`), hoặc bảng phiên JSON/JSONL/CSV |
| **Khoảng thời gian thu thập** | `[PENDING: chạy loader sau khi tải dữ liệu]` |
| **Tổng số phiên (`sessions`)** | `[PENDING]` |
| **Số phiên xác thực `llm_agent` (`label_id = 5`)** | `[PENDING]` |
| **Số nguồn tấn công duy nhất (`src_ip_hash`)** | `[PENDING]` |
| **Số dòng JSON hỏng bỏ qua** | `[PENDING]` |
| **Dung lượng lưu trữ (Raw → Parquet)** | `[PENDING]` |
| **Trung vị số lệnh / thời lượng phiên** | `[PENDING]` |

---

## 2. Chuẩn hóa Schema & Quy tắc An toàn / Chống rò rỉ dữ liệu

- **Schema chuẩn 24 cột:** `src/m1_data_pipeline/honey_agent_loader.py` xuất đúng thứ tự 24 cột `SESSION_COLUMNS` định nghĩa tại `src/m1_data_pipeline/schema.py`, đồng nhất hoàn toàn với `cowrie_parser.py` để có thể `pd.concat()` trực tiếp với `lab_labeled.parquet` và `cowrie_kaggle.parquet`.
- **Ẩn danh IP nguồn:** Tái sử dụng `hash_ip()` (`HMAC-SHA256`) từ `src/m1_data_pipeline/anonymizer.py` với salt lấy từ biến môi trường `T15_IP_SALT` hoặc file `.ip_salt` (đã git-ignore, tuyệt đối không hardcode trong mã nguồn).
- **Che hạ tầng trong lệnh:** Toàn bộ chuỗi lệnh trong cột `commands` được lọc qua `sanitize_command()` (URL → `<URL>`, IPv4 → `<IP>`), trong khi `download_urls` và `download_shasums` được giữ riêng làm chỉ báo IoC cho Analyst Utility.
- **Gán nhãn ground-truth an toàn:**
  - Nhãn `5` (`llm_agent`, import từ `BehaviorClass.LLM_AGENT` trong `src/common/taxonomy.py`) **chỉ** được gán cho các phiên đã xác thực là tác nhân LLM.
  - Nếu bản ghi có metadata chỉ rõ tác nhân không phải LLM (`is_llm=false`, `actor_type="human"`/`"bot"`/`"scanner"`), loader tuyệt đối không gán nhãn `llm_agent`.
  - Nếu dataset hỗn hợp chứa cả phiên chưa xác thực, dùng cờ `--require-explicit-llm-meta` để chỉ gán `label_id = 5` khi có metadata xác nhận LLM.
  - Cột `rule_hint_label_id` chỉ phục vụ đối chiếu/EDA, **không** dùng làm nhãn huấn luyện hay đánh giá.

---

## 3. Giới hạn cần ghi rõ trong Báo cáo ACM & Bước tiếp theo

1. **Xác nhận định dạng gốc:** Khi tải *Honey for the Agent* về `data/raw/honey_for_the_agent/`, cần kiểm tra trường `detected_formats` mà `honey_agent_loader.py` in ra để xác nhận dữ liệu có đúng chuẩn Cowrie JSON hay ở dạng trace/JSONL tùy chỉnh.
2. **Kiểm tra số lượng nhóm `src_ip_hash` cho `group_split`:** Nếu toàn bộ phiên LLM agent phát sinh từ quá ít địa chỉ IP nguồn (ví dụ `< 3` IP), `StratifiedGroupKFold` có thể không phân bổ được lớp `llm_agent` vào đủ cả 3 tập `train/val/test`. Khi đó cần kiểm tra `split_report()` trong `notebooks/01_eda_and_imbalance.ipynb` và ghi rõ cơ chế nhóm nguồn (ví dụ theo `agent_id`/`run_id` khi `src_ip` bị khuyết hoặc ẩn danh sẵn từ nguồn công bố).
3. **Mất cân bằng lớp cực đoan:** Số lượng phiên `llm_agent` rất nhỏ so với các lớp quét/brute-force; cần chạy `src/m3_behavior_classifier/imbalance_ablation.py` (chỉ oversample trên `train`) để định lượng tác động lên `macro-F1` và `llm_agent F1`.
