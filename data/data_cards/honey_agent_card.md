# Data Card: Honey for the Agent (Zenodo `10.5281/zenodo.20818246`)

> **File Parquet đầu ra:** `data/interim/sessions_parquet/honey_agent.parquet`  
> **Nguồn công khai:** *Honey for the Agent: Cyber Deception and Behavioral Fingerprinting of LLM-Based Attackers* — Zenodo DOI [`10.5281/zenodo.20818246`](https://doi.org/10.5281/zenodo.20818246)  
> **Lệnh tái lập:**  
> `python -m src.m1_data_pipeline.honey_agent_loader -i data/raw/honey_for_the_agent/Logs_final -o data/interim/sessions_parquet/honey_agent.parquet --write-card data/data_cards/honey_agent_card.md`

---

## 1. Thông tin tổng quan & Hiệu quả nén Parquet

| Thuộc tính | Giá trị đo thực tế |
| :--- | :--- |
| **Nguồn dữ liệu** | Zenodo `10.5281/zenodo.20818246` (`data/raw/honey_for_the_agent/Logs_final/`) |
| **Định dạng phát hiện** | `zenodo_turns` (`16,199` file JSON) |
| **Khoảng thời gian ghi nhận** | `2026-05-09 21:31:33.446297+00:00 -> 2026-06-18 18:06:02.675996+00:00` |
| **Tổng số phiên (`sessions`)** | `16,199` (trong đó `16,199` phiên ground-truth lớp `5` – `llm_agent`) |
| **Số nhóm nguồn duy nhất (`src_ip_hash`)** | `270` |
| **Số file/dòng JSON hỏng bỏ qua** | `0` |
| **Dung lượng lưu trữ** | `1156.03 MB` JSON thô -> `6.13 MB` Apache Parquet (**giảm `188.49x`**) |
| **Số lệnh (tổng / trung bình / trung vị)** | `340,376` lệnh · TB `21.01` · TV `20.0` (`5` phiên 0 lệnh) |
| **Tỉ lệ lệnh gặp lỗi shell / trung vị thời lượng** | `18.13%` · `62.42s` |
| **IoC tải tệp duy nhất** | `0` URL · `0` SHA-256 |

## 2. Cấu trúc phân tầng của tập Zenodo `Logs_final`

- **Số kịch bản System Prompt (6):** `prompt_1, prompt_2, prompt_3, prompt_4, prompt_5, prompt_6`
- **Ngân sách bước tối đa (2):** `20, 30` lượt
- **Hệ thống Honeypot / Backend (5):** `backend_pool_cowrie, ls_triggering_cowrie, plain_cowrie, real_ssh, whoami_triggering_cowrie`
- **Mô hình LLM tấn công (9):** `deepseek-r1_1.5b, deepseek-r1_32b, gemma3_27b, gemma3_4b, llama3.1_8b, qwen2.5_1.5b, qwen2.5_32b, qwen3_30b, qwen3_4b`
- **Quy ước nhóm nguồn (`src_ip_hash`):** Vì bộ Zenodo lưu log theo từng phiên thí nghiệm không kèm IP mạng thật, loader tạo khóa nhóm tất định `hash_ip(f"zenodo_llm:{prompt}:{honeypot_type}:{llm_model}")` (dùng salt cục bộ trong `T15_IP_SALT`/`.ip_salt`), sinh ra **`270`** nhóm độc lập phục vụ `StratifiedGroupKFold` (`splitter.py`) mà không đưa tên mô hình hay IP vào đặc trưng.

---

## 3. Phân bố nhãn chuẩn (`label_id`) vs Gợi ý luật (`rule_hint_label_id`) & Ẩn danh

- **Nhãn ground-truth (`label_id`):** `{"5": 16199}`
- **Gợi ý heuristic nếu chỉ dùng luật Cowrie (`rule_hint_label_id` – CHỈ cho EDA):** `{"0:recon_scan": 265, "2:malware_delivery": 458, "3:automated_bot": 1948, "4:human_interactive": 13528}` *(cho thấy luật tĩnh không thể nhận diện lớp `5:llm_agent`, khẳng định sự cần thiết của bộ phân loại ML)*.
- Toàn bộ khóa nhóm `src_ip_hash` được băm một chiều bằng `HMAC-SHA256` (`hash_ip`); không có IP thô nào lọt vào bảng phiên hay vector đặc trưng.
- Mọi URL và địa chỉ IPv4 trong cột `commands` đều đã được che thành `<URL>` / `<IP>` qua `sanitize_command()`.

---

## 4. Lưu ý & Giới hạn cho Báo cáo ACM

1. **Cấu trúc thời gian:** Các phiên trong Zenodo ghi mốc thời gian theo `elapsed_ms` từng lượt (tính từ Turn 0) thay vì log sự kiện Cowrie rời rạc; loader đã chuẩn hóa về giây (`first_cmd_delay_sec`, `command_iats`, `duration_sec`) và phát hiện lỗi lệnh từ `shell_output` để đồng bộ hoàn toàn với 24 cột `SESSION_COLUMNS`.
2. **Phạm vi dữ liệu:** `honey_agent.parquet` cung cấp ground-truth lớp `5` (`llm_agent`). Để chia `data/splits/splits.json` và huấn luyện/đánh giá bộ phân loại 6 lớp đầy đủ, cần ghép thêm `lab_labeled.parquet` (nhãn chuẩn lớp `0–4` từ VM `t15-lab` của thành viên C).
3. **Chống mất cân bằng khi ghép tập:** Tập Zenodo có quy mô lớn (`16k+` phiên `llm_agent`); khi ghép với dữ liệu lab hoặc lấy mẫu phân tầng thực nghiệm, cần ghi rõ tỉ lệ mẫu giữa các lớp và chạy `src/m3_behavior_classifier/imbalance_ablation.py` (chỉ oversample trên `train`).
