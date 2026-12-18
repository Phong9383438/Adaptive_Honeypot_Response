# Data Card: Global SSH & Telnet Honeypot Logs (Cowrie – Kaggle)

> **File Parquet đầu ra:** `data/interim/sessions_parquet/cowrie_kaggle.parquet`  
> **Lệnh tái lập:**  
> `python -m src.m1_data_pipeline.cowrie_parser -i data/raw/cowrie/logs -o data/interim/sessions_parquet/cowrie_kaggle.parquet --source cowrie_kaggle`

---

## 1. Thông tin tổng quan & Hiệu quả nén Parquet

| Thuộc tính | Giá trị đo thực tế |
| :--- | :--- |
| **Nguồn dữ liệu** | Kaggle – *Global SSH & Telnet Honeypot Logs (Cowrie)* (`data/raw/cowrie/archive.zip`) |
| **Số máy chủ honeypot (nodes)** | `10` máy chủ Cloud (`cowrie-logs-*`), tổng cộng `83` file `cowrie.json*` |
| **Khoảng thời gian thu thập** | `2024-10-23 22:47:52 UTC` → `2024-10-31 16:39:59 UTC` (~8 ngày) |
| **Tổng số sự kiện JSON thô** | `3,308,028` sự kiện (`0` dòng JSON hỏng) |
| **Tổng số phiên (`sessions`)** | `518,192` phiên (`484,562` SSH · `33,630` Telnet) |
| **Số nguồn tấn công duy nhất (`src_ip_hash`)** | `13,429` nguồn (`0` IP khuyết; `0` địa chỉ IPv4 thô lọt vào `commands`) |
| **Dung lượng lưu trữ** | **`1,400.50 MB` JSON thô $\rightarrow$ `24.70 MB` Apache Parquet** *(giảm **56.7 lần** / tiết kiệm 98.2%)* |
| **Thời gian xử lý & đọc lại** | Parse toàn bộ: `~48.8s` · Đọc lại bảng 518k phiên bằng PyArrow: **`0.69s`** |

---

## 2. Thống kê tương tác & Chỉ báo IoC trong tập dữ liệu

- **Phiên đăng nhập thành công (`login_success_count > 0`):** `252,859` phiên (`48.80%`)
- **Phiên có nhập lệnh shell (`command_count > 0`):** `248,076` phiên (`47.87%`), trong đó đa số chỉ chạy 1–2 lệnh dò cấu hình/kiểm tra kết nối tự động (`echo -e "\x6F\x6B"`, `uname -s -v -n -r -m`), và `6,481` phiên chạy $> 2$ lệnh.
- **Phiên truyền tệp (`file_transfer_count > 0`):** `2,156` phiên, thu được **`99` mã băm SHA-256 duy nhất** và **`9` URL tải mẫu duy nhất**.

---

## 3. Phân bố sơ bộ theo gợi ý luật (`rule_hint_label_id`)

*(Lưu ý: `label_id` được giữ `Null` vì đây là log thực địa chưa có nhãn chuẩn. Bảng dưới thống kê cột `rule_hint_label_id` sau khi hiệu chỉnh theo thực tế giao thức SSH/SOC để phục vụ EDA, lọc mẫu và chứng minh mất cân bằng lớp ngoài Internet).*

| ID | Lớp hành vi | Số phiên | Tỉ lệ (%) | Ghi chú quan sát thực tế |
| :-: | :--- | ---: | ---: | :--- |
| `0` | `recon_scan` | `282,138` | `54.447%` | Gồm `37,916` phiên quét cổng/banner thuần (`0` login, `0` lệnh), `4,783` phiên kiểm tra đăng nhập rỗng và `239,439` phiên chạy $\le 2$ lệnh định danh nhanh (`echo ok`, `uname`). |
| `1` | `brute_force` | `227,418` | `43.887%` | Các phiên thử mật khẩu thất bại mà không vào được shell (`99.54%` đến từ các IP rải mật khẩu có trung vị `2,219` lần thử sai/IP, mỗi kết nối TCP thử 1 credential) hoặc nhồi $\ge 3$ lần sai trong 1 phiên. |
| `2` | `malware_delivery` | `2,509` | `0.484%` | Có sự kiện tải/thả tệp hoặc lệnh tải/cấp quyền chạy payload (`wget`, `chmod +x`, `curl -O`, thả SSH key...). |
| `3` | `automated_bot` | `6,126` | `1.182%` | Bot kịch bản bắn $> 2$ lệnh tự động (Mirai `sh/shell/enable/system`, bot quét MikroTik/Cisco, script thu thập cấu hình CPU), bao gồm cả các phiên bot bị trễ mạng quốc tế. |
| `4` | `human_interactive` | `1` | `0.0002%` | Phiên gõ lệnh điều hướng thủ công thật (`ls -> cd .. -> exit`). Chứng minh trên Internet công khai 99.999% lưu lượng vào honeypot là tự động — lớp `human_interactive` bắt buộc cần dữ liệu gõ tay có nhãn chuẩn từ Lab `t15-lab`. |
| `5` | `llm_agent` | `0` | `0.000%` | Bổ sung từ bộ *Honey for the Agent* hoặc `palisaderesearch/LLM-Honeypot-Logs`. |

---

## 4. Ý nghĩa đưa vào Báo cáo ACM & Bước tiếp theo
1. **Bằng chứng thực nghiệm đắt giá cho Báo cáo:** Mức nén `56.7x` (`0.69s` đọc) chứng minh lựa chọn Apache Parquet ở SP1; sự thống trị tuyệt đối của `recon_scan` + `brute_force` (`98.33%`) và độ hiếm cực đoan của tương tác người thật trên Internet chứng minh vì sao **Accuracy thông thường sẽ vô nghĩa** và bắt buộc phải dùng **`macro-F1`** kết hợp dữ liệu có nhãn từ Sandbox Lab (`t15-lab`) + *Honey for the Agent*.
2. **Tránh nhãn vòng tròn:** Chỉ dùng `rule_hint_label_id` cho EDA và lấy mẫu phân tầng nhỏ kiểm định thủ công; nhãn huấn luyện/đánh giá chính thức (`label_id`) lấy từ các nguồn có ground-truth độc lập (Lab của C + dataset LLM agent).
