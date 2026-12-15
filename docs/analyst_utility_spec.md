# Đặc Tả Chỉ Số Đánh Giá: Response Latency & Analyst Utility (SP3 & SP4)

## 1. Response Latency (Độ trễ phản hồi)
Đo lường chi phí thời gian của cơ chế thích ứng so với Cowrie mặc định (tĩnh):
- **Inference Latency (ms):** Thời gian trích đặc trưng phiên hiện tại + phân loại hành vi + chọn hành động từ Policy.
- **End-to-End SSH Response Latency (ms):** Thời gian từ lúc client gửi lệnh qua SSH trong mạng `host-only` đến lúc nhận được đầu ra phản hồi từ honeypot.
- **Thống kê bắt buộc báo cáo:** Trung vị (`p50`), `p95`, và `p99` trên hàng trăm lệnh kiểm thử.

## 2. Bốn chỉ số Analyst Utility (Giá trị hữu ích cho chuyên viên SOC)
1. **Độ dài tương tác thu thập được (`session_engagement`):** Thời lượng phiên có ích và số lượng lệnh hợp lệ thu được từ đối tượng cần theo dõi (`human_interactive`, `llm_agent`, `malware_delivery`).
2. **Số lượng chỉ báo tấn công thu được (`unique_iocs`):** Số lượng IoC duy nhất trích xuất được trên mỗi phiên (URL tải mã độc, mã băm SHA-256 tệp tải về, cặp credential mới, câu lệnh đặc trưng).
3. **Độ phủ kỹ thuật MITRE ATT&CK (`mitre_coverage`):** Số lượng kỹ thuật (Techniques – Txxxx) khác nhau quan sát và ánh xạ được từ chuỗi hành vi trong phiên.
4. **Khối lượng phiên cần xem xét thủ công (`manual_review_workload`):** Tỉ lệ/số lượng phiên nhiễu (dò quét nhẹ, bot lặp lại) được lọc hoặc kết thúc sớm giúp giảm tải cho SOC analyst.
