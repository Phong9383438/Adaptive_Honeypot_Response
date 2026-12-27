# Kịch bản nói demo & nội dung slide "Hạn chế / Phân tích lỗi"

Dùng cùng `sandbox/demo/README.md` (lệnh chạy). Thời lượng demo ~4 phút. Câu nói in nghiêng là gợi ý lời thoại.

---

## Phần A. Kịch bản nói demo

### Mở màn (~20 s)
*"Đây là Cowrie chạy trong VM host-only, không có đường ra Internet. Bên trái là cửa sổ quyết định của sidecar: mỗi lệnh kẻ tấn công gõ, hệ thống phân loại phiên rồi chọn một hành động đáp trả. Bên phải là kẻ tấn công giả lập. Cả ba màn dùng cùng một kẻ tấn công, chỉ khác hành vi."*

### Màn 1: Bot (~60 s)
- Nhấn Enter ở cửa sổ B. Chỉ vào cột `label` và `action` ở cửa sổ A.
- *"Các lệnh do thám dồn dập, nhịp đều: bộ phân loại nhận `automated_bot`, chính sách chọn `tarpit_delay`. Cột ms ở cửa sổ B cho thấy một lệnh bị làm chậm khoảng 1,5 giây."*
- Nếu hỏi vì sao vài lệnh đầu là `recon_scan`: *"Phiên mới có 1-2 lệnh thì chưa đủ bằng chứng; hệ thống dùng guard `early_terminate` từ lệnh thứ 3 để không hành động sớm."*
- **Đừng giấu** việc tarpit chỉ xuất hiện một lần. Nói luôn: *"Lưu ý nó chỉ phạt một lần; lý do ở slide Hạn chế."*

### Màn 2: Người gõ tay (~60 s)
- *"Gõ từng phím, nghỉ giữa các lệnh: từ lệnh thứ 3-4 phiên được nhận là `human_interactive`, hành động là `mock_rich_output`: trả đầu ra phong phú hơn để giữ người này ở lại, lộ thêm hành vi."*
- Chỉ vào đầu ra dài hơn ở cửa sổ B.

### Màn 3: Tải tệp (~45 s)
- *"Kẻ tấn công `wget` một tệp. Đây là tệp giả vô hại của lab, nằm trong mạng host-only. Hệ thống nhận `malware_delivery` ngay từ lệnh `wget`. Hành động theo chính sách hiện tại là `static_default` (giữ nguyên hành vi mặc định), vì mẫu cần được thu thập, không cần can thiệp."*
- Nhấn mạnh: đây là chủ ý của chính sách, không phải lỗi.

### So sánh bản tĩnh (~30 s, nếu có thời gian hoặc chiếu video)
- *"Cùng kẻ tấn công vào Cowrie tĩnh: mọi lệnh trả lời tức thì (vài ms), không phân biệt bot, người hay tải mã độc."*

### Chốt (~15 s)
*"Hệ thống thích ứng quan sát được ai đang tấn công và phản ứng khác nhau. Còn một giới hạn thấy ngay trong màn 1, em xin trình bày ở slide tiếp theo."*

### Câu hỏi dự kiến
| Câu hỏi | Trả lời ngắn |
|---|---|
| Tại sao không dùng dữ liệu tấn công thật? | Ràng buộc an toàn: toàn bộ chạy trong mạng cô lập, không có tác động ra ngoài (xem `docs/safety_and_threat_model.md`). Dữ liệu lab tự sinh nên điểm đánh giá bão hòa, nêu ở slide Hạn chế. |
| Nhịp người chậm hơn có bị nhận sai không? | Có. Dữ liệu huấn luyện dùng `--time-scale 0.2`; nhịp 1,5-4,5 s từng bị đoán là `llm_agent`. Demo đã chỉnh nhịp khớp với phân phối huấn luyện. |
| Sao không sửa luôn cho tarpit bền vững? | Đã cân nhắc: chính sách stateful sẽ lệch số liệu chương 5 (đã đóng băng). Ghi là hướng phát triển. |
| Live hỏng thì sao? | Có video quay chạy thử trọn vẹn, chiếu thay thế. |

---

## Phần B. Slide "Hạn chế / Phân tích lỗi"

**Tiêu đề:** Hạn chế và phân tích lỗi

### 1. Vòng lặp phản hồi của `tarpit_delay` (phát hiện từ demo)
- Hiện tượng: bot bị `tarpit_delay` đúng một lần (+1509 ms), sau đó bộ phân loại đổi sang `human_interactive`.
- Nguyên nhân: đặc trưng thời gian (nhịp giữa các lệnh) là đầu vào của bộ phân loại, mà hành động tarpit lại làm giãn chính nhịp đó. Hành động của hệ thống làm nhiễu quan sát của chính nó.
- Chính sách hiện tại **stateless**: mỗi quyết định chỉ dựa vào dự đoán hiện tại, không nhớ "phiên này đã bị nhận là bot".
- Hướng sửa: giữ trạng thái "đã nhận bot" trong phiên (hoặc tính đặc trưng thời gian từ nhịp **trước** khi can thiệp). Chưa áp dụng để giữ nguyên số liệu chương 5 đã đóng băng.

### 2. Dữ liệu lab tự sinh
- 6 lớp, 600 phiên (lab 200 + `llm_agent` 400); tập test chỉ 86 phiên (6 phiên/lớp lab).
- Macro-F1 test = 0,983 (val 1,0), các mô hình khác 1,0: điểm bão hòa vì kịch bản do chính nhóm sinh ra. Đây là bằng chứng hệ thống chạy đúng, **không** phải ước lượng hiệu năng trên kẻ tấn công thật.

- Mẫu Kaggle 141 phiên không đại diện tỉ lệ Internet: tập gốc 518 192 phiên rất lặp (282k phiên recon chỉ có 27 chuỗi lệnh), nên `sample_for_review.py` chia theo nhãn gợi ý của bộ luật rồi lấy luân phiên qua các chuỗi lệnh khác nhau: 4 nhóm × 30 + 1 phiên `human_interactive` (cả tập chỉ có 1) + 20 phiên ngẫu nhiên đều = 141. Đa dạng nhưng không theo tỉ lệ thật; nhãn do một người gán, chưa được nhóm kiểm lại.

### 3. Nhạy với nhịp thời gian
- Mô hình học theo phân phối thời gian của dữ liệu lab (`--time-scale 0.2`). Nhịp người chậm (1,5-4,5 s) bị đoán nhầm thành `llm_agent`.
- Hàm ý: triển khai thật cần hiệu chỉnh lại đặc trưng thời gian theo môi trường.

### 4. Phiên ngắn
- 1-2 lệnh đầu thường bị đoán `recon_scan`; cần guard `early_terminate` từ lệnh thứ 3 nên hệ thống phản ứng chậm đúng ở giai đoạn đầu.

### 5. Phạm vi an toàn
- Chỉ trong mạng host-only; tệp tải về là tệp giả. Chưa kiểm thử trước kẻ tấn công thật, nên chưa đánh giá được tác động lên kẻ tấn công thật và nguy cơ bị phát hiện honeypot.

### Ghi chú trình bày (không ghi lên slide)
- Nói mục 1 như một **kết quả có giá trị**: demo phát hiện một lỗi thiết kế mà số liệu offline không lộ ra. Đây là điểm cộng cho phân tích lỗi.
- Số liệu ổn định qua seed: utility giống nhau giữa các seed 43, 44; hàng đợi review giảm 200 -> 160 và ổn định.
