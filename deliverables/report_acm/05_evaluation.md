<!--
KHUNG CHƯƠNG 5 – ĐÁNH GIÁ THỰC NGHIỆM (bản nháp của C – Khánh, để A ráp vào báo cáo ACM).
Mọi số liệu lấy từ các tệp trong `artifacts/metrics/` (cột "Nguồn" cuối mỗi bảng). Mục đánh dấu [TODO] là chỗ còn thiếu dữ liệu/quyết định.
Độ dài mục tiêu: ~1,5–2 trang ACM (2 cột). Cắt bớt bảng 3–4 nếu thiếu chỗ.
-->

# 5. Đánh giá thực nghiệm

## 5.1 Mục tiêu và thiết lập

Chúng tôi trả lời ba câu hỏi: **(Q1)** bộ phân loại 6 lớp có đủ tốt, kể cả trên log thật ngoài phân phối huấn luyện? **(Q2)** hook thích ứng thêm bao nhiêu độ trễ so với Cowrie tĩnh? **(Q3)** bản thích ứng làm thay đổi gì ở bốn chỉ số hữu ích cho analyst (*Analyst Utility*)?

**Môi trường.** Máy ảo cô lập `t15-lab` (mạng host-only `192.168.56.0/24`, không có đường ra Internet) chạy Cowrie commit `d203e8e5` ở cổng 2222. Bản tĩnh dùng cấu hình mặc định; bản thích ứng thêm một plugin đầu ra (`t15adaptive`) gọi một *sidecar* quyết định chạy trên máy chủ, tối đa 50 ms, lỗi/timeout thì quay về `static_default` (*fail-open*). Bốn hành động: `static_default`, `tarpit_delay` (1,5 s), `mock_rich_output`, `early_terminate`. Chính sách thích ứng dùng trong thực nghiệm là bảng luật chuyên gia (`rule`); `early_terminate` chỉ được áp dụng khi phiên đã có ≥ 3 lệnh (Mục 5.5).

**Tải thí nghiệm.** Hai đợt chạy dùng cùng một bộ sinh phiên (`lab_traffic_gen`, `seed=42`, 40 phiên × 5 kịch bản = 200 phiên SSH thật, `--time-scale 0,2`): `run01_static` (Cowrie tĩnh) và `run02_adaptive`. Máy ảo được khôi phục từ snapshot sạch trước mỗi đợt.

## 5.2 Dữ liệu và bộ phân loại (Q1)

**Dữ liệu huấn luyện/đánh giá nội bộ** (600–640 phiên, chia theo nhóm, không trùng nhóm giữa train/val/test; chỉ `fit` đặc trưng trên train): 200 phiên lab có nhãn từ bộ sinh (+ 40 phiên `mirai_bot` ở v2) và 400 phiên `llm_agent` lấy ngẫu nhiên từ *Honey for the Agent* (16 199 phiên, CC-BY-4.0). Mỗi phiên lab là một nhóm riêng vì toàn bộ lab cùng một IP nguồn.

**Dữ liệu ngoài phân phối (độc lập).** 141 phiên Cowrie thật từ tập Kaggle (518 192 phiên, 8 ngày, 10 máy chủ), lấy mẫu theo chuỗi lệnh khác nhau (tập gốc lặp rất nhiều), nhãn gán thủ công theo hướng dẫn gán nhãn, **không** dùng để huấn luyện hay chọn mô hình.

**Bảng 1. Macro-F1 theo tập (mô hình chọn: Logistic Regression cân bằng lớp).**

| Tập | Số phiên | Accuracy | Macro-F1 | Ghi chú |
|---|---|---|---|---|
| Lab + Honey, test nội bộ, v1 | 86 | 0,988 | 0,983 | ≈ 6 phiên/lớp lab |
| Lab + Honey, test nội bộ, v2 (+Mirai) | 92 | 1,000 | 1,000 | lab là kịch bản tự sinh |
| Kaggle độc lập, v1 | 141 | 0,546 | 0,422 | 5 lớp có mẫu |
| Kaggle độc lập, v2 | 141 | 0,610 | 0,481 | 5 lớp có mẫu |

*Nguồn: `artifacts/models/model_card*.json`, `artifacts/metrics/external_kaggle_baseline_v1/`, `external_kaggle_v2/`.*

**Bảng 2. F1 từng lớp trên 141 phiên Kaggle độc lập.**

| Lớp | Số phiên | v1 | v2 |
|---|---|---|---|
| `recon_scan` | 41 | 0,85 | 0,85 |
| `brute_force` | 39 | 0,99 | 0,99 |
| `malware_delivery` | 15 | 0,04 | 0,10 |
| `automated_bot` | 45 | 0,24 | 0,48 |
| `human_interactive` | 1 | 0,00 | 0,00 |
| `llm_agent` | 0 | – | – |

*Nguồn: `artifacts/metrics/external_kaggle_v2/v1_vs_v2_per_class.csv`.*

**Nhận xét.** (i) Điểm gần 1,0 trên tập nội bộ **không** phản ánh khả năng khái quát hóa: lab là kịch bản tự sinh và mỗi lớp lab chỉ có vài phiên trong tập test. (ii) Trên log thật, `brute_force` và `recon_scan` ổn định, nhưng bot IoT kiểu Mirai bị nhầm sang `malware_delivery`/`human_interactive` (28/45 phiên `automated_bot` bị đoán `malware_delivery` ở v1, 18/45 ở v2). Thêm kịch bản `mirai_bot` cải thiện F1 `automated_bot` từ 0,24 lên 0,48, nhưng ngay cả họ Mirai đã dạy cũng mới nhận đúng 7/24 phiên, họ chưa dạy 7/20. (iii) Bộ dữ liệu thiếu `human_interactive` thật (1 phiên) và `llm_agent` ngoài *Honey for the Agent*; hai lớp này chưa được đánh giá ngoài phân phối. **[TODO: B – ablation xử lý mất cân bằng lớp chính thức (`imbalance_ablation`) và phân tích lỗi (`03_error_analysis.ipynb`) để chèn ở đây.]**

## 5.3 Độ trễ phản hồi (Q2)

Độ trễ đo ở phía kẻ tấn công (thời gian từ lúc gửi lệnh tới khi nhận lại dấu nhắc, n = 673 lệnh/đợt) và ở phía hook.

**Bảng 3. Độ trễ (ms).**

| Đại lượng | p50 | p95 | p99 |
|---|---|---|---|
| Cowrie tĩnh, mỗi lệnh (`run01`) | 4,0 | 11,8 | 12,9 |
| Thích ứng, mỗi lệnh, mọi kịch bản (`run02`) | 6,95 | 1509 | 1515 |
| Thích ứng, chỉ kịch bản `human_typing` | 6,9 | 11,2 | – |
| Hook: RTT tới sidecar | 3,35 | 3,80 | 4,23 |
| Hook: suy luận (parse + phân loại + chính sách), offline | 1,19 | 1,31 | 1,42 |

*Nguồn: `artifacts/metrics/latency_v2/latency_benchmark.json`, `run02_adaptive/adaptive_summary.json`.*

**Nhận xét.** Phần tăng ở p50 (+2,9 ms) khớp với RTT tới sidecar; p95/p99 của thích ứng bị chi phối bởi 40 phiên `tarpit_delay` (trễ 1,5 s là chủ ý, không phải chi phí hệ thống). Ghi chú kỹ thuật: bản đầu chưa tắt thuật toán Nagle cho kết nối SSH và kết nối sidecar, làm độ trễ của `human_typing` lên ≈ 50 ms (p50); bật `TCP_NODELAY` đưa về ≈ 7 ms. Độ trễ ở đây đo trong mạng host-only (không có độ trễ mạng thực tế), nên chỉ phản ánh chi phí xử lý.

## 5.4 Analyst Utility (Q3)

Bốn chỉ số: độ dài phiên và số lệnh hợp lệ (phiên đáng theo dõi), số IoC duy nhất, độ phủ kỹ thuật MITRE ATT&CK, và khối lượng phiên cần analyst xem tay.

**Bảng 4. Analyst Utility, 200 phiên mỗi bên.**

| Chỉ số | Tĩnh | Thích ứng (v2) | Chênh |
|---|---|---|---|
| Thời lượng phiên TB (s) | 4,567 | 4,579 | +0,012 |
| Lệnh hợp lệ TB / phiên | 6,112 | 6,112 | 0 |
| IoC duy nhất | 292 | 292 | 0 |
| Kỹ thuật MITRE | 11 | 11 | 0 |
| Phiên cần xem lại (replay offline) | 200 | 160 | −40 |

*Nguồn: `artifacts/metrics/run02_adaptive/analyst_utility.json`.*

**Nhận xét.** Sau khi thêm bảo vệ ở Mục 5.5, bản thích ứng **không làm mất** IoC hay kỹ thuật MITRE, nhưng cũng **không tăng** ba chỉ số đầu: hai hành động can thiệp là `mock_rich_output` (316 quyết định, 107 được áp dụng; 209 quyết định còn lại rơi vào lệnh không có đầu ra giả nên chạy như Cowrie gốc) và `tarpit_delay` (40), đều là hành động mà các chỉ số này không đo trực tiếp. Chỉ số "phiên cần xem lại" là kết quả replay chính sách offline trên toàn phiên; trong lần chạy sống không có `early_terminate` nào được áp dụng. Do đó chúng tôi **không kết luận** bản thích ứng tốt hơn về Analyst Utility trên lab này; kết quả chỉ cho thấy hook không làm hại và chi phí thấp. **[TODO: nếu còn thời gian, chạy thêm đợt có kịch bản `mirai_bot` và `recon_scan` ngắn để `early_terminate` có tác dụng đo được.]**

## 5.5 Một bài học thiết kế: cắt phiên quá sớm

Lần chạy đầu của bản thích ứng với mô hình chính thức cho kết quả xấu hơn bản tĩnh: ở lệnh đầu tiên, mọi kịch bản đều trông giống `recon_scan` nên 124/200 phiên bị `early_terminate` (40 `recon_scan` đúng, 40 `malware_download`, 40 `bot_script` và 4 `human_typing`), tức 44 phiên đáng theo dõi bị lọc nhầm. IoC loại URL biến mất, số kỹ thuật MITRE giảm 11 → 7; số phiên cần xem lại giảm 200 → 76 nhưng bằng cách loại nhầm. Sửa lại để chỉ cho phép `early_terminate` từ lệnh thứ ba trở đi loại bỏ hoàn toàn mất mát đó (Bảng 4). Đây là ví dụ cho thấy chính sách phải được đánh giá theo thông tin có sẵn **tại thời điểm quyết định**, không chỉ trên phiên đầy đủ.

## 5.6 Các mối đe dọa đến tính hợp lệ

- **Nhãn lab tự sinh.** Mô hình và bộ sinh cùng một người viết; điểm nội bộ ≈ 1,0 là lạc quan. Tập Kaggle độc lập là phép kiểm tra duy nhất ngoài phân phối.
- **Nhãn Kaggle do một người gán** (Claude, theo hướng dẫn gán nhãn), chưa được nhóm kiểm lại. 15 phiên Mirai chỉ gọi `tftp; wget` trống được gán `automated_bot` thay vì `malware_delivery` theo quy tắc ở hướng dẫn gán nhãn (mục 5). **[TODO: A/B kiểm lại ≥ 30 dòng trong `review_labels.csv`, điền cột `audited_by_team`.]**
- **Rò rỉ nhẹ ở kịch bản Mirai.** Hai họ Mirai trong lab được viết dựa trên các họ quan sát được ở mẫu Kaggle; kết quả ở họ "đã dạy" là lạc quan.
- **Mẫu Kaggle không đại diện tỉ lệ Internet** (lấy mẫu theo chuỗi lệnh khác nhau) và gần như không có `human_interactive`.
- **Lab chỉ SSH; Cowrie chặn tải về từ địa chỉ riêng** (`BLOCKED_IPS`), nên kịch bản `malware_download` không tải được tệp (`file_download.failed`) và IoC URL hiếm. Chúng tôi giữ nguyên Cowrie gốc, không vá.
- **Số seed ít**: đã lặp lại với 3 seed (42, 43, 44), kết quả Analyst Utility giống nhau ở cả ba (IoC 292/293/276 bằng nhau giữa static và adaptive, MITRE 11, review 200 -> 160), nhưng 3 lần chưa đủ để ước lượng khoảng tin cậy; latency static có nhiễu (seed 43: p50 8,7 ms, p95 31 ms). Chi tiết ở `CHECKLIST.md` mục M.
- **Chính sách bandit chưa được đưa vào sandbox**; so sánh bandit/luật chỉ nằm ở bộ mô phỏng (xem chương chính sách của A, tham số mô phỏng là giả định, không phải đo từ Cowrie).

## 5.7 Tái lập

Mã, `seed=42`, cấu hình (`configs/project_config.yaml`) và các tệp số liệu ở `artifacts/metrics/` nằm trong kho; dữ liệu thô (`data/raw/`) và mô hình `.joblib` không đưa lên git vì kích thước/quyền dữ liệu. Lệnh tái lập từng bước nằm ở `sandbox/network_isolation/CHECKLIST.md` (mục F–L) và `sandbox/cowrie_adaptive/README.md`.
