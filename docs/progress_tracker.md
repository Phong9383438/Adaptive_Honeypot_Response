# Bảng Kiểm Soát Tiến Độ Theo Module & Tuần (Đề tài T15 – Group G06)

Tài liệu này dùng để theo dõi tiến độ từng **Module (M1 → M5)** và phân công giữa 3 thành viên:
- **A:** Nguyễn Thanh Phong
- **B:** Cao Tài
- **C:** Trương Quốc Khánh

---

## 1. Tiến độ theo Module kỹ thuật (SP1 → SP4)

### Module 1: `src/m1_data_pipeline/` (SP1a – Thu thập, Parser & Bảng phiên Parquet)
- [x] **[A]** Chốt lược đồ 6 lớp hành vi (`src/common/taxonomy.py`), cấu hình repo nền tảng (`pyproject.toml`, `.gitattributes`, đã khởi tạo GitHub `origin/main`) & hoàn thiện `docs/labeling_guide.md`.
- [x] **[B]** *(Phần code xong ở `4651511`)* Đã viết `honey_agent_loader.py` + unit tests + khung `data/data_cards/honey_agent_card.md`. *(Đã tải *Honey for the Agent* (Zenodo, CC-BY-4.0) về `data/raw/honey_for_the_agent/`, `honey_agent_loader` xuất `honey_agent.parquet` (16.199 phiên `llm_agent`, 270 nhóm) và điền Data Card, 2026-12-25.)*
- [x] **[A]** Viết `anonymizer.py`, `schema.py`, `cowrie_parser.py`: gom log JSON theo `(sensor, session)`, băm IP (`HMAC-SHA256`, salt không nằm trong code), che URL/IP trong lệnh, xuất `.parquet` vào `data/interim/sessions_parquet/`. Đã có unit tests và đã parse thành công 1.4 GB log thật (`518,192` phiên → `cowrie_kaggle.parquet` `24.7 MB`, kèm Data Card `data/data_cards/cowrie_kaggle_card.md`).
- [ ] **[B]** *(Tùy chọn, đã hạ ưu tiên cho kế hoạch 1 tuần)* `dionaea_parser.py`.
- [ ] **[B]** Chạy `notebooks/01_eda_and_imbalance.ipynb` *(đã có khung notebook ở `4651511`)* trên dữ liệu thật để xuất biểu đồ vào `artifacts/figures/`: phân bố lớp, độ dài phiên, lệnh phổ biến, bảng mất cân bằng lớp.
- [x] **[A]** `splitter.py` (`group_split`, `split_report`, `save_splits`) đã viết sẵn, chia theo `src_ip_hash` (`StratifiedGroupKFold`). **[B]** *(Đã chạy 2026-12-25 trên `train_labeled.parquet` = lab `run01_static` + `llm_agent` giới hạn 400 phiên; `data/splits/splits.json` lưu, 0 trùng nhóm.)*

### Module 2: `src/m2_feature_engineering/` (SP1b – Trích xuất đặc trưng)
- [x] **[A]** `command_tfidf.py`: tách lệnh ghép (`;`, `&&`, `||`, `|`), chuẩn hóa tên lệnh và trích n-gram TF-IDF.
- [x] **[A]** `session_stats.py`: 20 đặc trưng thống kê phiên, khoảng nghỉ IAT, độ trễ lệnh đầu, tỉ lệ lệnh lỗi và thống kê đăng nhập (sạch `NaN`/`Inf`).
- [x] **[A]** `behavior_flags.py`: 7 cờ hành vi (`wget`/`curl -O`, `chmod +x`, `/etc/passwd`/`.ssh`, lệnh dò hệ thống, persistence/cleanup, điều hướng tương tác, giao thức Telnet).
- [x] **[A]** `feature_pipeline.py`: chốt chặn tự động cấm `src_ip_hash`/`label_id`/`rule_hint_label_id`, hỗ trợ `transform_single()` cho sandbox và xuất ma trận `.npz` + `feature_dictionary.json` + `feature_extractor.joblib`.

### Module 3: `src/m3_behavior_classifier/` (SP2 – Mô hình phân loại hành vi)
- [x] **[A]** Xây dựng `baselines.py`, `evaluate_classifier.py`, `train_pipeline.py`: huấn luyện LR, RF, XGBoost với đối chứng Ablation (`unweighted` vs `balanced`), `random_seed: 42`, chia tập theo `src_ip_hash` và đóng gói `ClassifierBundle` (`predict_single` đo `inference_ms`).
- [x] **[A]** Xuất tự động `macro-F1`, F1 từng lớp, ma trận nhầm lẫn, top feature importance và danh sách mẫu nhầm vào `artifacts/metrics/` *(**Đã chạy chính thức 2026-12-25** (6 lớp, 600 phiên; lab 200 + `llm_agent` 400): best LR balanced, test macro-F1 = 0,983 (val 1,0); các mô hình khác 1,0. Test chỉ 86 phiên (6 phiên/lớp lab) và lab là kịch bản tự sinh nên điểm bão hòa, chỉ báo cáo kèm hạn chế này. `artifacts/models/best_classifier.joblib` (gitignore).)*.
- [x] **[B]** *(Phần code xong ở `4651511`)* Đã viết `imbalance_ablation.py` (4 chiến lược: `unweighted`, `class_weighted`, `random_oversample`, `sparse_smote` chỉ trên `train`) + unit tests. *(Còn chờ: chạy trên dữ liệu nhãn thật để xuất `imbalance_ablation.{csv,json}` chính thức).*
- [x] **[B]** *(Phần notebook xong ở `4651511`)* Đã tạo `notebooks/03_error_analysis.ipynb`. *(Còn chờ: chạy phân tích lỗi trên kết quả mô hình chính thức).*
- [x] **[C]** Tập test độc lập trên log thật: 141 phiên Cowrie Kaggle (lấy mẫu đa dạng chuỗi lệnh, `sample_for_review.py`), gán nhãn thủ công theo `docs/labeling_guide.md` (`artifacts/metrics/external_kaggle/review_labels.csv`; người gán: Claude, **cần nhóm kiểm lại**, cột `audited_by_team`), đánh giá bằng `evaluate_external.py`. Kết quả model chính thức: accuracy 0,546, macro-F1 (5 lớp có mẫu) 0,422; `brute_force` F1 0,99, `recon_scan` 0,85, nhưng `automated_bot` recall 0,13 (28/45 bot Mirai bị đoán `malware_delivery`) và `malware_delivery` F1 0,04: lệch miền lab -> thực tế (xem `external_summary.json`). **Sau khi thêm kịch bản lab `mirai_bot` (v2, 2026-12-25; 40 phiên `run03_mirai`, seed 43; model v2 LR balanced, test lab macro-F1 1,0 trên 92 phiên):** trên cùng 141 phiên Kaggle độc lập accuracy 0,546 -> 0,610, macro-F1 (5 lớp có mẫu) 0,422 -> 0,481; F1 `automated_bot` 0,24 -> 0,48 (recall 0,13 -> 0,31); `malware_delivery` 0,04 -> 0,10; `recon_scan`/`brute_force` không đổi (0,85/0,99). Bảng ở `artifacts/metrics/external_kaggle_v2/v1_vs_v2_per_class.csv`, theo họ bot ở `bot_family_breakdown.csv`: họ Mirai đã dạy vẫn chỉ nhận đúng 7/24 phiên, họ chưa dạy 7/20, nên lệch miền lab -> thực tế còn lớn; chưa dùng được để khẳng định khái quát hóa. Lưu ý: kịch bản Mirai viết dựa trên các họ thấy trong mẫu Kaggle nên kết quả họ 'seen' lạc quan. **Đây là mốc baseline ngoài phân phối v1 (model chưa có kịch bản Mirai), lưu ở `artifacts/metrics/external_kaggle_baseline_v1/`.** Mẫu không đại diện tỉ lệ Internet, chỉ 1 phiên `human_interactive`, không có `llm_agent`.
- [ ] **[B]** *(Đã cắt giảm cho kế hoạch nước rút 1 tuần)* Không bắt buộc thử LSTM / Transformer; tập trung chốt kết quả LR, RF, XGBoost.

### Module 4: `src/m4_adaptive_policy/` (SP3a – Chính sách phản hồi thích ứng & Mô phỏng)
- [x] **[C]** `state_action_space.py`: định nghĩa trạng thái (lớp dự đoán, độ tin cậy, bước hiện tại, cờ tải file) & **4 hành động phản hồi MVP** (`static_default`, `tarpit_delay`, `mock_rich_output`, `early_terminate`), kèm `ensure_sandbox_only()`.
- [x] **[C]** `static_policy.py` & `rule_policy.py`: baseline tĩnh và chính sách phản hồi dựa trên luật chuyên gia SOC.
- [x] **[C]** `attacker_simulator.py`: dựng bộ mô phỏng kẻ tấn công và hàm phần thưởng (thông tin thu được trừ chi phí; ghi rõ giới hạn tham số giả định trong báo cáo).
- [x] **[C]** `bandit_policy.py` & `run_policy_ablation.py`: triển khai Contextual Bandit (`Epsilon-Greedy` return-to-go), xuất `artifacts/metrics/policy_ablation.{csv,json}` và `policy_latency.json` (`rule p99=0.0002ms`, `bandit p99=0.039ms`).

### Module 5: `src/m5_sandbox_eval/` & `sandbox/` (SP3b & SP4 – Sandbox, Độ trễ & Analyst Utility)
- [x] **[C]** Dựng VM `t15-lab` cô lập mạng `host-only`, cài Cowrie sạch, chụp snapshot gốc (`sandbox/network_isolation/`). *(Đã soạn xong: hướng dẫn `README.md`, `CHECKLIST.md`, `verify_isolation.sh`, `verify_host.ps1`, `sandbox/cowrie_static/` (cài đặt, `userdb.txt`, payload giả). **Hoàn tất 2026-12-25:** VM chỉ còn card VMnet1, `verify_isolation.sh` (B1-B9) và `verify_host.ps1` PASS, Cowrie tĩnh commit `d203e8e5` ở `:2222`, snapshot `s0-ubuntu-clean` và `s2-lab-clean-isolated` đã chụp (xem `CHECKLIST.md` mục F).**)*
- [x] **[C]** Viết script sinh phiên tấn công có nhãn trong lab (`src/m5_sandbox_eval/lab_traffic_gen/`) cho các kịch bản: quét, brute-force, tải file giả, bot, gõ tay. *(Chế độ `--dry-run` và `--ssh` (paramiko, chốt chặn `lab.network_cidr`) đều xong; `--ssh` đã test với server SSH giả cục bộ, đã chạy với Cowrie thật: `run01_static` (200 phiên SSH, seed 42, `--time-scale 0.2`) khớp nhãn 200/200.)*
- [x] **[C]** Đo **Response Latency baseline** của Cowrie tĩnh (trung vị, p95, p99) và tính **Analyst Utility baseline** (4 chỉ số). *(Offline xong: `latency_benchmark.py` + `analyst_utility.py`. Số liệu baseline thật trên Cowrie tĩnh cần VM; số hiện có dùng model `_dev`, chưa báo cáo.)*
- [ ] **[A + C]** Xây dựng cầu nối `cowrie_bridge/` tích hợp bộ phân loại + chính sách vào Cowrie trong sandbox *(A đã xong `decision_engine.py` + unit tests nối thông M1→M4; C đã soạn `sandbox/cowrie_adaptive/HOOK_DESIGN.md` (sidecar + hook mỏng, 3 hành động) đã quyết định làm tiếp không chờ A xác nhận; xem tiến độ hook ở `sandbox/cowrie_adaptive/`)*. *(Hook + sidecar đã code và kiểm chứng trong VM: `sandbox/cowrie_adaptive/` (`t15adaptive.py` plugin output, `decision_sidecar.py` trên host, 4 hành động + fail-open, test `tests/test_decision_sidecar.py`). Còn: chụp snapshot `s3-adaptive-hook`, chạy `run02_adaptive`, và model chính thức thay cho `_dev`.)*
- [ ] **[C]** Chạy đối chiếu cùng kịch bản trên bản tĩnh (`sandbox/cowrie_static/`) và bản thích ứng (`sandbox/cowrie_adaptive/`); đo latency end-to-end và 4 chỉ số Analyst Utility chính thức. *(Đã xong nửa bản tĩnh: `run01_static`, 200 phiên, latency SSH 673 mẫu p50 4,0 ms / p95 11,8 ms / p99 13,5 ms. Bản thích ứng `run02_adaptive` đã chạy cùng seed 42 và `--time-scale 0.2` (200/200 khớp nhãn) nhưng với model `_dev` nên chỉ kiểm chứng pipeline: 100% `early_terminate`; so sánh ở `CHECKLIST.md` mục I. `run02_adaptive` đã chạy lại với model chính thức (2026-12-25): review 200 -> 76 nhưng 80 phiên malware/bot bị cắt nhầm ở lệnh đầu và latency client human_typing tăng ~46 ms chưa giải thích; xem `CHECKLIST.md` mục J. Đã sửa (guard `early_terminate` từ lệnh 3, `TCP_NODELAY`, log `t15.timing`) và chạy lại `run02_adaptive`: 0 mất IoC/MITRE, latency client chênh chỉ ~3 ms (nguyên nhân 46 ms là Nagle/delayed ACK), xem `CHECKLIST.md` mục K. Đã chạy lại với model v2 (2026-12-25): kết quả gần như không đổi (mục L). Đã lặp lại với seed 43, 44 (mục M): utility adaptive = static ở cả 3 seed, review 200 -> 160 ổn định. Đã backup dữ liệu gitignore (log lab, parquet, model `.joblib`, splits) thành `t15_gitignored_data_20261225.zip` (25 MB, kèm SHA-256) ngoài repo ở `D:\Adaptive_Honeypot_Backup\`; Honey for the Agent và Kaggle thô không backup vì tải lại được. Nên chép thêm bản zip lên Drive/USB của nhóm. Script demo trực tiếp 3 màn ở `sandbox/demo/` (chưa chạy thử trên VM thật).)*
- [x] **[A]** Hoàn thiện `notebooks/05_end_to_end_demo.ipynb` chạy xuyên suốt từ log → phiên → dự đoán → hành động đề xuất & đối chiếu chính sách.

---

## 2. Mốc kiểm soát theo Timeline 5 tuần (Kế hoạch nhóm)

| Tuần | Mục tiêu trọng tâm | A (Phong) | B (Cao Tài) | C (Quốc Khánh) |
| :--- | :--- | :--- | :--- | :--- |
| **Tuần 1** *(31/10 – 08/11)* | Nền tảng, Pipeline, Baseline & Ghép Sandbox sơ bộ | Thiết lập repo & nhãn; parser Cowrie → Parquet; trích đặc trưng; cùng B train LR/RF/XGB; viết Rule/Bandit + Simulator; ghép sandbox & demo notebook | Tải Cowrie/Dionaea + Honey for the Agent, làm Data Card; EDA + parser Dionaea; chia train/val/test theo nguồn; xử lý lệch lớp & lớp LLM; phân tích lỗi | Dựng VM `t15-lab` host-only + snapshot; sinh log có nhãn trong lab; đo latency & 4 chỉ số Analyst Utility baseline; viết cầu nối Cowrie; chạy đối chiếu sơ bộ; dựng khung slide |
| **Tuần 2** *(09/11 – 15/11)* | Tinh chỉnh phương pháp & Đánh giá chính thức | So sánh Bandit vs. Luật, làm ablation từng thành phần, ghi rõ tham số mô phỏng | Hoàn thiện `macro-F1` & F1 từng lớp; thử thêm LSTM/Transformer (nếu kịp) | Đo chính thức latency end-to-end (p50/p95/p99) và 4 chỉ số Analyst Utility giữa bản thích ứng vs. bản tĩnh |
| **Tuần 3** *(16/11 – 22/11)* | Viết báo cáo ACM (tối đa 8 trang) | Chương hệ thống, chính sách, mô phỏng, thiết lập thí nghiệm; ráp khung báo cáo | Chương dữ liệu & mô hình (nguồn dữ liệu, gán nhãn, đặc trưng, kết quả phân loại) | Chương đánh giá thực nghiệm (latency, analyst utility, đối chứng với baseline tĩnh) |
| **Tuần 4** *(23/11 – 29/11)* | Dự phòng & Hoàn thiện Slide/Poster | Chạy bổ sung nếu thiếu/mâu thuẫn số liệu; sửa nháp báo cáo | Bổ sung phân tích còn thiếu; làm slide phần dữ liệu & mô hình | Chạy lại thí nghiệm cần thiết; làm slide phần đánh giá |
| **Tuần 5** *(30/11 – 03/12)* | Đóng băng thực nghiệm & Tổng duyệt | Đóng băng code/seed, ráp báo cáo tổng, kiểm khớp số liệu, chạy lại demo | Rà soát chương phụ trách & slide, tập phản biện | Rà soát chương phụ trách & slide, tập phản biện |

---

## 3. Checklist Sản phẩm bắt buộc nộp môn NT522 (`deliverables/`)
- [ ] Proposal 1 trang (`deliverables/proposal/`)
- [ ] Báo cáo Milestone A & B (`deliverables/milestones/`)
- [x] Mã nguồn sạch + `configs/` + `requirements.txt` + `README.md` tái lập được (`78/78` unit tests pass)
- [ ] Báo cáo cuối kỳ định dạng ACM tối đa 8 trang (`deliverables/report_acm/`) *(C đã soạn khung nháp chương Đánh giá thực nghiệm: `deliverables/report_acm/05_evaluation.md`, còn các mục [TODO] cần B/A)*
- [x] Slide thuyết trình (`deliverables/slides/T15_G06_slides.pptx`, 11 slide + ghi chú nói; bản nháp, **chưa được mở/soát bằng PowerPoint**, chỉ qua validate cấu trúc; sinh lại bằng `deliverables/slides/build_slides.js`)
- [ ] Poster (`deliverables/poster/`)
- [ ] Demo tái lập được (`notebooks/05_end_to_end_demo.ipynb` & `deliverables/demo/`)
