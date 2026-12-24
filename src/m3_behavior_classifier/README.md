# Module 3: Behavior Classifier (`src/m3_behavior_classifier`)

- **Đáp ứng:** SP2 (Mô hình phân loại hành vi 6 lớp, Ablation mất cân bằng lớp & đánh giá `macro-F1`)
- **Phụ trách:** Phong (A) & Tài (B)

## Các tệp trong Module
- `baselines.py`:
  - Khởi tạo 3 mô hình chuẩn (`LogisticRegression`, `RandomForestClassifier`, `EncodedXGBClassifier`) với `seed=42`, hỗ trợ bật/tắt trọng số lớp cân bằng (`class_weight="balanced"` và `compute_sample_weight` + `LabelEncoder` an toàn cho XGBoost).
  - `ClassifierBundle`: Đóng gói trọn bộ `SessionFeatureExtractor` + mô hình tốt nhất vào 1 file `.joblib` duy nhất kèm hàm `predict_single(session_dict)` có đo sẵn `inference_ms` cho Bước 5 & 6.
- `evaluate_classifier.py`: Tính `macro-F1`, `weighted-F1`, `Precision/Recall/F1` từng lớp, ma trận nhầm lẫn có nhãn (`build_confusion_matrix_df`), độ quan trọng đặc trưng (`extract_feature_importance`) và xuất phiên dự đoán sai (`collect_misclassified_sessions`).
- `train_pipeline.py`:
  - Chia tập bằng `StratifiedGroupKFold(n_splits=7)` theo `src_ip_hash` (fallback `GroupShuffleSplit` khi thiếu nhãn/nhóm; không trùng nguồn giữa `train/val/test`), chỉ `fit` đặc trưng trên `train`.
  - Huấn luyện đối chứng **3 mô hình × 2 chế độ (`unweighted` vs `balanced`)** xuất bảng Ablation `model_comparison.csv`, `per_class_metrics.csv`, `confusion_matrix_best.csv`, `feature_importance_best.csv`, `misclassified_sessions_best.csv` và `best_classifier.joblib`.
- `imbalance_ablation.py` *(B – Tài)*:
  - So sánh **4 chiến lược xử lý mất cân bằng lớp** trên LR, RF, XGBoost (`seed=42`): `unweighted`, `class_weighted`, `random_oversample`, `sparse_smote` (oversampling/SMOTE **chỉ áp dụng trên tập `train`**, tuyệt đối không chạm `val`/`test`).
  - Xuất `artifacts/metrics/imbalance_ablation.csv` và `imbalance_ablation.json` (từ chối chạy nếu dữ liệu thiếu nhãn thật `label_id`).

## Cách chạy từ dòng lệnh

```powershell
# 1. Chạy chính thức khi đã có các bảng Parquet gán nhãn thật (Lab của C + Honey for the Agent):
python -m src.m3_behavior_classifier.train_pipeline `
  -i data/interim/sessions_parquet/lab_labeled.parquet data/interim/sessions_parquet/honey_agent.parquet `
  --save-splits data/splits/splits.json

# 2. Chạy ablation xử lý mất cân bằng lớp trên dữ liệu nhãn thật (B):
python -m src.m3_behavior_classifier.imbalance_ablation `
  -i data/interim/sessions_parquet/lab_labeled.parquet data/interim/sessions_parquet/honey_agent.parquet `
  --splits data/splits/splits.json

# 3. Chạy thử kiểm chứng pipeline & sinh model _dev tạm thời cho Bước 5-6:
python -m src.m3_behavior_classifier.train_pipeline `
  -i data/interim/sessions_parquet/cowrie_kaggle.parquet `
  --dev-smoke
```
