from pathlib import Path
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

# Cấu hình đường dẫn theo cấu trúc dự án
ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data" / "processed"
MODELS_DIR = ROOT_DIR / "models"
REPORTS_DATA_DIR = ROOT_DIR / "reports" / "data"

MODELS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DATA_DIR.mkdir(parents=True, exist_ok=True)

TARGET_COL = "label"  # 0 = Phishing (rủi ro), 1 = Safe (an toàn)
RANDOM_STATE = 42


def eval_binary(y_true, y_pred, pos_label_risk=0):
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "phishing_precision": round(float(precision_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
        "phishing_recall": round(float(recall_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
        "phishing_f1": round(float(f1_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
    }


def load_and_prepare_data():
    train_df = pd.read_csv(DATA_DIR / "train.csv")
    val_df = pd.read_csv(DATA_DIR / "val.csv")

    feature_cols = [
        c for c in train_df.columns
        if c != TARGET_COL and pd.api.types.is_numeric_dtype(train_df[c])
    ]

    # Tính median chỉ từ tập train để xử lý an toàn nếu có NaN/inf phát sinh khi nạp
    train_num = train_df[feature_cols].replace([np.inf, -np.inf], np.nan)
    medians = train_num.median(numeric_only=True)

    def clean_split(df: pd.DataFrame):
        X = df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(medians)
        y = df[TARGET_COL].astype(int)
        return X, y

    X_train, y_train = clean_split(train_df)
    X_val, y_val = clean_split(val_df)

    # Chuẩn hóa riêng cho Logistic Regression (fit CHỈ trên train)
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)

    return X_train, y_train, X_val, y_val, X_train_scaled, X_val_scaled, scaler, feature_cols


def run_default_models(X_train, y_train, X_val, y_val, X_train_scaled, X_val_scaled):
    print("--- [Bước 2] Huấn luyện mô hình mặc định trên train & đánh giá trên val ---")

    t0 = time.time()
    lr_default = LogisticRegression(max_iter=1000, random_state=RANDOM_STATE)
    lr_default.fit(X_train_scaled, y_train)
    lr_val_metrics = eval_binary(y_val, lr_default.predict(X_val_scaled))
    print(f"LR Default ({time.time() - t0:.1f}s): {lr_val_metrics}")

    t0 = time.time()
    rf_default = RandomForestClassifier(random_state=RANDOM_STATE, n_jobs=-1)
    rf_default.fit(X_train, y_train)
    rf_val_metrics = eval_binary(y_val, rf_default.predict(X_val))
    print(f"RF Default ({time.time() - t0:.1f}s): {rf_val_metrics}")


def tune_logistic_regression(X_train_scaled, y_train, X_val_scaled, y_val):
    print("\n--- [Bước 3A] Chọn tham số Logistic Regression trên val ---")
    grid = [
        {"C": c_val, "class_weight": cw}
        for c_val in [0.05, 0.1, 1.0, 5.0]
        for cw in [None, "balanced"]
    ]

    best_tuple = None
    for params in grid:
        model = LogisticRegression(max_iter=1000, random_state=RANDOM_STATE, **params)
        model.fit(X_train_scaled, y_train)
        metrics = eval_binary(y_val, model.predict(X_val_scaled))
        selection_score = 0.5 * metrics["macro_f1"] + 0.5 * metrics["phishing_f1"]
        print(f"  params={params} -> {metrics} | score={selection_score:.4f}")

        if best_tuple is None or selection_score > best_tuple[0]:
            best_tuple = (selection_score, params, metrics, model)

    _, best_params, best_metrics, best_model = best_tuple
    print(f"-> Tốt nhất LR trên val: {best_params} | {best_metrics}")
    return best_params, best_metrics, best_model


def tune_random_forest(X_train, y_train, X_val, y_val):
    print("\n--- [Bước 3B] Chọn tham số Random Forest trên val ---")
    grid = [
        {"n_estimators": 100, "max_depth": 15, "min_samples_leaf": 2, "class_weight": None},
        {"n_estimators": 100, "max_depth": 25, "min_samples_leaf": 2, "class_weight": None},
        {"n_estimators": 150, "max_depth": 20, "min_samples_leaf": 2, "class_weight": "balanced"},
        {"n_estimators": 150, "max_depth": None, "min_samples_leaf": 3, "class_weight": None},
    ]

    best_tuple = None
    for params in grid:
        t0 = time.time()
        model = RandomForestClassifier(random_state=RANDOM_STATE, n_jobs=-1, **params)
        model.fit(X_train, y_train)
        metrics = eval_binary(y_val, model.predict(X_val))
        selection_score = 0.5 * metrics["macro_f1"] + 0.5 * metrics["phishing_f1"]
        print(f"  params={params} ({time.time() - t0:.1f}s) -> {metrics} | score={selection_score:.4f}")

        if best_tuple is None or selection_score > best_tuple[0]:
            best_tuple = (selection_score, params, metrics, model)

    _, best_params, best_metrics, best_model = best_tuple
    print(f"-> Tốt nhất RF trên val: {best_params} | {best_metrics}")
    return best_params, best_metrics, best_model


def find_best_threshold(y_true, prob_risk, thresholds=np.arange(0.30, 0.71, 0.02)):
    best_th = 0.50
    best_metrics = None
    best_score = -1.0

    for th in thresholds:
        y_pred = np.where(prob_risk >= th, 0, 1)
        m = eval_binary(y_true, y_pred, pos_label_risk=0)
        score = 0.5 * m["macro_f1"] + 0.5 * m["phishing_f1"]
        if score > best_score:
            best_score = score
            best_th = round(float(th), 2)
            best_metrics = {**m, "threshold": best_th}

    return best_th, best_metrics


def main():
    print("--- [Bước 1] Nạp và chuẩn bị dữ liệu train/val ---")
    X_train, y_train, X_val, y_val, X_train_scaled, X_val_scaled, scaler, feature_cols = load_and_prepare_data()
    print(f"Số đặc trưng: {len(feature_cols)} | Train: {X_train.shape} | Val: {X_val.shape}")

    run_default_models(X_train, y_train, X_val, y_val, X_train_scaled, X_val_scaled)

    best_lr_params, best_lr_val_metrics, best_lr_model = tune_logistic_regression(
        X_train_scaled, y_train, X_val_scaled, y_val
    )
    best_rf_params, best_rf_val_metrics, best_rf_model = tune_random_forest(
        X_train, y_train, X_val, y_val
    )

    print("\n--- [Bước 4] Chọn ngưỡng phân loại cho lớp rủi ro (0) trên val ---")
    lr_val_prob_risk = best_lr_model.predict_proba(X_val_scaled)[:, 0]
    rf_val_prob_risk = best_rf_model.predict_proba(X_val)[:, 0]

    lr_best_th, lr_th_val_metrics = find_best_threshold(y_val, lr_val_prob_risk)
    rf_best_th, rf_th_val_metrics = find_best_threshold(y_val, rf_val_prob_risk)

    print(f"LR ngưỡng tối ưu: {lr_best_th} -> {lr_th_val_metrics}")
    print(f"RF ngưỡng tối ưu: {rf_best_th} -> {rf_th_val_metrics}")

    # Lưu artifact mô hình và cấu hình đã chọn trên val
    joblib.dump(
        {
            "model_name": "Logistic Regression",
            "model": best_lr_model,
            "scaler": scaler,
            "feature_cols": feature_cols,
            "medians": X_train.median(numeric_only=True).to_dict(),
            "params": best_lr_params,
            "threshold": lr_best_th,
            "val_metrics_default_th": best_lr_val_metrics,
            "val_metrics_tuned_th": lr_th_val_metrics,
        },
        MODELS_DIR / "logistic_regression.joblib",
    )

    joblib.dump(
        {
            "model_name": "Random Forest",
            "model": best_rf_model,
            "feature_cols": feature_cols,
            "medians": X_train.median(numeric_only=True).to_dict(),
            "params": best_rf_params,
            "threshold": rf_best_th,
            "val_metrics_default_th": best_rf_val_metrics,
            "val_metrics_tuned_th": rf_th_val_metrics,
        },
        MODELS_DIR / "random_forest.joblib",
    )

    print("\nĐã lưu mô hình vào thư mục 'models/'.")


if __name__ == "__main__":
    main()