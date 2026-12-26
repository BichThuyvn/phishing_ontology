from __future__ import annotations

import shutil
from datetime import datetime

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.preprocessing import StandardScaler

from _train_common import (
    COUNT_COLS,
    DATA_DIR,
    MODELS_DIR,
    PREP_MODE,
    TEST_URLS,
    TRAIN_FEATURE_COLS,
    build_eval_features,
    build_train_features,
    calc_metrics,
    extract_single_prep_row,
)


def backup_lr() -> None:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = MODELS_DIR / f"backup_lr_{stamp}"
    created = False
    for fname in ("logistic_regression.joblib", "scaler.joblib"):
        src = MODELS_DIR / fname
        if src.exists():
            if not created:
                backup_dir.mkdir(parents=True, exist_ok=True)
                created = True
            shutil.copy2(src, backup_dir / fname)
    if created:
        print(f"Đã sao lưu LR/scaler cũ tại: {backup_dir}")


def evaluate_urls(lr: LogisticRegression, scaler: StandardScaler, medians: dict[str, float], threshold: float) -> None:
    print(f"\n=== TEST LINK LR (THRESHOLD={threshold:.3f}, PREP={PREP_MODE}) ===")
    passed = safe_ok = safe_tot = phish_ok = phish_tot = 0

    for idx, (url, expected) in enumerate(TEST_URLS, start=1):
        row = extract_single_prep_row(url, medians)
        x_sc = np.clip(scaler.transform(row), -5.0, 5.0)
        lr_0 = float(lr.predict_proba(x_sc)[0][0])
        pred = "PHISHING" if lr_0 >= threshold else "SAFE"
        ok = pred == expected
        passed += int(ok)
        if expected == "SAFE":
            safe_tot += 1
            safe_ok += int(ok)
        else:
            phish_tot += 1
            phish_ok += int(ok)
        print(f"{idx:02d} [{'PASS' if ok else 'FAIL'}] exp={expected:<8} pred={pred:<8} | lr_0={lr_0:.4f} | {url}")

    print(f"Tổng kết LR: {passed}/{len(TEST_URLS)} đúng (SAFE: {safe_ok}/{safe_tot}, PHISHING: {phish_ok}/{phish_tot}).")


def main() -> None:
    print(f"[LR] Đang huấn luyện với {len(TRAIN_FEATURE_COLS)} đặc trưng ({PREP_MODE})...")
    print("Vui lòng đợi dưới 1 phút ...")
    X_train, y_train = build_train_features(DATA_DIR / "train.csv", www_aug_frac=0.25, path_aug_frac=0.05)
    X_test, y_test = build_eval_features(DATA_DIR / "test.csv")
    medians = {c: float(X_train[c].median()) for c in TRAIN_FEATURE_COLS}

    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc = scaler.transform(X_test)

    lr_params = dict(C=0.5, max_iter=1000, class_weight="balanced", random_state=42)
    lr = LogisticRegression(**lr_params).fit(X_train_sc, y_train)
    lr_test_pred = lr.predict(X_test_sc)
    print("\n=== LOGISTIC REGRESSION (TEST CSV) ===")
    print(classification_report(y_test, lr_test_pred, target_names=["Phishing (0)", "Safe (1)"]))

    eval_X_sc, eval_y = X_test_sc, y_test
    lr_val_metrics = calc_metrics(eval_y, lr_test_pred)
    val_path = DATA_DIR / "val.csv"
    if val_path.exists():
        eval_X, eval_y = build_eval_features(val_path)
        eval_X_sc = scaler.transform(eval_X)
        lr_val_metrics = calc_metrics(eval_y, lr.predict(eval_X_sc))
        print("Metrics val.csv (LR):", lr_val_metrics)

    rf_path = MODELS_DIR / "random_forest.joblib"
    rf_bundle = joblib.load(rf_path) if rf_path.exists() else {}
    ref_threshold = float(rf_bundle.get("threshold", 0.5)) if isinstance(rf_bundle, dict) else 0.5

    backup_lr()
    lr_path = MODELS_DIR / "logistic_regression.joblib"
    old = joblib.load(lr_path) if lr_path.exists() else {}
    bundle = dict(old) if isinstance(old, dict) else {}
    bundle.update({
        "model_name": "LogReg_Debiased_v2_log1p",
        "model": lr,
        "scaler": scaler,
        "feature_cols": list(TRAIN_FEATURE_COLS),
        "medians": medians,
        "params": lr_params,
        "prep_mode": PREP_MODE,
        "count_cols": list(COUNT_COLS),
        "threshold": ref_threshold,
        "val_metrics_default_th": lr_val_metrics,
    })
    joblib.dump(bundle, lr_path)
    joblib.dump(scaler, MODELS_DIR / "scaler.joblib")
    print("Đã cập nhật xong models/logistic_regression.joblib và models/scaler.joblib!")
    evaluate_urls(lr, scaler, medians, threshold=ref_threshold)


if __name__ == "__main__":
    main()