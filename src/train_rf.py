from __future__ import annotations

import shutil
from datetime import datetime

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score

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

ENSEMBLE_W_RF = 1.0


def tune_rf_threshold(y_true, rf_0: np.ndarray, default_th: float = 0.5) -> tuple[float, float]:
    y_arr = y_true.to_numpy()
    best_th = default_th
    best_f1 = float(f1_score(y_arr, (rf_0 < default_th).astype(int), average="macro", zero_division=0))
    for th in np.linspace(0.45, 0.55, 11):
        pred_safe = (rf_0 < th).astype(int)
        score = float(f1_score(y_arr, pred_safe, average="macro", zero_division=0))
        if score > best_f1 + 1e-4:
            best_f1 = score
            best_th = float(th)
    return best_th, best_f1


def backup_rf() -> None:
    src = MODELS_DIR / "random_forest.joblib"
    if not src.exists():
        return
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = MODELS_DIR / f"backup_rf_{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, backup_dir / "random_forest.joblib")
    print(f"Đã sao lưu RF cũ tại: {backup_dir}")


def evaluate_urls(rf: RandomForestClassifier, medians: dict[str, float], threshold: float) -> None:
    print(f"\n=== TEST LINK RF (THRESHOLD={threshold:.3f}, PREP={PREP_MODE}) ===")
    passed = safe_ok = safe_tot = phish_ok = phish_tot = 0

    for idx, (url, expected) in enumerate(TEST_URLS, start=1):
        row = extract_single_prep_row(url, medians)
        rf_0 = float(rf.predict_proba(row)[0][0])
        pred = "PHISHING" if rf_0 >= threshold else "SAFE"
        ok = pred == expected
        passed += int(ok)
        if expected == "SAFE":
            safe_tot += 1
            safe_ok += int(ok)
        else:
            phish_tot += 1
            phish_ok += int(ok)
        print(f"{idx:02d} [{'PASS' if ok else 'FAIL'}] exp={expected:<8} pred={pred:<8} | rf_0={rf_0:.4f} | {url}")

    print(f"Tổng kết RF: {passed}/{len(TEST_URLS)} đúng (SAFE: {safe_ok}/{safe_tot}, PHISHING: {phish_ok}/{phish_tot}).")


def main() -> None:
    print(f"[RF] Đang huấn luyện với {len(TRAIN_FEATURE_COLS)} đặc trưng ({PREP_MODE})...")
    print("Vui lòng đợi dưới 1 phút ...")
    X_train, y_train = build_train_features(DATA_DIR / "train.csv", www_aug_frac=0.25, path_aug_frac=0.05)
    X_test, y_test = build_eval_features(DATA_DIR / "test.csv")
    medians = {c: float(X_train[c].median()) for c in TRAIN_FEATURE_COLS}

    rf_params = dict(
        n_estimators=300,
        max_depth=14,
        min_samples_leaf=8,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    rf = RandomForestClassifier(**rf_params).fit(X_train, y_train)
    rf_test_pred = rf.predict(X_test)
    print("\n=== RANDOM FOREST (TEST CSV) ===")
    print(classification_report(y_test, rf_test_pred, target_names=["Phishing (0)", "Safe (1)"]))

    eval_X, eval_y = X_test, y_test
    rf_val_metrics = calc_metrics(eval_y, rf_test_pred)
    val_path = DATA_DIR / "val.csv"
    if val_path.exists():
        eval_X, eval_y = build_eval_features(val_path)
        rf_val_metrics = calc_metrics(eval_y, rf.predict(eval_X))
        print("Metrics val.csv (RF):", rf_val_metrics)

    threshold, rf_th_f1 = tune_rf_threshold(eval_y, rf.predict_proba(eval_X)[:, 0], default_th=0.5)
    print(f"RF threshold={threshold:.3f} (f1_macro={rf_th_f1:.4f})")

    backup_rf()
    rf_path = MODELS_DIR / "random_forest.joblib"
    old = joblib.load(rf_path) if rf_path.exists() else {}
    bundle = dict(old) if isinstance(old, dict) else {}
    bundle.update({
        "model_name": "RandomForest_Debiased_v2_log1p",
        "model": rf,
        "feature_cols": list(TRAIN_FEATURE_COLS),
        "medians": medians,
        "params": rf_params,
        "prep_mode": PREP_MODE,
        "count_cols": list(COUNT_COLS),
        "ensemble_w_rf": ENSEMBLE_W_RF,
        "threshold": threshold,
        "val_metrics_default_th": rf_val_metrics,
    })
    joblib.dump(bundle, rf_path)
    print("Đã cập nhật xong models/random_forest.joblib!")
    evaluate_urls(rf, medians, threshold=threshold)


if __name__ == "__main__":
    main()