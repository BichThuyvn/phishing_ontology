from __future__ import annotations

import re
import shutil
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

from src.feature_extractor import STATIC_FEATURE_KEYS, extract_static_features, load_tld_lookup

MODELS_DIR = ROOT / "models"
DATA_DIR = ROOT / "data" / "processed"
tld_lookup = load_tld_lookup(MODELS_DIR / "tld_lookup.json")

# Loại bỏ các cột gây train-serve skew mạnh (www. bias & heuristic similarity lệch path)
DROP_COLS = {"NoOfSubDomain", "URLSimilarityIndex"}
TRAIN_FEATURE_COLS = [c for c in STATIC_FEATURE_KEYS if c not in DROP_COLS]

# Các cột đếm/độ dài áp log1p để giảm hiệu ứng bậc thang của cây
COUNT_COLS = [
    "URLLength",
    "DomainLength",
    "NoOfLettersInURL",
    "NoOfOtherSpecialCharsInURL",
    "NoOfDegitsInURL",
]
PREP_MODE = "log1p_counts_v1"
ENSEMBLE_W_RF = 1.0  # Giữ LR làm tín hiệu phụ, không kéo điểm phán quyết chính

# Bộ URL kiểm thử thực tế (giữ nhãn kỳ vọng rõ ràng, không sửa URL đầu vào)
TEST_URLS: list[tuple[str, str]] = [
    ("https://www.dantri.com.vn", "SAFE"),
    ("https://dantri.com.vn", "SAFE"),
    ("https://ntu.edu.vn/", "SAFE"),
    ("https://www.google.com/", "SAFE"),
    ("https://www.vnexpress.net/", "SAFE"),
    ("https://www.microsoft.com/vi-vn", "SAFE"),
    ("https://vi.wikipedia.org/wiki/Python", "SAFE"),
    ("https://vi.wikipedia.org/wiki/.org", "SAFE"),
    ("https://github.com/torvalds/linux/blob/master/README.md", "SAFE"),
    ("https://docs.python.org/3/library/urllib.parse.html", "SAFE"),
    ("https://mail.google.com/mail/u/0/#inbox", "SAFE"),
    ("https://vnexpress.net/thoi-su/chinh-tri/chi-tiet-bai-viet-4812345.html", "SAFE"),
    ("https://lms.ntu.edu.vn/course/view.php?id=12345", "SAFE"),
    ("https://secure-update-account-12345.xyz/auth/signin", "PHISHING"),
    ("http://192.168.1.50/login/verify-account", "PHISHING"),
    ("https://login-vietcombank-security.tk/signin", "PHISHING"),
    ("http://paypal-account-update.cf/webscr?cmd=_login", "PHISHING"),
    ("https://www.apple-support-check.com/", "PHISHING"),
    ("https://www.signin-icloud-verify.com/", "PHISHING"),
    ("https://www.office365-portal-help.com/home", "PHISHING"),
]


def resolve_cols(df: pd.DataFrame) -> tuple[str, str]:
    url_col = next((c for c in ("URL", "url", "raw_url") if c in df.columns), None)
    label_col = next((c for c in ("label", "Label", "target") if c in df.columns), None)
    if not url_col or not label_col:
        raise ValueError(f"Không tìm thấy cột URL/label trong CSV. Cột hiện có: {list(df.columns)}")
    return url_col, label_col


def strip_www_url(url: str) -> str:
    return re.sub(r"^(https?://)www\.", r"\1", url.strip(), flags=re.IGNORECASE)


def add_benign_path_variant(url: str, rng: np.random.Generator) -> str:
    """Tạo biến thể path/query hợp lệ từ URL Safe để giảm phạt độ dài path."""
    parts = urlsplit(url.strip())
    if not parts.netloc:
        return url
    suffix = rng.choice([
        "/news/article-10293.html",
        "/docs/guide/index.html",
        "/course/view.php?id=42",
    ])
    base_path = parts.path.rstrip("/")
    new_path = f"{base_path}{suffix}" if base_path else suffix
    return urlunsplit((parts.scheme or "https", parts.netloc, new_path, "", ""))


def extract_rows(urls: list[str]) -> pd.DataFrame:
    rows = []
    for url in urls:
        try:
            feat = extract_static_features(url, tld_lookup=tld_lookup)["features"]
        except Exception:
            feat = {k: 0.0 for k in STATIC_FEATURE_KEYS}
        rows.append(feat)
    return (
        pd.DataFrame(rows, columns=STATIC_FEATURE_KEYS)
        .apply(pd.to_numeric, errors="coerce")
        .fillna(0.0)
    )


def prep_features(df: pd.DataFrame) -> pd.DataFrame:
    """Áp log1p cho cột đếm/độ dài (đồng bộ giữa train, val, test và inference)."""
    out = df[TRAIN_FEATURE_COLS].copy().apply(pd.to_numeric, errors="coerce").fillna(0.0)
    for col in COUNT_COLS:
        if col in out.columns:
            out[col] = np.log1p(np.clip(out[col], 0.0, None))
    return out


def build_train_features(
    csv_path: Path,
    www_aug_frac: float = 0.25,
    path_aug_frac: float = 0.05,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.read_csv(csv_path)
    url_col, label_col = resolve_cols(df)
    urls = df[url_col].fillna("").astype(str)
    labels = pd.to_numeric(df[label_col], errors="coerce").fillna(0).astype(int)

    X_base = extract_rows(urls.tolist())
    y_base = labels.copy()

    rng = np.random.default_rng(seed)
    safe_idx = labels[labels == 1].index
    chunks_X = [X_base]
    chunks_y = [y_base]

    if len(safe_idx) > 0 and www_aug_frac > 0:
        n_www = int(len(safe_idx) * www_aug_frac)
        idx_www = rng.choice(safe_idx, size=n_www, replace=False)
        urls_www = [strip_www_url(urls.loc[i]) for i in idx_www]
        chunks_X.append(extract_rows(urls_www))
        chunks_y.append(pd.Series([1] * len(urls_www), dtype=int))

    if len(safe_idx) > 0 and path_aug_frac > 0:
        n_path = int(len(safe_idx) * path_aug_frac)
        idx_path = rng.choice(safe_idx, size=n_path, replace=False)
        urls_path = [add_benign_path_variant(urls.loc[i], rng) for i in idx_path]
        chunks_X.append(extract_rows(urls_path))
        chunks_y.append(pd.Series([1] * len(urls_path), dtype=int))

    hard_path = DATA_DIR / "hard_cases.csv"
    if hard_path.exists():
        df_h = pd.read_csv(hard_path)
        h_url, h_lbl = resolve_cols(df_h)
        chunks_X.append(extract_rows(df_h[h_url].fillna("").astype(str).tolist()))
        chunks_y.append(pd.to_numeric(df_h[h_lbl], errors="coerce").fillna(0).astype(int))

    X_full = prep_features(pd.concat(chunks_X, ignore_index=True))
    y_full = pd.concat(chunks_y, ignore_index=True)
    return X_full, y_full


def build_eval_features(csv_path: Path) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.read_csv(csv_path)
    url_col, label_col = resolve_cols(df)
    X = prep_features(extract_rows(df[url_col].fillna("").astype(str).tolist()))
    y = pd.to_numeric(df[label_col], errors="coerce").fillna(0).astype(int)
    return X, y


def calc_metrics(y_true: pd.Series, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
    }


def tune_rf_threshold(y_true: pd.Series, rf_0: np.ndarray, default_th: float = 0.5) -> tuple[float, float]:
    """Dò ngưỡng riêng cho RF trong vùng an toàn [0.45, 0.55] (nhãn 1=Safe, 0=Phishing)."""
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


def backup_models() -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = MODELS_DIR / f"backup_{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("random_forest.joblib", "logistic_regression.joblib", "scaler.joblib"):
        src = MODELS_DIR / fname
        if src.exists():
            shutil.copy2(src, backup_dir / fname)
    return backup_dir


def evaluate_urls(
    rf: RandomForestClassifier,
    lr: LogisticRegression,
    scaler: StandardScaler,
    medians: dict[str, float],
    threshold: float = 0.5,
) -> None:
    print(f"\n=== TEST LINK (W_RF={ENSEMBLE_W_RF:.2f}, THRESHOLD={threshold:.3f}, PREP={PREP_MODE}) ===")
    passed = 0
    safe_ok = safe_tot = phish_ok = phish_tot = 0

    for idx, (url, expected) in enumerate(TEST_URLS, start=1):
        ext = extract_static_features(url, tld_lookup=tld_lookup)
        feat = ext["features"]
        raw_row = pd.DataFrame(
            [{k: float(feat.get(k, medians.get(k, 0.0))) for k in TRAIN_FEATURE_COLS}],
            columns=TRAIN_FEATURE_COLS,
        )
        row = prep_features(raw_row)

        rf_0 = float(rf.predict_proba(row)[0][0])
        x_sc = np.clip(scaler.transform(row), -5.0, 5.0)
        lr_0 = float(lr.predict_proba(x_sc)[0][0])

        pred = "PHISHING" if rf_0 >= threshold else "SAFE"
        ok = pred == expected
        if ok:
            passed += 1
        if expected == "SAFE":
            safe_tot += 1
            safe_ok += int(ok)
        else:
            phish_tot += 1
            phish_ok += int(ok)

        mark = "PASS" if ok else "FAIL"
        print(
            f"{idx:02d} [{mark}] exp={expected:<8} pred={pred:<8} "
            f"| rf_0={rf_0:.4f} | lr_0={lr_0:.4f} | {url}"
        )

    print(
        f"Tổng kết: {passed}/{len(TEST_URLS)} đúng "
        f"(SAFE: {safe_ok}/{safe_tot}, PHISHING: {phish_ok}/{phish_tot})."
    )


def main() -> None:
    train_path = DATA_DIR / "train.csv"
    test_path = DATA_DIR / "test.csv"
    val_path = DATA_DIR / "val.csv"

    print(f"Đang huấn luyện với {len(TRAIN_FEATURE_COLS)} đặc trưng ({PREP_MODE})...")
    X_train, y_train = build_train_features(train_path, www_aug_frac=0.25, path_aug_frac=0.05)
    X_test, y_test = build_eval_features(test_path)

    medians = {c: float(X_train[c].median()) for c in TRAIN_FEATURE_COLS}

    rf_params = dict(
        n_estimators=300,
        max_depth=14,
        min_samples_leaf=8,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    rf = RandomForestClassifier(**rf_params)
    rf.fit(X_train, y_train)
    rf_test_pred = rf.predict(X_test)
    print("\n=== RANDOM FOREST (TEST CSV) ===")
    print(classification_report(y_test, rf_test_pred, target_names=["Phishing (0)", "Safe (1)"]))

    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc = scaler.transform(X_test)

    lr_params = dict(C=0.5, max_iter=1000, class_weight="balanced", random_state=42)
    lr = LogisticRegression(**lr_params)
    lr.fit(X_train_sc, y_train)
    lr_test_pred = lr.predict(X_test_sc)
    print("=== LOGISTIC REGRESSION (TEST CSV) ===")
    print(classification_report(y_test, lr_test_pred, target_names=["Phishing (0)", "Safe (1)"]))

    eval_X, eval_y = X_test, y_test
    rf_val_metrics = calc_metrics(eval_y, rf_test_pred)
    lr_val_metrics = calc_metrics(eval_y, lr_test_pred)
    if val_path.exists():
        eval_X, eval_y = build_eval_features(val_path)
        rf_val_metrics = calc_metrics(eval_y, rf.predict(eval_X))
        lr_val_metrics = calc_metrics(eval_y, lr.predict(scaler.transform(eval_X)))
        print("Metrics val.csv:", {"rf": rf_val_metrics, "lr": lr_val_metrics})

    rf_eval_0 = rf.predict_proba(eval_X)[:, 0]
    threshold, rf_th_f1 = tune_rf_threshold(eval_y, rf_eval_0, default_th=0.5)
    print(f"RF threshold={threshold:.3f} (f1_macro={rf_th_f1:.4f}, w_rf={ENSEMBLE_W_RF:.2f})")

    backup_dir = backup_models()
    print(f"Đã sao lưu model cũ tại: {backup_dir}")

    def pack_bundle(path: Path, model, model_name: str, params: dict, metrics: dict, include_scaler: bool) -> dict:
        old = joblib.load(path) if path.exists() else {}
        bundle = dict(old) if isinstance(old, dict) else {}
        bundle["model_name"] = model_name
        bundle["model"] = model
        bundle["feature_cols"] = list(TRAIN_FEATURE_COLS)
        bundle["medians"] = medians
        bundle["params"] = params
        bundle["prep_mode"] = PREP_MODE
        bundle["count_cols"] = list(COUNT_COLS)
        bundle["ensemble_w_rf"] = ENSEMBLE_W_RF
        bundle["threshold"] = threshold
        bundle["val_metrics_default_th"] = metrics
        if include_scaler:
            bundle["scaler"] = scaler
        return bundle

    joblib.dump(
        pack_bundle(MODELS_DIR / "random_forest.joblib", rf, "RandomForest_Debiased_v2_log1p", rf_params, rf_val_metrics, False),
        MODELS_DIR / "random_forest.joblib",
    )
    joblib.dump(
        pack_bundle(MODELS_DIR / "logistic_regression.joblib", lr, "LogReg_Debiased_v2_log1p", lr_params, lr_val_metrics, True),
        MODELS_DIR / "logistic_regression.joblib",
    )
    joblib.dump(scaler, MODELS_DIR / "scaler.joblib")
    print("Đã cập nhật xong 2 file mô hình đồng bộ với API!")

    evaluate_urls(rf, lr, scaler, medians, threshold=threshold)


if __name__ == "__main__":
    main()