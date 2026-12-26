from __future__ import annotations

import os
import sys
import warnings
from pathlib import Path

# Đặt trước khi import joblib / sklearn để giảm nhiễu luồng & cảnh báo parallel
os.environ.setdefault("JOBLIB_MULTIPROCESSING", "0")
os.environ.setdefault("LOKY_MAX_CPU_COUNT", "1")
warnings.filterwarnings(
    "ignore",
    message=r".*sklearn\.utils\.parallel\.delayed.*",
    category=UserWarning,
)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd

from src.feature_extractor import extract_static_features, load_tld_lookup

MODELS_DIR = ROOT / "models"
tld_lookup = load_tld_lookup(MODELS_DIR / "tld_lookup.json")

BASE_ITEMS: list[tuple[str, str]] = [
    ("SAFE", "https://www.dantri.com.vn"),
    ("SAFE", "https://dantri.com.vn"),
    ("SAFE", "https://ntu.edu.vn/"),
    ("SAFE", "https://ntu.edu.vn"),
    ("SAFE", "https://www.google.com/"),
    ("SAFE", "https://www.vnexpress.net/"),
    ("SAFE", "https://www.microsoft.com/vi-vn"),
    ("PHISHING", "https://secure-update-account-12345.xyz/auth/signin"),
    ("PHISHING", "http://192.168.1.50/login/verify-account"),
    ("PHISHING", "https://login-vietcombank-security.tk/signin"),
    ("PHISHING", "http://paypal-account-update.cf/webscr?cmd=_login"),
    ("SAFE", "https://en.m.wikipedia.org/wiki/Main_Page"),
    ("SAFE", "https://commons.wikimedia.org/wiki/Commons:Featured_pictures"),
    ("SAFE", "https://github.com/trending"),
    ("SAFE", "https://docs.python.org/3/"),
    ("SAFE", "https://accounts.google.com/"),
    ("SAFE", "https://www.google.com/search?q=python"),
    ("SAFE", "https://www.khanacademy.org/"),
    ("PHISHING", "https://www.apple-support-check.com/"),
    ("PHISHING", "https://www.signin-icloud-verify.com/"),
    ("PHISHING", "https://www.office365-portal-help.com/home"),
]

INTL_ITEMS: list[tuple[str, str]] = [
    ("SAFE", "https://www.bbc.com/news"),
    ("SAFE", "https://scholar.google.com/"),
    ("SAFE", "https://www.reuters.com/world/"),
    ("SAFE", "https://developer.mozilla.org/en-US/"),
    ("SAFE", "https://stackoverflow.com/questions"),
    ("SAFE", "https://www.w3.org/TR/WCAG22/"),
    ("SAFE", "https://www.khanacademy.org/computing/computer-science"),
    ("SAFE", "https://www.imdb.com/chart/top/"),
    ("SAFE", "https://learn.microsoft.com/en-us/"),
    ("SAFE", "https://www.ietf.org/rfc/rfc9110.txt"),
    ("PHISHING", "http://appleid-verify-session.top/login"),
    ("PHISHING", "https://accounts-google-security-alert.click/signin"),
    ("PHISHING", "http://185.220.101.4/paypal/webapps/mpp/home"),
    ("PHISHING", "https://microsoft365-renew-license.support/auth"),
    ("PHISHING", "http://amazon-prime-billing-update.zip/verify"),
    ("PHISHING", "https://dhl-parcel-redelivery.info/track?id=99102"),
    ("PHISHING", "http://netflix-payment-declined.icu/Billing"),
    ("PHISHING", "https://coinbase-wallet-recovery.xyz/restore"),
    ("PHISHING", "http://linkedin-hr-invite-check.cam/login"),
    ("PHISHING", "https://dropbox-shared-doc-view.gq/auth/download"),
]

EXTRA_TEST_ITEMS: list[tuple[str, str]] = [
    ("SAFE", "https://www.nordictrail.se"),
    ("SAFE", "https://www.bavaria-architektur.de"),
    ("SAFE", "https://www.korsakovpress.org"),
    ("SAFE", "https://www.lisbonfoodguide.pt"),
    ("SAFE", "https://www.andesfieldnotes.cl"),
    ("SAFE", "https://www.kyotoceramics.jp"),
    ("SAFE", "https://www.melbournebikeclub.com.au"),
    ("SAFE", "https://www.dublinbookshop.ie"),
    ("SAFE", "https://www.valenciagastronomy.es"),
    ("SAFE", "https://www.ottawatechforum.ca"),
    ("PHISHING", "https://secure-icloud-verify-8821.xyz/auth/signin"),
    ("PHISHING", "http://192.168.10.24/paypal/login/verify"),
    ("PHISHING", "https://login-techcombank-alert.tk/signin"),
    ("PHISHING", "http://microsoft-account-sync.cf/webscr?cmd=_login"),
    ("PHISHING", "https://www.google-security-check.com/"),
    ("PHISHING", "http://dhl-parcel-fee-update.info/track?id=77410"),
    ("PHISHING", "https://amazon-prime-hold-billing.support/auth"),
    ("PHISHING", "http://netflix-card-recheck.icu/Billing"),
    ("PHISHING", "https://coinbase-vault-restore.xyz/recover"),
    ("PHISHING", "http://linkedin-session-confirm.cam/login"),
]

VN_EXTRA_ITEMS: list[tuple[str, str]] = [
    ("SAFE", "https://www.tuoitre.vn/"),
    ("SAFE", "https://thanhnien.vn/"),
    ("SAFE", "https://www.chinhphu.vn/"),
    ("PHISHING", "https://techcombank-security-verify.xyz/auth/signin"),
    ("PHISHING", "http://momo-account-unlock.top/login"),
]

ITEMS: list[tuple[str, str, str]] = [
    *(("BASE", exp, url) for exp, url in BASE_ITEMS),
    *(("INTL", exp, url) for exp, url in INTL_ITEMS),
    *(("EXTRA", exp, url) for exp, url in EXTRA_TEST_ITEMS),
    *(("VN", exp, url) for exp, url in VN_EXTRA_ITEMS),
]


def _set_n_jobs_one(estimator) -> None:
    if hasattr(estimator, "n_jobs"):
        estimator.n_jobs = 1
    if hasattr(estimator, "steps"):
        for _, step in estimator.steps:
            _set_n_jobs_one(step)
    if hasattr(estimator, "estimators_"):
        for est in estimator.estimators_:
            _set_n_jobs_one(est)


def apply_bundle_prep(row: pd.DataFrame, bundle: dict) -> pd.DataFrame:
    out = row.copy()
    prep_mode = bundle.get("prep_mode")
    count_cols = bundle.get("count_cols") or [
        "URLLength",
        "DomainLength",
        "NoOfLettersInURL",
        "NoOfOtherSpecialCharsInURL",
        "NoOfDegitsInURL",
    ]
    if prep_mode == "log1p_counts_v1":
        for col in count_cols:
            if col in out.columns:
                out[col] = np.log1p(np.clip(out[col].astype(float), 0.0, None))
    return out

DEFAULT_COUNT_COLS = [
    "URLLength",
    "DomainLength",
    "NoOfLettersInURL",
    "NoOfOtherSpecialCharsInURL",
    "NoOfDegitsInURL",
]


def unpack_lr_bundle(raw_lr) -> tuple[object | None, object | None, list[str] | None, dict, str | None, list[str]]:
    if raw_lr is None:
        return None, None, None, {}, None, DEFAULT_COUNT_COLS
    if not isinstance(raw_lr, dict):
        cols = list(getattr(raw_lr, "feature_names_in_", [])) or None
        return raw_lr, None, cols, {}, None, DEFAULT_COUNT_COLS

    model = None
    for key in ("model", "estimator", "classifier", "clf", "pipeline", "lr_model"):
        if key in raw_lr and hasattr(raw_lr[key], "predict"):
            model = raw_lr[key]
            break

    scaler = None
    for skey in ("scaler", "standard_scaler", "preprocessor"):
        if skey in raw_lr and hasattr(raw_lr[skey], "transform"):
            scaler = raw_lr[skey]
            break

    cols = None
    for fkey in ("feature_cols", "feature_names", "features", "columns"):
        if fkey in raw_lr and raw_lr[fkey] is not None:
            cols = list(raw_lr[fkey])
            break
    if cols is None and model is not None and hasattr(model, "feature_names_in_"):
        cols = list(model.feature_names_in_)

    medians = raw_lr.get("medians") or {}
    prep_mode = raw_lr.get("prep_mode")
    count_cols = raw_lr.get("count_cols") or DEFAULT_COUNT_COLS
    return model, scaler, cols, medians, prep_mode, count_cols


def predict_lr_prob(
    feat: dict,
    lr_model,
    lr_scaler,
    lr_cols: list[str] | None,
    lr_medians: dict,
    lr_prep_mode: str | None,
    lr_count_cols: list[str],
    fallback_cols: list[str],
    fallback_meds: dict,
    phishing_class_index: int = 0,
) -> float | None:
    if lr_model is None:
        return None

    cols = lr_cols or fallback_cols
    meds = lr_medians or fallback_meds or {}
    row = pd.DataFrame(
        [{k: float(feat.get(k, meds.get(k, 0.0))) for k in cols}],
        columns=cols,
    )
    row = apply_bundle_prep(
        row,
        {"prep_mode": lr_prep_mode, "count_cols": lr_count_cols},
    )

    if lr_scaler is not None:
        scaler_cols = getattr(lr_scaler, "feature_names_in_", None)
        if scaler_cols is not None:
            s_cols = list(scaler_cols)
            row = row.reindex(columns=s_cols)
            for col in s_cols:
                fill_val = float(meds.get(col, 0.0))
                row[col] = pd.to_numeric(row[col], errors="coerce").fillna(fill_val)
        x_in = np.clip(lr_scaler.transform(row), -5.0, 5.0)
    else:
        x_in = row.to_numpy(dtype=float)

    if hasattr(lr_model, "predict_proba"):
        probs = lr_model.predict_proba(x_in)[0]
        classes = getattr(lr_model, "classes_", None)
        idx = int(list(classes).index(phishing_class_index)) if (classes is not None and phishing_class_index in classes) else phishing_class_index
        return float(probs[idx])

    pred = float(lr_model.predict(x_in)[0])
    return 1.0 - pred if phishing_class_index == 0 else pred


def main() -> None:
    bundle = joblib.load(MODELS_DIR / "random_forest.joblib")
    model = bundle["model"]
    _set_n_jobs_one(model)

    cols = bundle["feature_cols"]
    meds = bundle.get("medians", {})
    threshold = float(bundle.get("threshold", 0.45))

    buckets = ("BASE", "INTL", "EXTRA", "VN", "ALL")
    stats = {
        b: {"ok": 0, "tot": 0, "safe_ok": 0, "safe_tot": 0, "phish_ok": 0, "phish_tot": 0}
        for b in buckets
    }
    lr_stats = {
        b: {"ok": 0, "tot": 0, "safe_ok": 0, "safe_tot": 0, "phish_ok": 0, "phish_tot": 0, "na": 0}
        for b in buckets
    }

    lr_path = MODELS_DIR / "logistic_regression.joblib"
    scaler_path = MODELS_DIR / "scaler.joblib"
    raw_lr = joblib.load(lr_path) if lr_path.exists() else None
    shared_scaler = joblib.load(scaler_path) if scaler_path.exists() else None

    lr_model, lr_scaler, lr_cols, lr_meds, lr_prep_mode, lr_count_cols = unpack_lr_bundle(raw_lr)
    if lr_scaler is None and hasattr(shared_scaler, "transform"):
        lr_scaler = shared_scaler
    _set_n_jobs_one(lr_model)

    for idx, (group, expected, url) in enumerate(ITEMS, start=1):
        feat = extract_static_features(url, tld_lookup=tld_lookup)["features"]
        row = pd.DataFrame(
            [{k: float(feat.get(k, meds.get(k, 0.0))) for k in cols}],
            columns=cols,
        )
        row = apply_bundle_prep(row, bundle)

        rf_0 = float(model.predict_proba(row)[0][0])
        rf_pred = "PHISHING" if rf_0 >= threshold else "SAFE"
        rf_ok = rf_pred == expected

        for bucket in (group, "ALL"):
            stats[bucket]["tot"] += 1
            stats[bucket]["ok"] += int(rf_ok)
            if expected == "SAFE":
                stats[bucket]["safe_tot"] += 1
                stats[bucket]["safe_ok"] += int(rf_ok)
            else:
                stats[bucket]["phish_tot"] += 1
                stats[bucket]["phish_ok"] += int(rf_ok)

        lr_0 = predict_lr_prob(
            feat=feat,
            lr_model=lr_model,
            lr_scaler=lr_scaler,
            lr_cols=lr_cols,
            lr_medians=lr_meds,
            lr_prep_mode=lr_prep_mode,
            lr_count_cols=lr_count_cols,
            fallback_cols=cols,
            fallback_meds=meds,
        )
        if lr_0 is not None:
            lr_pred = "PHISHING" if lr_0 >= threshold else "SAFE"
            lr_ok = lr_pred == expected
            for bucket in (group, "ALL"):
                lr_stats[bucket]["tot"] += 1
                lr_stats[bucket]["ok"] += int(lr_ok)
                if expected == "SAFE":
                    lr_stats[bucket]["safe_tot"] += 1
                    lr_stats[bucket]["safe_ok"] += int(lr_ok)
                else:
                    lr_stats[bucket]["phish_tot"] += 1
                    lr_stats[bucket]["phish_ok"] += int(lr_ok)
            lr_str = f"{lr_0:.4f}"
            lr_mark = "PASS" if lr_ok else "FAIL"
        else:
            lr_stats[group]["na"] += 1
            lr_stats["ALL"]["na"] += 1
            lr_str = "N/A   "
            lr_mark = "N/A "

        rf_mark = "PASS" if rf_ok else "FAIL"
        print(
            f"{idx:02d} [{group:<5}] exp={expected:<8} "
            f"RF={rf_pred:<8}({rf_mark}, {rf_0:.4f}) "
            f"LR={lr_pred if lr_0 is not None else 'N/A     '}({lr_mark}, {lr_str}) | {url}"
        )

    print(f"\nNgưỡng đang dùng: threshold={threshold} (prep_mode={bundle.get('prep_mode', 'none')})")
    print(f"{'BUCKET':<6} | {'RF ĐÚNG':<26} | {'LR ĐÚNG (@ threshold)':<26}")
    print("-" * 66)
    for bucket in buckets:
        r = stats[bucket]
        l = lr_stats[bucket]
        rf_col = f"{r['ok']:>2}/{r['tot']:<2} (S:{r['safe_ok']}/{r['safe_tot']} P:{r['phish_ok']}/{r['phish_tot']})"
        if l["tot"] > 0:
            lr_col = f"{l['ok']:>2}/{l['tot']:<2} (S:{l['safe_ok']}/{l['safe_tot']} P:{l['phish_ok']}/{l['phish_tot']})"
        else:
            lr_col = "N/A"
        print(f"{bucket:<6} | {rf_col:<26} | {lr_col:<26}")

if __name__ == "__main__":
    main()