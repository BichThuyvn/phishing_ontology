from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

from src.feature_extractor import STATIC_FEATURE_KEYS, extract_static_features, load_tld_lookup

MODELS_DIR = ROOT / "models"
DATA_DIR = ROOT / "data" / "processed"
TLD_LOOKUP = load_tld_lookup(MODELS_DIR / "tld_lookup.json")

DROP_COLS = {"NoOfSubDomain", "URLSimilarityIndex"}
TRAIN_FEATURE_COLS = [c for c in STATIC_FEATURE_KEYS if c not in DROP_COLS]

COUNT_COLS = [
    "URLLength",
    "DomainLength",
    "NoOfLettersInURL",
    "NoOfOtherSpecialCharsInURL",
    "NoOfDegitsInURL",
]
PREP_MODE = "log1p_counts_v1"

TEST_URLS: list[tuple[str, str]] = [
    ("https://www.dantri.com.vn", "SAFE"),
    ("https://dantri.com.vn", "SAFE"),
    ("https://ntu.edu.vn/", "SAFE"),
    ("https://www.google.com/", "SAFE"),
    ("https://www.vnexpress.net/", "SAFE"),
    ("https://github.com/trending", "SAFE"),
    ("https://en.m.wikipedia.org/wiki/Main_Page", "SAFE"),
    ("https://www.khanacademy.org/", "SAFE"),
    ("https://github.com/torvalds/linux/blob/master/README.md", "SAFE"),
    ("https://docs.python.org/3/library/urllib.parse.html", "SAFE"),
    ("https://www.kyotoceramics.jp", "SAFE"),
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
            feat = extract_static_features(url, tld_lookup=TLD_LOOKUP)["features"]
        except Exception:
            feat = {k: 0.0 for k in STATIC_FEATURE_KEYS}
        rows.append(feat)
    return (
        pd.DataFrame(rows, columns=STATIC_FEATURE_KEYS)
        .apply(pd.to_numeric, errors="coerce")
        .fillna(0.0)
    )


def prep_features(df: pd.DataFrame) -> pd.DataFrame:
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

    rng = np.random.default_rng(seed)
    safe_idx = labels[labels == 1].index
    chunks_X = [extract_rows(urls.tolist())]
    chunks_y = [labels.copy()]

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


def extract_single_prep_row(url: str, medians: dict[str, float]) -> pd.DataFrame:
    feat = extract_static_features(url, tld_lookup=TLD_LOOKUP)["features"]
    raw_row = pd.DataFrame(
        [{k: float(feat.get(k, medians.get(k, 0.0))) for k in TRAIN_FEATURE_COLS}],
        columns=TRAIN_FEATURE_COLS,
    )
    return prep_features(raw_row)


def calc_metrics(y_true: pd.Series, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
    }