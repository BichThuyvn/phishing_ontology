import json
import re
from pathlib import Path
import pandas as pd

def _find_project_root(start_path: Path) -> Path:
    for candidate in [start_path, *start_path.parents]:
        if (candidate / "data" / "processed" / "train.csv").exists():
            return candidate
    raise FileNotFoundError("Không tìm thấy thư mục gốc dự án chứa data/processed/train.csv")

BASE_DIR = _find_project_root(Path(__file__).resolve())
train_path = BASE_DIR / "data" / "processed" / "train.csv"
lookup_path = BASE_DIR / "models" / "tld_lookup.json"

train_df = pd.read_csv(train_path)


def _get_tld(domain_val: str) -> str:
    d = str(domain_val).strip().lower()
    d = re.sub(r"^www\.", "", d)
    parts = [p for p in d.split(".") if p]
    return parts[-1] if len(parts) >= 2 else ""


# Trích TLD từ cột Domain của train_df
tlds = train_df["Domain"].apply(_get_tld)
valid_mask = tlds != ""

# Ước lượng xác suất TLD hợp pháp (label == 1) có làm mượt Laplace nhẹ
legit_tlds = tlds[valid_mask & (train_df["label"] == 1)].value_counts()
total_legit = int((train_df["label"] == 1).sum())
vocab_size = max(1, int(tlds[valid_mask].nunique()))
alpha = 1.0

tld_lookup = {
    tld: round((cnt + alpha) / (total_legit + alpha * vocab_size), 6)
    for tld, cnt in legit_tlds.items()
}

lookup_path.parent.mkdir(parents=True, exist_ok=True)
with open(lookup_path, "w", encoding="utf-8") as f:
    json.dump(tld_lookup, f, indent=2, ensure_ascii=False)

print(f"Đã lưu {len(tld_lookup):,} TLD vào {lookup_path}")
print("Top 10 TLD:", list(tld_lookup.items())[:10])

