import pandas as pd

def stats_by_class(csv_path="data/processed/val.csv", label_col="label"):
    df = pd.read_csv(csv_path)
    cols = [
        "URLLength",
        "NoOfOtherSpecialCharsInURL",
        "NoOfDegitsInURL",
        "URLSimilarityIndex",
        "TLDLegitimateProb",
    ]
    # Với TLDLegitimateProb lọc thêm is_ip == 0 nếu có cột này
    for col in cols:
        if col not in df.columns:
            continue
        sub = df
        if col == "TLDLegitimateProb" and "is_ip" in df.columns:
            sub = df[df["is_ip"] == 0]
        print(f"\n=== {col} ===")
        print(sub.groupby(label_col)[col].agg(["count", "mean", "median", "std", "min", "max"]))

if __name__ == "__main__":
    stats_by_class()