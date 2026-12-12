from pathlib import Path
import joblib
import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent if "__file__" in globals() else Path(".")
MODELS_DIR = ROOT_DIR / "models"


def inspect_logistic_regression(bundle_path: Path, top_k: int = 10):
    bundle = joblib.load(bundle_path)
    model = bundle["model"]
    feature_cols = bundle.get("feature_cols") or [f"f_{i}" for i in range(model.coef_.shape[1])]

    # coef_.shape thường là (1, n_features) cho phân loại nhị phân
    coefs = np.asarray(model.coef_).ravel()
    df = pd.DataFrame({
        "feature": feature_cols,
        "coef": coefs,
        "abs_coef": np.abs(coefs),
    }).sort_values("abs_coef", ascending=False).head(top_k).reset_index(drop=True)

    print(f"=== TOP {top_k} ĐẶC TRƯNG - LOGISTIC REGRESSION (classes_={model.classes_}) ===")
    print(df.to_string(index=False))
    return df


def inspect_random_forest(bundle_path: Path, top_k: int = 10):
    bundle = joblib.load(bundle_path)
    model = bundle["model"]
    feature_cols = bundle.get("feature_cols") or [f"f_{i}" for i in range(len(model.feature_importances_))]

    df = pd.DataFrame({
        "feature": feature_cols,
        "importance": np.asarray(model.feature_importances_),
    }).sort_values("importance", ascending=False).head(top_k).reset_index(drop=True)

    print(f"\n=== TOP {top_k} ĐẶC TRƯNG - RANDOM FOREST ===")
    print(df.to_string(index=False))
    return df


if __name__ == "__main__":
    inspect_logistic_regression(MODELS_DIR / "logistic_regression.joblib", top_k=10)
    inspect_random_forest(MODELS_DIR / "random_forest.joblib", top_k=10)