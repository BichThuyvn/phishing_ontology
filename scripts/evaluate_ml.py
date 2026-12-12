import json
from pathlib import Path
import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data" / "processed"
MODELS_DIR = ROOT_DIR / "models"
REPORTS_DATA_DIR = ROOT_DIR / "reports" / "data"
REPORTS_FIG_DIR = ROOT_DIR / "reports" / "figures"

REPORTS_DATA_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_FIG_DIR.mkdir(parents=True, exist_ok=True)

TARGET_COL = "label"  # 0 = Phishing (rủi ro), 1 = Safe (an toàn)


def eval_binary(y_true, y_pred, pos_label_risk=0):
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "phishing_precision": round(float(precision_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
        "phishing_recall": round(float(recall_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
        "phishing_f1": round(float(f1_score(y_true, y_pred, pos_label=pos_label_risk, zero_division=0)), 4),
    }


def prepare_test_features(test_df: pd.DataFrame, feature_cols: list, medians_dict: dict):
    medians = pd.Series(medians_dict)
    X_test = test_df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(medians)
    y_test = test_df[TARGET_COL].astype(int)
    return X_test, y_test


def evaluate_artifact(artifact_path: Path, test_df: pd.DataFrame):
    bundle = joblib.load(artifact_path)
    model_name = bundle["model_name"]
    model = bundle["model"]
    threshold = float(bundle["threshold"])
    params = bundle["params"]

    X_test, y_test = prepare_test_features(test_df, bundle["feature_cols"], bundle["medians"])
    if "scaler" in bundle and bundle["scaler"] is not None:
        X_input = bundle["scaler"].transform(X_test)
    else:
        X_input = X_test

    prob_risk = model.predict_proba(X_input)[:, 0]
    y_pred = np.where(prob_risk >= threshold, 0, 1)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    # Hàng 0: thực tế Phishing (0) -> [c00, c01 (FN)]
    # Hàng 1: thực tế Safe (1)     -> [c10 (FP), c11]
    c00, c01, c10, c11 = [int(x) for x in cm.ravel()]
    false_positives = int(cm[1, 0])
    false_negatives = int(cm[0, 1])

    return {
        "model": model_name,
        "params": params,
        "threshold": threshold,
        "metrics": eval_binary(y_test, y_pred, pos_label_risk=0),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "confusion_matrix": cm.tolist(),
        "confusion_matrix_values": {
            "true_0_pred_0": c00,
            "true_0_pred_1_fn": c01,
            "true_1_pred_0_fp": c10,
            "true_1_pred_1": c11,
        },
    }

def extract_baseline_summary(baseline_data: dict | None):
    if not baseline_data:
        return None

    macro_avg = baseline_data.get("macro_average", {})
    metrics = baseline_data.get("metrics", baseline_data)
    macro_f1 = macro_avg.get("f1_score") if isinstance(macro_avg, dict) else None
    if macro_f1 is None:
        macro_f1 = metrics.get("macro_f1")

    cm_vals = baseline_data.get("confusion_matrix_values")
    cm = baseline_data.get("confusion_matrix_0_1") or baseline_data.get("confusion_matrix")

    if isinstance(cm_vals, dict):
        c00 = int(cm_vals["true_0_pred_0"])
        c01 = int(cm_vals["true_0_pred_1_fn"])
        c10 = int(cm_vals["true_1_pred_0_fp"])
        c11 = int(cm_vals["true_1_pred_1"])
    elif isinstance(cm, list) and len(cm) == 2 and len(cm[0]) == 2 and len(cm[1]) == 2:
        c00, c01, c10, c11 = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    else:
        c00 = c01 = c10 = c11 = None

    fp = baseline_data.get("false_positives") if baseline_data.get("false_positives") is not None else c10
    fn = baseline_data.get("false_negatives") if baseline_data.get("false_negatives") is not None else c01

    return {
        "model": baseline_data.get("stage", "Base Rules (Week 3)"),
        "accuracy": baseline_data.get("accuracy", metrics.get("accuracy")),
        "macro_f1": macro_f1,
        "false_positives": fp,
        "false_negatives": fn,
        "confusion_matrix_values": {
            "true_0_pred_0": c00,
            "true_0_pred_1_fn": c01,
            "true_1_pred_0_fp": c10,
            "true_1_pred_1": c11,
        },
    }

def plot_comparison(week3_summary: dict | None, lr_res: dict, rf_res: dict, out_path: Path):
    methods = []
    accs = []
    macro_f1s = []
    fps = []

    if week3_summary:
        methods.append("Base Rules\n(Week 3)")
        accs.append(week3_summary.get("accuracy") or 0.0)
        macro_f1s.append(week3_summary.get("macro_f1") or 0.0)
        fps.append(week3_summary.get("false_positives") or 0)

    for item, label in [(lr_res, "Logistic\nRegression"), (rf_res, "Random\nForest")]:
        methods.append(label)
        accs.append(item["metrics"]["accuracy"])
        macro_f1s.append(item["metrics"]["macro_f1"])
        fps.append(item["false_positives"])

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))

    x = np.arange(len(methods))
    width = 0.35
    axes[0].bar(x - width / 2, accs, width, label="Accuracy")
    axes[0].bar(x + width / 2, macro_f1s, width, label="Macro F1")
    axes[0].set_title("Accuracy & Macro F1 on Test Set")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(methods)
    axes[0].set_ylim(0, 1.05)
    axes[0].legend()
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)

    axes[1].bar(methods, fps, width=0.45)
    axes[1].set_title("False Positives on Test Set (Lower is Better)")
    axes[1].set_ylabel("Số ca báo nhầm (FP)")
    axes[1].grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close(fig)


def main():
    test_df = pd.read_csv(DATA_DIR / "test.csv")

    lr_res = evaluate_artifact(MODELS_DIR / "logistic_regression.joblib", test_df)
    rf_res = evaluate_artifact(MODELS_DIR / "random_forest.joblib", test_df)

    baseline_path = REPORTS_DATA_DIR / "base_rules_baseline.json"
    baseline_raw = json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path.exists() else None
    week3_summary = extract_baseline_summary(baseline_raw)

    summary_payload = {
        "test_samples": int(len(test_df)),
        "week3_baseline_summary": week3_summary,
        "week3_baseline_raw": baseline_raw,
        "logistic_regression": lr_res,
        "random_forest": rf_res,
    }

    out_json = REPORTS_DATA_DIR / "week4_ml_comparison.json"
    out_json.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8")

    fig_path = REPORTS_FIG_DIR / "week4_ml_comparison.png"
    plot_comparison(week3_summary, lr_res, rf_res, fig_path)

    print(f"=== ĐÁNH GIÁ TRÊN TẬP TEST ({len(test_df)} mẫu) ===")
    if week3_summary:
        print(
            f"{week3_summary['model']}: Acc={week3_summary['accuracy']}, "
            f"MacroF1={week3_summary['macro_f1']}, FP={week3_summary['false_positives']}, FN={week3_summary['false_negatives']}"
        )
    for item in [lr_res, rf_res]:
        m = item["metrics"]
        print(
            f"{item['model']} (th={item['threshold']}): Acc={m['accuracy']}, "
            f"MacroF1={m['macro_f1']}, PhishingF1={m['phishing_f1']}, "
            f"FP={item['false_positives']}, FN={item['false_negatives']}"
        )
    print(f"\nĐã lưu kết quả tại: {out_json}")
    print(f"Đã lưu biểu đồ tại: {fig_path}")


if __name__ == "__main__":
    main()