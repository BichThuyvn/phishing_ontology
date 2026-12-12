import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
REPORTS_DATA_DIR = ROOT_DIR / "reports" / "data"
REPORTS_FIG_DIR = ROOT_DIR / "reports" / "figures"


def get_cm_4_values(entry: dict) -> tuple[int, int, int, int]:
    vals = entry.get("confusion_matrix_values")
    if isinstance(vals, dict) and all(
        k in vals and vals[k] is not None
        for k in ("true_0_pred_0", "true_0_pred_1_fn", "true_1_pred_0_fp", "true_1_pred_1")
    ):
        return (
            int(vals["true_0_pred_0"]),
            int(vals["true_0_pred_1_fn"]),
            int(vals["true_1_pred_0_fp"]),
            int(vals["true_1_pred_1"]),
        )

    cm = entry.get("confusion_matrix") or entry.get("confusion_matrix_0_1")
    if isinstance(cm, list) and len(cm) == 2 and len(cm[0]) == 2 and len(cm[1]) == 2:
        return int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])

    raise ValueError("Không tìm thấy đủ 4 giá trị ma trận nhầm lẫn trong dữ liệu đầu vào.")


def main():
    comparison_path = REPORTS_DATA_DIR / "week4_ml_comparison.json"
    baseline_path = REPORTS_DATA_DIR / "base_rules_baseline.json"

    comp_data = json.loads(comparison_path.read_text(encoding="utf-8"))
    base_entry = comp_data.get("week3_baseline_summary") or comp_data.get("week3_baseline_raw")
    if not base_entry and baseline_path.exists():
        base_entry = json.loads(baseline_path.read_text(encoding="utf-8"))

    lr_entry = comp_data["logistic_regression"]
    rf_entry = comp_data["random_forest"]

    models_data = [
        ("Base Rules (Tuần 3)", get_cm_4_values(base_entry)),
        ("Logistic Regression (Tuần 4)", get_cm_4_values(lr_entry)),
        ("Random Forest (Tuần 4)", get_cm_4_values(rf_entry)),
    ]

    total_samples = int(comp_data.get("test_samples") or sum(models_data[0][1]))

    print("=== SO SÁNH 4 GIÁ TRỊ MA TRẬN NHẦM LẪN (0=Phishing, 1=Safe) ===")
    for name, (c00, c01, c10, c11) in models_data:
        acc = (c00 + c11) / total_samples if total_samples else 0.0
        print(
            f"{name}: T0->P0={c00}, T0->P1(FN)={c01}, "
            f"T1->P0(FP)={c10}, T1->P1={c11} | Acc={acc:.4f}"
        )

    fig, axes = plt.subplots(1, 3, figsize=(15.5, 4.8))
    fig.patch.set_facecolor("white")

    x_labels = ["Pred: 0\n(Phishing)", "Pred: 1\n(Safe)"]
    y_labels = ["True: 0\n(Phishing)", "True: 1\n(Safe)"]

    for ax, (title, (c00, c01, c10, c11)) in zip(axes, models_data):
        mat = np.array([[c00, c01], [c10, c11]], dtype=int)
        ax.imshow(mat, cmap="Blues", aspect="auto")
        ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
        ax.set_xticks([0, 1])
        ax.set_xticklabels(x_labels, fontsize=9.5)
        ax.set_yticks([0, 1])
        ax.set_yticklabels(y_labels, fontsize=9.5)

        thresh = mat.max() * 0.55 if mat.size > 0 else 0
        for i in range(2):
            for j in range(2):
                val = mat[i, j]
                pct = (val / total_samples * 100) if total_samples else 0.0
                tag = "\n(FN)" if (i == 0 and j == 1) else ("\n(FP)" if (i == 1 and j == 0) else "")
                txt_color = "white" if val > thresh else "#111827"
                val_str = f"{val:,}".replace(",", ".")
                ax.text(
                    j,
                    i,
                    f"{val_str}\n({pct:.2f}%){tag}",
                    ha="center",
                    va="center",
                    color=txt_color,
                    fontsize=9.5,
                    fontweight="bold",
                )

    plt.suptitle(
        f"So sánh ma trận nhầm lẫn 3 mô hình trên tập test (N = {total_samples:,} mẫu)".replace(",", "."),
        fontsize=13,
        fontweight="bold",
        y=1.02,
    )
    plt.tight_layout()

    REPORTS_FIG_DIR.mkdir(parents=True, exist_ok=True)
    out_fig = REPORTS_FIG_DIR / "week4_compare_3_models_confusion_matrix.png"
    plt.savefig(out_fig, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"\nĐã lưu biểu đồ so sánh tại: {out_fig}")


if __name__ == "__main__":
    main()