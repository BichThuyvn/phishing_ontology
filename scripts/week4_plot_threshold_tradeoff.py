from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.ticker import ScalarFormatter  # <-- THÊM MỚI Ở ĐÂY (1/3)
from sklearn.metrics import confusion_matrix, f1_score

# 1. Cấu hình đường dẫn
ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data" / "processed"
MODELS_DIR = ROOT_DIR / "models"
FIGURES_DIR = ROOT_DIR / "reports" / "figures"
FIGURES_DIR.mkdir(parents=True, exist_ok=True)

val_df = pd.read_csv(DATA_DIR / "val.csv")
y_val = val_df["label"].astype(int).values  # 0 = Phishing, 1 = Safe


def analyze_and_plot_model(joblib_name: str, output_filename: str):
    artifact = joblib.load(MODELS_DIR / joblib_name)
    model = artifact["model"]
    feature_cols = artifact["feature_cols"]
    medians = pd.Series(artifact["medians"])

    X_val = val_df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(medians)
    if "scaler" in artifact and artifact["scaler"] is not None:
        X_val = artifact["scaler"].transform(X_val)

    # Lấy xác suất thuộc lớp Phishing (label = 0)
    prob_risk = model.predict_proba(X_val)[:, 0]

    # Quét ngưỡng từ 0.05 đến 0.95
    thresholds = np.linspace(0.05, 0.95, 37)
    records = []

    for th in thresholds:
        y_pred = np.where(prob_risk >= th, 0, 1)
        cm = confusion_matrix(y_val, y_pred, labels=[0, 1])
        fn = cm[0, 1]  # Bỏ lọt Phishing
        fp = cm[1, 0]  # Chặn nhầm Safe
        macro_f1 = f1_score(y_val, y_pred, average="macro", zero_division=0)
        phish_f1 = f1_score(y_val, y_pred, pos_label=0, zero_division=0)
        records.append({
            "threshold": round(th, 3),
            "FP_chan_nham": fp,
            "FN_bo_lot": fn,
            "macro_f1": round(macro_f1, 4),
            "phishing_f1": round(phish_f1, 4),
        })

    df_res = pd.DataFrame(records)

    print(f"\n=== BẢNG TÁC ĐỘNG CỦA NGƯỠNG - {artifact['model_name']} ===")
    sample_ths = [0.05, 0.15, 0.50, 0.85, 0.95]
    print(df_res[df_res["threshold"].isin(sample_ths)].to_string(index=False))

    # Vẽ biểu đồ trực quan 2 khung
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.2))
    fig.patch.set_facecolor("white")

    # --- Biểu đồ trái: Số lượng lỗi FP và FN ---
    ax1.plot(df_res["threshold"], df_res["FP_chan_nham"], color="#dc2626", lw=2.5, marker="o", markersize=3, label="FP: Chặn nhầm Safe → Phishing")
    ax1.plot(df_res["threshold"], df_res["FN_bo_lot"], color="#2563eb", lw=2.5, marker="s", markersize=3, label="FN: Bỏ lọt Phishing → Safe")
    ax1.axvspan(0.30, 0.70, color="#10b981", alpha=0.12, label="Vùng tìm kiếm tối ưu (0.30 - 0.70)")
    ax1.axvline(0.50, color="gray", linestyle="--", lw=1.2, label="Ngưỡng mặc định (0.50)")

    max_err = max(df_res["FP_chan_nham"].max(), df_res["FN_bo_lot"].max(), 5)
    ax1.set_title("Biến động số lượng lỗi FP và FN theo ngưỡng", fontsize=11.5, fontweight="bold")
    ax1.set_xlabel("Ngưỡng quyết định lớp Phishing (Threshold)", fontsize=10)
    ax1.set_ylabel("Số lượng mẫu dự đoán sai", fontsize=10)
    ax1.set_ylim(-max_err * 0.06, max_err * 1.25)
    ax1.grid(True, linestyle=":", alpha=0.6)
    ax1.legend(loc="upper left", fontsize=8.5)

    # <-- SỬA VỊ TRÍ CHỮ Ở ĐÂY ĐỂ KHÔNG ĐÈ LÊN ĐƯỜNG XANH (2/3) -->
    fp_005 = df_res["FP_chan_nham"].iloc[0]
    fn_095 = df_res["FN_bo_lot"].iloc[-1]

    ax1.annotate(f"Ngưỡng thấp (0.05):\nFP = {fp_005} mẫu", xy=(0.05, fp_005),
                 xytext=(0.12, max_err * 0.25),
                 arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.2), fontsize=9, color="#dc2626", fontweight="bold")

    ax1.annotate(f"Ngưỡng cao (0.95):\nFN = {fn_095} mẫu", xy=(0.95, fn_095),
                 xytext=(0.52, max_err * 0.72),
                 arrowprops=dict(arrowstyle="->", color="#2563eb", lw=1.2), fontsize=9, color="#2563eb", fontweight="bold")

    # --- Biểu đồ phải: Điểm số F1 ---
    ax2.plot(df_res["threshold"], df_res["macro_f1"], color="#059669", lw=2.5, label="Macro F1")
    ax2.plot(df_res["threshold"], df_res["phishing_f1"], color="#d97706", lw=2, linestyle="-.", label="Phishing F1 (Lớp 0)")
    ax2.axvspan(0.30, 0.70, color="#10b981", alpha=0.12, label="Vùng ổn định (0.30 - 0.70)")
    ax2.axvline(0.50, color="gray", linestyle="--", lw=1.2, label="Ngưỡng mặc định (0.50)")

    min_f1 = min(df_res["macro_f1"].min(), df_res["phishing_f1"].min())
    ax2.set_title("Hiệu năng F1-score theo ngưỡng (Phóng to)", fontsize=11.5, fontweight="bold")
    ax2.set_xlabel("Ngưỡng quyết định lớp Phishing (Threshold)", fontsize=10)
    ax2.set_ylabel("Điểm F1", fontsize=10)
    ax2.set_ylim(min_f1 - 0.0005, 1.0002)

    # <-- THÊM DÒNG NÀY ĐỂ TẮT KÝ HIỆU "+1" Ở TRỤC Y (3/3) -->
    ax2.yaxis.set_major_formatter(ScalarFormatter(useOffset=False))

    ax2.grid(True, linestyle=":", alpha=0.6)
    ax2.legend(loc="lower left", fontsize=9)

    plt.suptitle(f"Phân tích đánh đổi (Trade-off) khi thay đổi ngưỡng - {artifact['model_name']}", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    out_path = FIGURES_DIR / output_filename
    plt.savefig(out_path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"Đã lưu biểu đồ tại: {out_path}")


if __name__ == "__main__":
    analyze_and_plot_model("logistic_regression.joblib", "week4_threshold_tradeoff_logistic_regression.png")
    analyze_and_plot_model("random_forest.joblib", "week4_threshold_tradeoff_random_forest.png")
