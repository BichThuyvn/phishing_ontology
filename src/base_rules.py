from typing import Any

BASE_RULES: list[dict[str, Any]] = [
    # --- LUẬT ĐƠN ---
    {
        "id": "R01_IP_DOMAIN",
        "type": "Single",
        "name": "Dùng địa chỉ IP thay cho tên miền",
        "weight": 4.0,
        "condition": lambda f: f["IsDomainIP"] == 1,
        "explanation": "URL dùng địa chỉ IP trực tiếp thay vì tên miền đăng ký.",
        "recommendation": "Không nhập thông tin đăng nhập trên liên kết dạng địa chỉ IP.",
    },
    {
        "id": "R02_OBFUSCATION",
        "type": "Single",
        "name": "Làm rối URL (%XX hoặc @)",
        "weight": 3.5,
        "condition": lambda f: f["HasObfuscation"] == 1,
        "explanation": "URL có ký tự mã hóa %XX hoặc ký tự '@' dễ che giấu đích đến.",
        "recommendation": "Thận trọng với liên kết bị mã hóa bất thường; mở trang qua địa chỉ chính thức.",
    },
    {
        "id": "R03_NO_HTTPS",
        "type": "Single",
        "name": "Không dùng HTTPS",
        "weight": 2.0,
        "condition": lambda f: f["IsHTTPS"] == 0,
        "explanation": "Kết nối HTTP không mã hóa dữ liệu truyền tải.",
        "recommendation": "Không nhập mật khẩu, OTP hoặc thông tin nhạy cảm trên trang HTTP.",
    },
    {
        "id": "R04_LONG_URL",
        "type": "Single",
        "name": "URL dài (> 54 ký tự)",
        "weight": 1.5,
        "condition": lambda f: f["URLLength"] > 54,
        "explanation": "URL dài dễ dùng để giấu tham số hoặc che khuất tên miền thật.",
        "recommendation": "Kiểm tra kỹ phần tên miền đứng trước dấu '/' đầu tiên.",
    },
    {
        "id": "R05_LOW_TLD_PROB",
        "type": "Single",
        "name": "TLD có xác suất hợp lệ thấp (< 0.02)",
        "weight": 2.0,
        "condition": lambda f: f["TLDLegitimateProb"] < 0.02,
        "explanation": "Đuôi tên miền ít gặp ở nhóm URL hợp lệ trong tập thống kê.",
        "recommendation": "Xác minh tên miền chính thức của tổ chức trước khi thao tác.",
    },
    # --- LUẬT TỔ HỢP ---
    {
        "id": "R06_COMP_NO_HTTPS_LONG_TLD",
        "type": "Composite",
        "name": "Tổ hợp: Không HTTPS + URL dài + TLD lạ",
        "weight": 4.0,
        "condition": lambda f: (
            f["IsHTTPS"] == 0 and f["URLLength"] > 54 and f["TLDLegitimateProb"] < 0.02
        ),
        "explanation": "Gộp đồng thời thiếu HTTPS, URL dài > 54 và TLD xác suất thấp.",
        "recommendation": "Cảnh báo rủi ro cao — dừng truy cập và không cung cấp thông tin.",
    },
    {
        "id": "R07_COMP_SUBDOMAIN_SPECIAL",
        "type": "Composite",
        "name": "Tổ hợp: Nhiều subdomain (>= 3) + nhiều ký tự đặc biệt (> 5)",
        "weight": 3.0,
        "condition": lambda f: (
            f["NoOfSubDomain"] >= 3 and f["NoOfOtherSpecialCharsInURL"] > 5
        ),
        "explanation": "Nhiều tầng tên miền phụ kết hợp nhiều ký tự đặc biệt dễ gây nhầm lẫn.",
        "recommendation": "Đọc tên miền gốc gần dấu '/' đầu tiên thay vì nhìn phần đầu chuỗi.",
    },
]


def evaluate_rules(features: dict[str, Any]) -> dict[str, Any]:
    triggered = []
    score = 0.0

    for rule in BASE_RULES:
        if rule["condition"](features):
            score += float(rule["weight"])
            triggered.append({
                "rule_id": rule["id"],
                "type": rule["type"],
                "name": rule["name"],
                "weight": float(rule["weight"]),
                "explanation": rule["explanation"],
                "recommendation": rule["recommendation"],
            })

    if score >= 4.0:
        risk_level = "High Risk"
        pred_label = 0
    elif score >= 2.0:
        risk_level = "Suspicious"
        pred_label = 0
    else:
        risk_level = "Low Risk"
        pred_label = 1

    return {
        "predicted_label": pred_label,  # 0: Phishing/Suspicious, 1: Safe
        "risk_level": risk_level,
        "risk_score": round(score, 2),
        "triggered_rules": triggered,
    }