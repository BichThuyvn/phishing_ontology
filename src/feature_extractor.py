from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

# Danh sách 22 đặc trưng tĩnh chuẩn theo bộ dữ liệu PhiUSIIL
STATIC_FEATURE_KEYS: list[str] = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "URLSimilarityIndex",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
]

# Tần suất ký tự chuẩn xấp xỉ từ tập URL hợp pháp (tránh bị 0 trên ký tự hợp lệ)
DEFAULT_CHAR_PROBS: dict[str, float] = {
    "e": 0.088, "t": 0.072, "a": 0.068, "o": 0.065, "i": 0.062,
    "n": 0.058, "s": 0.055, "r": 0.051, "h": 0.042, "l": 0.039,
    "c": 0.035, "d": 0.032, "u": 0.028, "m": 0.026, "p": 0.024,
    "g": 0.021, "w": 0.019, "b": 0.017, "f": 0.015, "y": 0.014,
    "v": 0.012, "k": 0.010, "j": 0.004, "x": 0.004, "q": 0.003,
    "z": 0.003, "/": 0.038, ".": 0.032, ":": 0.018, "-": 0.015,
    "_": 0.008, "0": 0.006, "1": 0.006, "2": 0.005, "3": 0.004,
    "4": 0.004, "5": 0.004, "6": 0.004, "7": 0.004, "8": 0.004,
    "9": 0.004,
}

# Các hậu tố tên miền cấp 2 phổ biến (Public Suffixes)
MULTI_PART_TLDS: set[str] = {
    "edu.vn", "gov.vn", "com.vn", "org.vn", "net.vn", "ac.vn", "info.vn",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "com.sg", "edu.sg", "gov.sg",
}


def load_tld_lookup(filepath: str | Path) -> dict[str, float]:
    """Tải bảng xác suất hợp pháp của TLD từ tệp JSON."""
    path = Path(filepath)
    if not path.exists():
        return {"com": 0.522, "org": 0.058, "net": 0.041, "edu": 0.018, "gov": 0.012, "vn": 0.001}
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return {str(k).lower().lstrip("."): float(v) for k, v in data.items()}


def normalize_url(raw_url: str) -> str:
    """Chuẩn hóa URL đầu vào, tự động thêm scheme nếu thiếu."""
    url = raw_url.strip()
    if not url:
        raise ValueError("URL không được để trống.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _is_ip_address(host: str) -> bool:
    """Kiểm tra host có phải IPv4 hoặc IPv6 không."""
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def _split_domain_parts(domain: str, is_ip: bool) -> tuple[str, int, int]:
    """
    Trả về (tld_key, tld_length, no_of_subdomain).
    Xử lý chuẩn xác hậu tố kép như .edu.vn, .gov.vn để tránh đếm nhầm subdomain.
    """
    if is_ip or not domain:
        return "", 0, 0

    parts = [p for p in domain.split(".") if p]
    if len(parts) < 2:
        return "", 0, 0

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        tld_key = parts[-1]  # Lấy 'vn' để tra cứu trong tld_lookup
        tld_len = len(tld_key)
        no_sub = max(0, len(parts) - 3)
        return tld_key, tld_len, no_sub

    tld_key = parts[-1]
    tld_len = len(tld_key)
    no_sub = max(0, len(parts) - 2)
    return tld_key, tld_len, no_sub


# def _calc_char_continuation_rate(url: str) -> float:
#     """Tính tỷ lệ chuỗi ký tự liên tiếp dài nhất của 3 nhóm: chữ cái, chữ số, ký tự đặc biệt."""
#     if not url:
#         return 0.0
#     max_alpha = max((len(m) for m in re.findall(r"[a-zA-Z]+", url)), default=0)
#     max_digit = max((len(m) for m in re.findall(r"\d+", url)), default=0)
#     max_special = max((len(m) for m in re.findall(r"[^a-zA-Z0-9]+", url)), default=0)
#     return round((max_alpha + max_digit + max_special) / len(url), 6)

def _calc_char_continuation_rate(domain: str, is_ip: bool) -> float:
    """
    Trong PhiUSIIL, CharContinuationRate tính trên phần tên miền chính (SLD - Second-Level Domain).
    Ví dụ 'dantri.com.vn' -> SLD là 'dantri' -> toàn chữ cái -> tỷ lệ = 1.0.
    """
    if is_ip or not domain:
        return 0.0
    sld = domain.split(".")[0]
    if not sld:
        return 0.0
    max_alpha = max((len(m) for m in re.findall(r"[a-zA-Z]+", sld)), default=0)
    max_digit = max((len(m) for m in re.findall(r"\d+", sld)), default=0)
    max_special = max((len(m) for m in re.findall(r"[^a-zA-Z0-9]+", sld)), default=0)
    return round((max_alpha + max_digit + max_special) / len(sld), 6)


def _calc_url_char_prob(url: str, char_probs: dict[str, float]) -> float:
    """Tính xác suất xuất hiện ký tự trung bình dựa trên phân phối tập hợp pháp."""
    if not url:
        return 0.0
    probs = [char_probs.get(ch, 0.002) for ch in url.lower()]
    return round(sum(probs) / len(probs), 6)


def _estimate_url_similarity_index(
    url: str,
    domain: str,
    path_query: str,
    is_ip: bool,
    has_obfuscation: bool,
    no_sub: int,
    no_digits: int,
    no_query_chars: int,
    is_https: bool,
) -> float:
    """
    Tính chỉ số tương đồng cấu trúc URL động (0 - 100) thay thế cho bước so khớp HTML.
    Phản ánh mức độ tập trung của tên miền chính trong toàn bộ URL:
    - Trang chủ/đường dẫn sạch, tên miền ngắn gọn -> ~90 - 100
    - URL dài, nhiều subdomain giả mạo, IP, mã hóa %xx, tham số chuyển hướng -> giảm sâu về ~15 - 55
    """
    if is_ip:
        return 15.0
    if has_obfuscation:
        return 25.0

    # Tỷ trọng độ dài tên miền so với toàn bộ URL (loại bỏ scheme 'https://')
    stripped_url = re.sub(r"^https?://", "", url).rstrip("/")
    if not stripped_url:
        return 50.0

    domain_dominance = len(domain) / len(stripped_url)
    score = 55.0 + 45.0 * domain_dominance

    # Các yếu tố điều chỉnh theo đặc trưng PhiUSIIL
    if is_https:
        score += 5.0
    else:
        score -= 10.0

    # Phạt nhẹ nếu quá nhiều subdomain (thường gặp ở phishing: login.bank.verify.xyz)
    if no_sub > 1:
        score -= (no_sub - 1) * 12.0

    # Phạt nếu đường dẫn chứa nhiều chữ số ngẫu nhiên hoặc tham số truy vấn phức tạp
    if no_digits > 3:
        score -= min(20.0, (no_digits - 3) * 2.5)
    if no_query_chars > 0:
        score -= min(18.0, no_query_chars * 4.5)

    # Nếu đường dẫn sạch hoàn toàn (trang chủ hoặc bài viết ngắn không tham số)
    if len(path_query) <= 1 and no_sub <= 1 and is_https:
        score = max(score, 96.0)

    return round(max(0.0, min(100.0, score)), 4)


def extract_static_features(
    raw_url: str,
    tld_lookup: dict[str, float] | None = None,
    char_probs: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Trích xuất đầy đủ 22 đặc trưng tĩnh của URL phục vụ suy luận thời gian thực (<5ms)."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)

    # Tách hostname (loại bỏ userinfo@ nếu có và port)
    netloc = parsed.netloc
    has_at_symbol = "@" in netloc
    host_part = netloc.split("@")[-1].split(":")[0].lower().strip()

    is_ip = _is_ip_address(host_part)
    is_https = parsed.scheme.lower() == "https"

    url_len = len(url)
    domain_len = len(host_part)

    tld_key, tld_len, no_sub = _split_domain_parts(host_part, is_ip)

    # Tra cứu xác suất TLD hợp pháp (ưu tiên chuỗi đầy đủ như 'edu.vn' nếu có, sau đó tới 'vn')
    lookup = tld_lookup or {}
    parts = host_part.split(".")
    last_two = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    if last_two in lookup:
        tld_prob = float(lookup[last_two])
    elif tld_key in lookup:
        tld_prob = float(lookup[tld_key])
    else:
        # Giá trị nền an toàn cho TLD hợp lệ không nằm trong top phổ biến
        tld_prob = 0.0025 if not is_ip else 0.0

    # Phát hiện làm rối mã (percent-encoding %xx hoặc ký tự @ đánh lừa domain)
    pct_encoded = re.findall(r"%[0-9a-fA-F]{2}", url)
    no_obf_char = len(pct_encoded) + (1 if has_at_symbol else 0)
    has_obf = 1 if no_obf_char > 0 else 0
    obf_ratio = round(no_obf_char / url_len, 6) if url_len > 0 else 0.0

    # Thống kê ký tự
    # no_letters = sum(c.isalpha() for c in url)
    # no_digits = sum(c.isdigit() for c in url)
    # no_equals = url.count("=")
    # no_qmark = url.count("?")
    # no_amp = url.count("&")
    # no_other_special = url_len - (no_letters + no_digits + no_equals + no_qmark + no_amp)
    # total_special = no_other_special + no_equals + no_qmark + no_amp

    # Thống kê ký tự (Loại trừ 3 ký tự giao thức '://' và '/' cuối trang chủ để khớp PhiUSIIL)
    body_for_special = re.sub(r"^https?://", "", url).rstrip("/")
    body_letters = sum(c.isalpha() for c in body_for_special)
    body_digits = sum(c.isdigit() for c in body_for_special)

    no_letters = sum(c.isalpha() for c in url)
    no_digits = sum(c.isdigit() for c in url)
    no_equals = url.count("=")
    no_qmark = url.count("?")
    no_amp = url.count("&")

    raw_special_in_body = len(body_for_special) - (
        body_letters + body_digits + no_equals + no_qmark + no_amp
    )
    # Trừ 1 dấu chấm cho hậu tố kép quốc gia (.com.vn, .edu.vn) để khớp chuẩn TLD đơn
    if last_two in MULTI_PART_TLDS and raw_special_in_body > 1:
        no_other_special = raw_special_in_body - 1
    else:
        no_other_special = max(0, raw_special_in_body)

    total_special = no_other_special + no_equals + no_qmark + no_amp

    path_query = (parsed.path or "") + (("?" + parsed.query) if parsed.query else "")
    similarity_index = _estimate_url_similarity_index(
        url=url,
        domain=host_part,
        path_query=path_query,
        is_ip=is_ip,
        has_obfuscation=bool(has_obf),
        no_sub=no_sub,
        no_digits=no_digits,
        no_query_chars=(no_equals + no_qmark + no_amp),
        is_https=is_https,
    )

    c_probs = char_probs or DEFAULT_CHAR_PROBS

    features: dict[str, float | int] = {
        "URLLength": url_len,
        "DomainLength": domain_len,
        "IsDomainIP": 1 if is_ip else 0,
        "URLSimilarityIndex": similarity_index,
        # "CharContinuationRate": _calc_char_continuation_rate(url),
        "CharContinuationRate": _calc_char_continuation_rate(host_part, is_ip),
        "TLDLegitimateProb": round(tld_prob, 6),
        "URLCharProb": _calc_url_char_prob(url, c_probs),
        "TLDLength": tld_len,
        "NoOfSubDomain": no_sub,
        "HasObfuscation": has_obf,
        "NoOfObfuscatedChar": no_obf_char,
        "ObfuscationRatio": obf_ratio,
        "NoOfLettersInURL": no_letters,
        "LetterRatioInURL": round(no_letters / url_len, 6) if url_len else 0.0,
        "NoOfDegitsInURL": no_digits,
        "DegitRatioInURL": round(no_digits / url_len, 6) if url_len else 0.0,
        "NoOfEqualsInURL": no_equals,
        "NoOfQMarkInURL": no_qmark,
        "NoOfAmpersandInURL": no_amp,
        "NoOfOtherSpecialCharsInURL": no_other_special,
        "SpacialCharRatioInURL": round(total_special / url_len, 6) if url_len else 0.0,
        "IsHTTPS": 1 if is_https else 0,
    }

    return {
        "url": url,
        "domain": host_part,
        "features": features,
    }
