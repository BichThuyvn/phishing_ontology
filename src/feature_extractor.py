import json
import re
import ipaddress
from pathlib import Path
from urllib.parse import urlparse
from collections import Counter

# Bảng tra cứu dự phòng (fallback khi chưa có models/tld_lookup.json)
COMMON_LEGIT_TLDS = {
    'com': 0.522, 'org': 0.080, 'net': 0.042, 'edu': 0.025, 'gov': 0.015,
    'vn': 0.030, 'uk': 0.028, 'de': 0.024, 'jp': 0.022, 'io': 0.018,
    'co': 0.015, 'au': 0.014, 'ca': 0.014, 'fr': 0.013, 'in': 0.012
}

STATIC_FEATURE_KEYS = [
    'URLLength', 'DomainLength', 'IsDomainIP', 'URLSimilarityIndex',
    'CharContinuationRate', 'TLDLegitimateProb', 'URLCharProb', 'TLDLength',
    'NoOfSubDomain', 'HasObfuscation', 'NoOfObfuscatedChar', 'ObfuscationRatio',
    'NoOfLettersInURL', 'LetterRatioInURL', 'NoOfDegitsInURL', 'DegitRatioInURL',
    'NoOfEqualsInURL', 'NoOfQMarkInURL', 'NoOfAmpersandInURL',
    'NoOfOtherSpecialCharsInURL', 'SpacialCharRatioInURL', 'IsHTTPS'
]


def _find_project_root(start_path: Path) -> Path:
    for candidate in [start_path, *start_path.parents]:
        if (candidate / "data" / "processed" / "train.csv").exists() or (
            candidate / "models" / "tld_lookup.json"
        ).exists():
            return candidate
    return start_path.parents[2] if len(start_path.parents) > 2 else start_path.parent


def load_tld_lookup(json_path: Path | str | None = None) -> dict[str, float]:
    """Đọc bảng xác suất TLD từ models/tld_lookup.json; fallback về COMMON_LEGIT_TLDS."""
    if json_path is not None:
        target = Path(json_path)
    else:
        root = _find_project_root(Path(__file__).resolve())
        target = root / "models" / "tld_lookup.json"

    if target.exists():
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data:
            return {str(k).strip().lower(): float(v) for k, v in data.items()}

    return COMMON_LEGIT_TLDS.copy()


def _calc_char_continuation_rate(domain: str) -> float:
    """Tính tỷ lệ chuỗi ký tự liên tiếp cùng loại (chữ, số, ký tự đặc biệt) dài nhất."""
    if not domain:
        return 0.0
    max_alpha = max((len(m) for m in re.findall(r'[a-zA-Z]+', domain)), default=0)
    max_digit = max((len(m) for m in re.findall(r'[0-9]+', domain)), default=0)
    max_special = max((len(m) for m in re.findall(r'[^a-zA-Z0-9]+', domain)), default=0)
    return round((max_alpha + max_digit + max_special) / len(domain), 4)


def _calc_url_char_prob(url: str) -> float:
    """Tính xác suất trung bình phân bố ký tự chuẩn hóa trong URL."""
    if not url:
        return 0.0
    counts = Counter(url.lower())
    n = len(url)
    probs = [c / n for c in counts.values()]
    return round(sum(p * p for p in probs), 4)


def _calc_similarity_index(domain: str, tld: str, tld_lookup: dict[str, float]) -> float:
    """Ước lượng chỉ số tương đồng cấu trúc tên miền chuẩn (0 - 100)."""
    score = 100.0
    digits = sum(c.isdigit() for c in domain)
    hyphens = domain.count('-')
    if digits > 0:
        score -= min(40.0, digits * 8.0)
    if hyphens > 1:
        score -= min(30.0, (hyphens - 1) * 12.0)
    if tld not in tld_lookup:
        score -= 20.0
    if len(domain) > 25:
        score -= min(20.0, (len(domain) - 25) * 1.5)
    return round(max(0.0, score), 2)


def extract_static_features(raw_url: str, tld_lookup: dict[str, float] | None = None) -> dict:
    """
    Nhận vào 1 chuỗi URL bất kỳ và trả về dictionary gồm:
    - url: chuỗi URL đã chuẩn hóa
    - domain: tên miền trích xuất
    - features: 22 đặc trưng tĩnh khớp tên cột với tập dữ liệu PhiUSIIL
    """
    lookup = load_tld_lookup() if tld_lookup is None else tld_lookup

    url = str(raw_url).strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = 'http://' + url

    parsed = urlparse(url)
    is_https = 1 if parsed.scheme.lower() == 'https' else 0
    netloc = parsed.netloc.split('@')[-1].split(':')[0].lower()
    domain_clean = re.sub(r'^www\.', '', netloc)

    # Kiểm tra tên miền có phải là địa chỉ IP trực tiếp không
    try:
        ipaddress.ip_address(domain_clean)
        is_domain_ip = 1
    except ValueError:
        is_domain_ip = 0

    # Phân tách Subdomain và TLD
    parts = domain_clean.split('.') if domain_clean else []
    if is_domain_ip == 1 or len(parts) < 2:
        tld = ''
        no_of_subdomain = 0
    else:
        tld = parts[-1]
        no_of_subdomain = max(0, len(parts) - 2)

    url_len = len(url)
    domain_len = len(domain_clean)
    tld_len = len(tld)

    # Kiểm tra làm rối (%XX encoding, @ trong netloc)
    obfuscated_matches = re.findall(r'%[0-9a-fA-F]{2}', url)
    no_of_obfuscated_char = sum(len(m) for m in obfuscated_matches)
    if '@' in parsed.netloc:
        no_of_obfuscated_char += 1
    has_obfuscation = 1 if no_of_obfuscated_char > 0 else 0
    obfuscation_ratio = round(no_of_obfuscated_char / url_len, 4) if url_len > 0 else 0.0

    # Thống kê ký tự chữ, số và ký tự đặc biệt
    no_of_letters = sum(c.isalpha() for c in url)
    no_of_digits = sum(c.isdigit() for c in url)
    no_of_equals = url.count('=')
    no_of_qmark = url.count('?')
    no_of_amp = url.count('&')

    total_special = sum(not c.isalnum() for c in url)
    no_of_other_special = max(0, total_special - (no_of_equals + no_of_qmark + no_of_amp))

    letter_ratio = round(no_of_letters / url_len, 4) if url_len > 0 else 0.0
    digit_ratio = round(no_of_digits / url_len, 4) if url_len > 0 else 0.0
    special_ratio = round(total_special / url_len, 4) if url_len > 0 else 0.0

    tld_legit_prob = lookup.get(tld, 0.005)
    char_cont_rate = _calc_char_continuation_rate(domain_clean)
    url_char_prob = _calc_url_char_prob(url)
    similarity_idx = _calc_similarity_index(domain_clean, tld, tld_lookup=lookup)

    features = {
        'URLLength': url_len,
        'DomainLength': domain_len,
        'IsDomainIP': is_domain_ip,
        'URLSimilarityIndex': similarity_idx,
        'CharContinuationRate': char_cont_rate,
        'TLDLegitimateProb': tld_legit_prob,
        'URLCharProb': url_char_prob,
        'TLDLength': tld_len,
        'NoOfSubDomain': no_of_subdomain,
        'HasObfuscation': has_obfuscation,
        'NoOfObfuscatedChar': no_of_obfuscated_char,
        'ObfuscationRatio': obfuscation_ratio,
        'NoOfLettersInURL': no_of_letters,
        'LetterRatioInURL': letter_ratio,
        'NoOfDegitsInURL': no_of_digits,
        'DegitRatioInURL': digit_ratio,
        'NoOfEqualsInURL': no_of_equals,
        'NoOfQMarkInURL': no_of_qmark,
        'NoOfAmpersandInURL': no_of_amp,
        'NoOfOtherSpecialCharsInURL': no_of_other_special,
        'SpacialCharRatioInURL': special_ratio,
        'IsHTTPS': is_https
    }

    return {
        'url': url,
        'domain': domain_clean,
        'features': features
    }