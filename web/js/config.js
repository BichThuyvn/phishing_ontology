const API_BASE = "";
const SCAN_ENDPOINT = "/scans/single";
const SHOW_DEBUG_JSON = false;
const RELEASE_DEBUG_JSON = false;
const MAX_BATCH_URLS = 20;

const STORAGE_KEYS = {
  token: "phishing_token",
  theme: "phishing_theme",
};

const RISK_VI = {
  low: "Thấp",
  medium: "Trung bình",
  high: "Cao",
  critical: "Nghiêm trọng",
};

const INDICATOR_VI = {
  DirectIPUsageIndicator: "Dùng trực tiếp địa chỉ IP thay cho tên miền",
  ObfuscationIndicator: "Có dấu hiệu làm rối hoặc mã hóa URL",
  InsecureProtocolIndicator: "Giao thức HTTP không mã hóa (dễ bị nghe lén)",
  AbnormalLengthIndicator: "Độ dài URL bất thường (> 54 ký tự)",
  HighSpecialCharIndicator: "Mật độ ký tự đặc biệt cao (> 8 ký tự)",
  HighDigitDensityIndicator: "Mật độ chữ số cao (> 5 chữ số)",
  LowSimilarityIndicator: "Độ tương đồng thấp với tên miền uy tín",
  SuspiciousTLDIndicator: "Tên miền cấp cao (TLD) đáng ngờ",
};

const ALL_8_INDICATOR_CODES = Object.keys(INDICATOR_VI);

const ONTOLOGY_RULES_CATALOG = [
  { code: "DirectIPUsageIndicator", threshold: "is_ip == True", vi: INDICATOR_VI.DirectIPUsageIndicator, override: "Ép verdict = phishing (Critical nếu p >= 0.7, else High)" },
  { code: "ObfuscationIndicator", threshold: "HasObfuscation == 1", vi: INDICATOR_VI.ObfuscationIndicator, override: "Ép verdict = phishing nếu p >= 0.35 (High/Critical)" },
  { code: "InsecureProtocolIndicator", threshold: "IsHTTPS == 0", vi: INDICATOR_VI.InsecureProtocolIndicator, override: "Cảnh báo/cộng bằng chứng giải thích" },
  { code: "AbnormalLengthIndicator", threshold: "URLLength > 54", vi: INDICATOR_VI.AbnormalLengthIndicator, override: "Cộng bằng chứng giải thích" },
  { code: "HighSpecialCharIndicator", threshold: "NoOfOtherSpecialCharsInURL > 8", vi: INDICATOR_VI.HighSpecialCharIndicator, override: "Cộng bằng chứng giải thích" },
  { code: "HighDigitDensityIndicator", threshold: "NoOfDegitsInURL > 5", vi: INDICATOR_VI.HighDigitDensityIndicator, override: "Cộng bằng chứng giải thích" },
  { code: "LowSimilarityIndicator", threshold: "URLSimilarityIndex < 55.0", vi: INDICATOR_VI.LowSimilarityIndicator, override: "Cộng bằng chứng giải thích" },
  { code: "SuspiciousTLDIndicator", threshold: "not is_ip và TLDLegitimateProb < 0.0005", vi: INDICATOR_VI.SuspiciousTLDIndicator, override: "Cộng bằng chứng giải thích" },
];

const ADMIN_TAB_API_LABELS = {
  adminFeedbackTab: "GET /feedbacks",
  adminUsersTab: "GET /admin/users",
  adminBatchTab: "GET /scans/batches/{id}",
  adminStatsTab: "GET /admin/stats",
  adminModelsTab: "GET /admin/stats · metadata",
};

const $ = (id) => document.getElementById(id);

const state = {
  token: localStorage.getItem(STORAGE_KEYS.token) || "",
  user: null,
  theme: localStorage.getItem(STORAGE_KEYS.theme) || "dark",
  currentView: "scanView",
  lastScanId: null,
  historyItems: [],
  historyPage: 1,
  historyPageSize: 10,
  historySearch: "",
  historyLabel: "all",
  historySort: "time_desc",
  historyLoading: false,
  myFeedbacks: [],
  myFeedbackStatus: "all",
  myFeedbackPage: 1,
  myFeedbackPageSize: 10,
  myFeedbackLoading: false,
  feedbacks: [],
  usersItems: [],
  usersPage: 1,
  usersPageSize: 10,
  adminTab: "adminFeedbackTab",
};
