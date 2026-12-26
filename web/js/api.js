const VIEW_API_LABELS = {
  scanView: "POST /scans/single",
  batchView: "POST /scans/batch",
  historyView: () =>
    String(state.user?.role || "").toLowerCase() === "admin" ? "GET /scans" : "GET /scans/me",
  feedbackHistoryView: "GET /feedbacks/me",
  adminView: "GET /admin/dashboard · /feedbacks · /admin/users",
  settingsView: "GET /user/profile",
};

function authHeaders() {
  return state.token ? { Authorization: `Bearer ${state.token}` } : {};
}

function formatHttpErrorMessage(status, data, fallbackMsg) {
  const detail = formatError(data, "");
  if (status === 429) return detail || "Quá tần suất yêu cầu (429 Rate Limit).";
  if (status === 413) return detail || "Dữ liệu gửi lên vượt kích thước cho phép (413).";
  if (status === 422) return detail || "Dữ liệu đầu vào không hợp lệ (422).";
  if (status === 401 || status === 403) return detail || `Không đủ quyền hoặc phiên hết hạn (${status}).`;
  return detail || fallbackMsg || `HTTP ${status}`;
}

async function apiFetch(path, options = {}) {
  const headers = {
    ...(options.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
    ...authHeaders(),
    ...(options.headers || {}),
  };
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!res.ok) {
    const err = new Error(formatHttpErrorMessage(res.status, data, `HTTP ${res.status}`));
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data;
}

async function fetchFirstOk(paths) {
  let lastErr = null;
  for (const p of paths) {
    try { return await apiFetch(p); } catch (err) { lastErr = err; }
  }
  throw lastErr || new Error("Not Found");
}
