function parseTimestampMs(raw) {
  if (!raw) return 0;
  const normalized = String(raw).trim().replace(" ", "T");
  const ms = Date.parse(normalized);
  return Number.isNaN(ms) ? 0 : ms;
}

function showView(viewId) {
  state.currentView = viewId;
  document
    .querySelectorAll(".view")
    .forEach((el) => el.classList.add("hidden"));
  $(viewId)?.classList.remove("hidden");
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    if (!btn.dataset.view) return;
    btn.classList.toggle("active", btn.dataset.view === viewId);
  });
  syncApiStatusForView(viewId);
  if (viewId === "historyView") refreshHistoryClean({ silent: false });
  if (
    viewId === "feedbackHistoryView" &&
    typeof loadMyFeedbacks === "function"
  ) {
    loadMyFeedbacks();
  }
  if (viewId === "adminView" && typeof loadAdminData === "function") {
    loadAdminData();
  }
  if (viewId === "settingsView") renderProfile();
}

function syncRoleUI() {
  const user = state.user;
  const isLoggedIn = Boolean(user);
  const isAdmin = String(user?.role || "guest").toLowerCase() === "admin";
  const rolePill = $("rolePill");
  if (isLoggedIn) {
    rolePill.textContent = isAdmin ? "Quản trị (admin)" : "Người dùng (user)";
    rolePill.classList.remove("hidden");
  } else rolePill.classList.add("hidden");
  $("roleNav").classList.toggle("hidden", !isLoggedIn);
  document
    .querySelectorAll(".auth-only, .user-only")
    .forEach((el) => el.classList.toggle("hidden", !isLoggedIn));
  document
    .querySelectorAll(".admin-only")
    .forEach((el) => el.classList.toggle("hidden", !isAdmin));
  $("logoutBtn").classList.toggle("hidden", !isLoggedIn);
}

function renderProfile() {
  const box = $("profileInfoBox");
  if (!state.user) {
    box.innerHTML = `<div class="profile-item">Bạn đang ở chế độ khách.</div>`;
    return;
  }
  box.innerHTML = `
    <div class="profile-item"><strong>Họ tên</strong><div>${escapeText(state.user.full_name || "-")}</div></div>
    <div class="profile-item"><strong>Email</strong><div>${escapeText(state.user.email || "-")}</div></div>
    <div class="profile-item"><strong>Vai trò</strong><div>${escapeText(state.user.role || "user")}</div></div>
    <div class="profile-item"><strong>Trạng thái</strong><div>${state.user.is_active === false ? "Đã khóa" : "Hoạt động"}</div></div>
  `;
}

async function hydrateSession(fallbackUser = null) {
  if (!state.token) {
    state.user = null;
    syncRoleUI();
    return;
  }
  for (const p of ["/user/profile", "/auth/me", "/users/me", "/me"]) {
    try {
      const me = await apiFetch(p);
      state.user = me.user || me.profile || me;
      syncRoleUI();
      return;
    } catch {}
  }
  if (fallbackUser) {
    state.user = fallbackUser;
    syncRoleUI();
    return;
  }
  state.token = "";
  state.user = null;
  localStorage.removeItem(STORAGE_KEYS.token);
  syncRoleUI();
}

function parseUrlsFromText(text) {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/^["']|["']$/g, ""))
    .filter((l) => l && !l.startsWith("#") && l.toLowerCase() !== "url");
}

function resetHistoryFiltersAndRefresh() {
  state.historySearch = "";
  state.historyLabel = "all";
  state.historySort = "time_desc";
  state.historyPage = 1;

  if ($("historySearchInput")) $("historySearchInput").value = "";
  if ($("historyLabelFilter")) $("historyLabelFilter").value = "all";
  if ($("historySortSelect")) $("historySortSelect").value = "time_desc";

  refreshHistoryClean({ silent: false, notify: true });
}

function getFilteredSortedHistory() {
  const q = String(state.historySearch || "")
    .trim()
    .toLowerCase();
  const lf = String(state.historyLabel || "all").toLowerCase();
  const filtered = state.historyItems.filter((r) => {
    if (lf !== "all" && String(r.verdict || "").toLowerCase() !== lf)
      return false;
    if (!q) return true;
    return [r.id, r.raw_url, r.url, r.domain, r.verdict, r.risk_level]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  const sortBy = state.historySort || "time_desc";
  filtered.sort((a, b) => {
    const tA = parseTimestampMs(a.created_at);
    const tB = parseTimestampMs(b.created_at);
    const idA = Number(a.id) || 0;
    const idB = Number(b.id) || 0;
    const lA = String(a.verdict || "").toLowerCase();
    const lB = String(b.verdict || "").toLowerCase();

    if (sortBy === "time_asc") return tA - tB || idA - idB;
    if (sortBy === "label_asc")
      return lA.localeCompare(lB) || tB - tA || idB - idA;
    if (sortBy === "label_desc")
      return lB.localeCompare(lA) || tB - tA || idB - idA;
    return tB - tA || idB - idA;
  });

  return filtered;
}

function renderHistoryTable() {
  const list = getFilteredSortedHistory();
  const { page, totalPages, slice } = paginate(
    list,
    state.historyPage,
    state.historyPageSize,
  );
  state.historyPage = page;
  $("historyTbody").innerHTML = list.length
    ? slice
        .map(
          (r) => `
    <tr>
      <td>#${escapeText(r.id)}</td>
      <td>${escapeText(r.raw_url || r.url)}</td>
      <td>${escapeText(r.verdict)}</td>
      <td>${escapeText(RISK_VI[String(r.risk_level || "").toLowerCase()] || r.risk_level || "-")}</td>
      <td>${r.risk_prob != null ? Number(r.risk_prob).toFixed(4) : "-"}</td>
      <td>${escapeText(
        String(r.created_at || "-")
          .replace("T", " ")
          .slice(0, 19),
      )}</td>
    </tr>`,
        )
        .join("")
    : `<tr><td colspan="6" class="muted-text">Không có bản ghi khớp bộ lọc.</td></tr>`;
  renderPagination("historyPagination", page, totalPages, list.length, (p) => {
    state.historyPage = p;
    renderHistoryTable();
  });
}

async function refreshHistoryClean({ silent = false, notify = false } = {}) {
  if (state.historyLoading) return;
  state.historyLoading = true;
  const refreshBtn = $("refreshHistoryBtn");
  if (refreshBtn && notify) {
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Đang tải...";
  }
  const isAdmin = String(state.user?.role || "").toLowerCase() === "admin";
  try {
    const data = await fetchFirstOk(
      isAdmin ? ["/scans?limit=200"] : ["/scans/me?limit=200"],
    );
    state.historyItems = Array.isArray(data)
      ? data
      : data.items || data.scans || [];
    $("historyStatsText").textContent =
      `Tổng bản ghi đang lưu: ${data.count ?? state.historyItems.length}`;
    renderHistoryTable();
    if (notify) showToast("Đã đặt lại bộ lọc và làm mới lịch sử.");
  } catch (err) {
    const msg = formatError(err);
    if (!silent) $("historyStatsText").textContent = `Lỗi tải lịch sử: ${msg}`;
    if (notify) showToast(`Lỗi làm mới: ${msg}`, "error");
  } finally {
    state.historyLoading = false;
    if (refreshBtn && notify) {
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Làm mới";
    }
  }
}

async function loadMyFeedbacks() {
  const tbody = $("myFeedbackTbody") || $("myFeedbacksTbody");
  const statusFilter =
    $("myFeedbackStatusFilter")?.value || state.myFeedbackStatus || "all";
  const params = new URLSearchParams();
  if (statusFilter && statusFilter !== "all") {
    params.set("status", statusFilter);
  }
  const query = params.toString() ? `?${params.toString()}` : "";
  try {
    const data = await fetchFirstOk([
      `/feedbacks/me${query}`,
      `/my-feedbacks${query}`,
    ]);
    const items = Array.isArray(data)
      ? data
      : data.items || data.feedbacks || [];
    state.myFeedbacks = items;
    const countEl = $("myFeedbackCountText") || $("myFeedbacksCountText");
    if (countEl) {
      countEl.textContent = `Tổng phản hồi: ${data.count ?? items.length}`;
    }
    if (typeof renderMyFeedbackTable === "function") {
      renderMyFeedbackTable();
    } else if (typeof renderMyFeedbacksTable === "function") {
      renderMyFeedbacksTable();
    } else if (tbody) {
      tbody.innerHTML = items.length
        ? items
            .map((f) => {
              const scanCell = f.raw_url
                ? `#${f.scan_id ?? "-"} · ${f.raw_url}`
                : `#${f.scan_id ?? "-"}`;
              const currentLabel =
                f.current_verdict ?? f.verdict ?? f.current_label ?? "-";
              const statusText = f.review_status ?? f.status ?? "-";
              const timeText = f.created_at
                ? String(f.created_at).replace("T", " ").slice(0, 19)
                : "-";
              return `
                <tr>
                  <td>#${escapeText(f.id)}</td>
                  <td>${escapeText(scanCell)}</td>
                  <td>${escapeText(f.reported_label || f.label || "-")}</td>
                  <td>${escapeText(currentLabel)}</td>
                  <td>${escapeText(f.comment || "-")}</td>
                  <td>${escapeText(statusText)}</td>
                  <td>${escapeText(timeText)}</td>
                </tr>
              `;
            })
            .join("")
        : `<tr><td colspan="7" class="muted-text">Chưa có phản hồi nào.</td></tr>`;
    }
  } catch (err) {
    const msg = formatError(err);
    if (tbody) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted-text">Lỗi tải phản hồi: ${escapeText(msg)}</td></tr>`;
    }
    showToast(`Không tải được phản hồi: ${msg}`, "error");
  }
}

async function resetMyFeedbacksAndReload() {
  state.myFeedbackStatus = "all";
  state.myFeedbackPage = 1;
  if ($("myFeedbackStatusFilter")) {
    $("myFeedbackStatusFilter").value = "all";
  }
  await loadMyFeedbacks();
  showToast("Đã đặt lại bộ lọc phản hồi.");
}

function downloadReport(format = "json") {
  const rows = state.historyItems;
  if (!rows.length)
    return showToast("Không có dữ liệu lịch sử để xuất báo cáo.", "error");
  const content =
    format === "csv"
      ? "\uFEFF" +
        [
          "id,url,domain,verdict,risk_level,risk_prob,created_at",
          ...rows.map((r) =>
            [
              r.id,
              r.raw_url || r.url || "",
              r.domain || "",
              r.verdict || "",
              r.risk_level || "",
              r.risk_prob ?? "",
              r.created_at || "",
            ]
              .map((v) => `"${String(v).replaceAll('"', '""')}"`)
              .join(","),
          ),
        ].join("\n")
      : JSON.stringify(
          { exported_at: new Date().toISOString(), records: rows },
          null,
          2,
        );
  const blob = new Blob([content], {
    type:
      format === "csv"
        ? "text/csv;charset=utf-8"
        : "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `phishing-report-${new Date().toISOString().slice(0, 10)}.${format}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderBatchInspection(res, batchId) {
  const box = $("batchDetailBox");
  const summary = $("batchSummaryBox");
  const wrap = $("batchTableWrap");
  const tbody = $("batchDetailTbody");

  const items = Array.isArray(res)
    ? res
    : res?.items || res?.scans || res?.results || [];

  const phishingCount = items.filter((i) =>
    String(i.verdict || i.label || "")
      .toLowerCase()
      .includes("phish"),
  ).length;
  const safeCount = items.filter((i) =>
    String(i.verdict || i.label || "")
      .toLowerCase()
      .includes("safe"),
  ).length;

  if (summary) {
    summary.innerHTML = `
      <div class="profile-item"><strong>Batch ID</strong><div>#${escapeText(batchId)}</div></div>
      <div class="profile-item"><strong>Tổng URL</strong><div>${items.length}</div></div>
      <div class="profile-item"><strong>Rủi ro</strong><div>${phishingCount}</div></div>
      <div class="profile-item"><strong>An toàn</strong><div>${safeCount}</div></div>
    `;
    summary.classList.remove("hidden");
  }

  if (tbody && wrap) {
    tbody.innerHTML = items.length
      ? items
          .map((item, idx) => {
            const prob = item.risk_prob ?? item.rf_prob;
            return `
              <tr>
                <td>${idx + 1}</td>
                <td>${escapeText(item.raw_url || item.url || "-")}</td>
                <td>${escapeText(item.verdict || item.label || "-")}</td>
                <td>${escapeText(RISK_VI[String(item.risk_level || "").toLowerCase()] || item.risk_level || "-")}</td>
                <td>${prob != null ? Number(prob).toFixed(4) : "-"}</td>
              </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="muted-text">Lô #${escapeText(batchId)} không có bản ghi chi tiết.</td></tr>`;
    wrap.classList.remove("hidden");
  }

  if (box) {
    box.textContent = JSON.stringify(res, null, 2);
    box.classList.remove("hidden");
  }
}

function setAuthMode(mode) {
  const isLogin = mode === "login";
  $("loginForm").classList.toggle("hidden", !isLogin);
  $("registerForm").classList.toggle("hidden", isLogin);
  $("switchLoginBtn").classList.toggle("active", isLogin);
  $("switchRegisterBtn").classList.toggle("active", !isLogin);
  $("authMessage").textContent = "";
  setApiStatus(isLogin ? "POST /auth/login" : "POST /auth/register");
}

// Điều hướng
$("navScanBtn").addEventListener("click", () => showView("scanView"));
document
  .querySelectorAll(".tab-btn[data-view]")
  .forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
document
  .querySelectorAll("[data-admin-tab]")
  .forEach((btn) =>
    btn.addEventListener("click", () => showAdminTab(btn.dataset.adminTab)),
  );

// Lịch sử quét
$("refreshHistoryBtn")?.addEventListener(
  "click",
  resetHistoryFiltersAndRefresh,
);
$("historySearchInput")?.addEventListener("input", (e) => {
  state.historySearch = e.target.value;
  state.historyPage = 1;
  renderHistoryTable();
});
$("historyLabelFilter")?.addEventListener("change", (e) => {
  state.historyLabel = e.target.value;
  state.historyPage = 1;
  renderHistoryTable();
});
$("historySortSelect")?.addEventListener("change", (e) => {
  state.historySort = e.target.value;
  state.historyPage = 1;
  renderHistoryTable();
});

// Phản hồi của tôi
$("refreshMyFeedbacksBtn")?.addEventListener(
  "click",
  resetMyFeedbacksAndReload,
);
$("myFeedbackStatusFilter")?.addEventListener("change", loadMyFeedbacks);

// Quản trị
$("refreshAdminBtn")?.addEventListener("click", async () => {
  if (typeof loadAdminData === "function") await loadAdminData();
  showToast("Đã tải lại dữ liệu quản trị.");
});
$("feedbackStatusFilter")?.addEventListener("change", renderFeedbackTable);
$("exportReportCsvBtn")?.addEventListener("click", () => downloadReport("csv"));
$("exportReportJsonBtn")?.addEventListener("click", () =>
  downloadReport("json"),
);

// Xem lô (Admin)
$("inspectBatchBtn")?.addEventListener("click", async () => {
  const id = Number($("batchIdInput").value);
  const box = $("batchDetailBox");
  const btn = $("inspectBatchBtn");
  if (!id || id < 1) {
    return showToast("Vui lòng nhập Batch ID hợp lệ (>= 1).", "error");
  }
  btn.disabled = true;
  btn.textContent = "Đang tải...";
  $("batchSummaryBox")?.classList.add("hidden");
  $("batchTableWrap")?.classList.add("hidden");
  try {
    const res = await apiFetch(`/scans/batches/${id}`);
    renderBatchInspection(res, id);
  } catch (err) {
    const msg = formatError(err);
    if (box) {
      box.textContent = `Lỗi tải lô #${id}: ${msg}`;
      box.classList.remove("hidden");
    }
    showToast(`Không xem được lô #${id}: ${msg}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Xem lô";
  }
});

// Modal Đăng nhập / Đăng ký / Phản hồi
$("openAuthBtn").addEventListener("click", () => {
  setAuthMode("login");
  $("authModal").showModal();
});
$("openFeedbackBtn").addEventListener("click", () => {
  $("fbUrl").value = $("scannedUrlText")?.textContent?.trim() || "";
  $("feedbackMessage").textContent = "";
  $("feedbackModal").showModal();
});
$("openSettingsBtn").addEventListener("click", () => showView("settingsView"));
document.querySelectorAll("[data-close]").forEach((btn) =>
  btn.addEventListener("click", () => {
    $(btn.dataset.close).close();
    syncApiStatusForView();
  }),
);
$("switchLoginBtn").addEventListener("click", () => setAuthMode("login"));
$("switchRegisterBtn").addEventListener("click", () => setAuthMode("register"));

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("authMessage").textContent = "Đang đăng nhập...";
  try {
    const data = await apiFetch("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email: $("loginEmail").value.trim(),
        password: $("loginPassword").value,
      }),
    });
    state.token = data.access_token || data.token || "";
    localStorage.setItem(STORAGE_KEYS.token, state.token);
    await hydrateSession(data.user || null);
    $("authModal").close();
    showToast("Đăng nhập thành công.");
    showView(
      String(state.user?.role || "").toLowerCase() === "admin"
        ? "adminView"
        : "scanView",
    );
  } catch (err) {
    $("authMessage").textContent = formatError(err);
  }
});

$("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fullName = $("regName").value.trim();
  const email = $("regEmail").value.trim();
  const password = $("regPassword").value;
  if (!fullName || !email || password.length < 6) {
    $("authMessage").textContent =
      "Vui lòng nhập đủ Họ tên, Email và mật khẩu (>= 6 ký tự).";
    return;
  }
  const btn = $("registerForm").querySelector('button[type="submit"]');
  btn.disabled = true;
  btn.textContent = "Đang tạo...";
  $("authMessage").textContent = "";
  try {
    await apiFetch("/auth/register", {
      method: "POST",
      body: JSON.stringify({ full_name: fullName, email, password }),
    });
    $("registerForm").reset();
    setAuthMode("login");
    $("loginEmail").value = email;
    $("authMessage").textContent = "Đăng ký thành công! Vui lòng đăng nhập.";
    showToast("Tạo tài khoản thành công.");
  } catch (err) {
    $("authMessage").textContent = formatError(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Tạo tài khoản";
  }
});

$("logoutBtn").addEventListener("click", () => {
  state.token = "";
  state.user = null;
  localStorage.removeItem(STORAGE_KEYS.token);
  syncRoleUI();
  showView("scanView");
});

const toggleTheme = () => applyTheme(state.theme === "dark" ? "light" : "dark");
$("themeNavToggleBtn")?.addEventListener("click", toggleTheme);

// Gửi phản hồi
$("feedbackForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const urlVal = $("fbUrl").value.trim();
  const msgEl = $("feedbackMessage");
  const btn = $("feedbackForm").querySelector('button[type="submit"]');

  let scanId = state.lastScanId;
  if (!scanId && urlVal && Array.isArray(state.historyItems)) {
    const matched = state.historyItems.find(
      (r) => String(r.raw_url || r.url || "").trim() === urlVal,
    );
    if (matched) scanId = matched.id;
  }
  if (!scanId) {
    const errText =
      "Chưa xác định được Scan ID. Hãy quét URL này trước khi gửi phản hồi.";
    msgEl.textContent = errText;
    showToast(errText, "error");
    return;
  }

  btn.disabled = true;
  btn.textContent = "Đang gửi...";
  msgEl.textContent = "";
  try {
    await apiFetch("/feedbacks", {
      method: "POST",
      body: JSON.stringify({
        scan_id: Number(scanId),
        reported_label: $("fbLabel").value,
        comment: $("fbNote").value.trim() || null,
      }),
    });
    $("fbNote").value = "";
    $("feedbackModal")?.close();
    showToast(`Đã gửi phản hồi cho Scan #${scanId}.`);
    if (
      state.currentView === "adminView" &&
      typeof loadAdminData === "function"
    ) {
      loadAdminData();
    }
    if (state.currentView === "feedbackHistoryView") loadMyFeedbacks();
  } catch (err) {
    const errText = formatError(err);
    msgEl.textContent = errText;
    showToast(`Gửi phản hồi thất bại: ${errText}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Gửi phản hồi";
  }
});

// Quét lô bằng file
$("batchForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("batchFileInput").files?.[0];
  const box = $("batchResultBox");
  const loadingBox = $("batchLoadingBox");
  const loadingText = $("batchLoadingText");
  const btn = $("batchSubmitBtn");
  if (!file) return showToast("Vui lòng chọn file .txt hoặc .csv.", "error");

  const startedAt = Date.now();
  btn.disabled = true;
  btn.textContent = "Đang quét lô...";
  box?.classList.add("hidden");
  loadingBox?.classList.remove("hidden");
  if (loadingText) loadingText.textContent = `Đang đọc ${file.name} (0s)...`;

  const timer = setInterval(() => {
    const sec = Math.floor((Date.now() - startedAt) / 1000);
    if (loadingText) {
      loadingText.textContent = `Đang gửi và quét lô ${file.name} (${sec}s)...`;
    }
  }, 500);

  try {
    const urls = parseUrlsFromText(await file.text());
    if (!urls.length) {
      showToast("File không có URL hợp lệ.", "error");
      return;
    }
    if (urls.length > MAX_BATCH_URLS) {
      showToast(
        `Vượt giới hạn ${MAX_BATCH_URLS} URL/lô (hiện có ${urls.length}).`,
        "error",
      );
      return;
    }
    const res = await apiFetch("/scans/batch", {
      method: "POST",
      body: JSON.stringify({ urls }),
    });
    if (box) {
      box.textContent = JSON.stringify(res, null, 2);
      box.classList.remove("hidden");
    }
    showToast(`Đã quét lô thành công (${urls.length} URL).`);
  } catch (err) {
    const msg = formatError(err);
    if (box) {
      box.textContent = `Lỗi quét lô: ${msg}`;
      box.classList.remove("hidden");
    }
    showToast(`Lỗi quét lô: ${msg}`, "error");
  } finally {
    clearInterval(timer);
    loadingBox?.classList.add("hidden");
    btn.disabled = false;
    btn.textContent = "Tải lên và quét lô";
  }
});

// Quét URL đơn
$("scanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("urlInput").value.trim();
  if (!url) return;
  const btn = $("submitBtn");
  btn.disabled = true;
  btn.textContent = "Đang quét...";
  try {
    const parsed = await apiFetch(SCAN_ENDPOINT, {
      method: "POST",
      body: JSON.stringify({ url }),
    });
    renderResult(parsed);
  } catch (err) {
    renderResult({
      verdict: "ERROR",
      explanation_json: { recommendation: formatError(err) },
    });
  } finally {
    btn.disabled = false;
    btn.textContent = "Kiểm tra";
  }
});

document.querySelectorAll(".chip[data-url]").forEach((el) =>
  el.addEventListener("click", () => {
    $("urlInput").value = el.dataset.url;
    $("scanForm").requestSubmit();
  }),
);

(async function init() {
  applyTheme(state.theme);
  try {
    await apiFetch("/openapi.json");
    syncApiStatusForView(state.currentView);
  } catch {
    setApiStatus("API offline");
  }
  await hydrateSession();
  if (state.currentView && typeof showView === "function") {
    showView(state.currentView);
  }
})();
