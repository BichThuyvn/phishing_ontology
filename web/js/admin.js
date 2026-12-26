function showAdminTab(tabId) {
  const resolvedId = ADMIN_TAB_API_LABELS[tabId] ? tabId : "adminFeedbackTab";
  state.adminTab = resolvedId;
  document.querySelectorAll(".admin-panel").forEach((el) => el.classList.toggle("hidden", el.id !== resolvedId));
  document.querySelectorAll("[data-admin-tab]").forEach((btn) => btn.classList.toggle("active", btn.dataset.adminTab === resolvedId));
  if (state.currentView === "adminView") setApiStatus(ADMIN_TAB_API_LABELS[resolvedId]);
  if (resolvedId === "adminStatsTab" || resolvedId === "adminModelsTab") renderAdminStatsAndMeta();
}

function renderFeedbackTable() {
  const filter = $("feedbackStatusFilter")?.value || "all";
  const rows = filter === "all" ? state.feedbacks : state.feedbacks.filter((fb) => String(fb.review_status || fb.status || "pending").toLowerCase() === filter);
  $("feedbackTbody").innerHTML = rows.map((fb) => {
    const id = fb.id;
    const status = String(fb.review_status || fb.status || "pending").toLowerCase();
    const targetRef = fb.raw_url || fb.url || (fb.scan_id ? `Scan #${fb.scan_id}` : "-");
    const content = fb.comment || fb.note || "-";
    return `
      <tr>
        <td>#${escapeText(id)}</td>
        <td>${escapeText(targetRef)}</td>
        <td>${escapeText(content)}</td>
        <td>${escapeText(status)}</td>
        <td class="actions-cell">
          <button type="button" class="btn-mini btn-approve ${status === "accepted" ? "is-selected" : "is-dimmed"}" onclick="reviewFeedback(${id}, 'accepted')">Chấp nhận</button>
          <button type="button" class="btn-mini btn-review ${status === "reviewed" ? "is-selected" : "is-dimmed"}" onclick="reviewFeedback(${id}, 'reviewed')">Đã xem</button>
          <button type="button" class="btn-mini btn-reject ${status === "rejected" ? "is-selected" : "is-dimmed"}" onclick="reviewFeedback(${id}, 'rejected')">Từ chối</button>
        </td>
      </tr>
    `;
  }).join("");
}

function renderUsersTable() {
  const { page, totalPages, slice } = paginate(state.usersItems, state.usersPage, state.usersPageSize);
  state.usersPage = page;
  $("usersTbody").innerHTML = slice.map((u) => {
    const isAdmin = String(u.role || "").toLowerCase() === "admin";
    const isLocked = u.is_active === false;
    const roleBtn = isAdmin
      ? `<button type="button" class="btn-mini btn-review is-selected" onclick="demoteUser(${u.id})">Hạ user</button>`
      : `<button type="button" class="btn-mini btn-promote is-selected" onclick="promoteUser(${u.id})">Lên admin</button>`;
    const lockBtn = `<button type="button" class="btn-mini btn-review ${isLocked ? "is-selected" : "is-dimmed"}" onclick="toggleLockUser(${u.id}, ${isLocked})">${isLocked ? "Mở khóa" : "Khóa"}</button>`;
    const delBtn = `<button type="button" class="btn-mini btn-reject is-dimmed" onclick="deleteUser(${u.id})">Xóa</button>`;
    return `<tr><td>#${escapeText(u.id)}</td><td>${escapeText(u.email)}</td><td>${escapeText(u.role)}</td><td>${isLocked ? "Đã khóa" : "Hoạt động"}</td><td class="actions-cell">${roleBtn}${lockBtn}${delBtn}</td></tr>`;
  }).join("");
  renderPagination("usersPagination", page, totalPages, state.usersItems.length, (p) => { state.usersPage = p; renderUsersTable(); });
}

function renderOntologyCatalogIntoMetaBox(metaBox) {
  if (!metaBox || metaBox.querySelector(".ontology-catalog-wrap")) return;
  const rowsHtml = ONTOLOGY_RULES_CATALOG.map(
    (r) => `<tr><td><code>${escapeText(r.code)}</code></td><td>${escapeText(r.vi)}</td><td><code>${escapeText(r.threshold)}</code></td><td>${escapeText(r.override)}</td></tr>`
  ).join("");
  const wrap = document.createElement("div");
  wrap.className = "ontology-catalog-wrap";
  wrap.innerHTML = `
    <div class="sub-label">Danh mục 8 dấu hiệu Ontology tĩnh &amp; quy tắc ghi đè phán quyết</div>
    <div class="table-wrap">
      <table class="data-table ontology-table">
        <thead><tr><th>Indicator</th><th>Ý nghĩa (Tiếng Việt)</th><th>Ngưỡng kích hoạt</th><th>Tác động phán quyết</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
    <p class="muted-text">Ghi chú: Số đếm ở tab <strong>Thống kê &amp; Xuất</strong> là <em>số lượt kích hoạt dấu hiệu</em>, không phải số URL duy nhất.</p>
  `;
  metaBox.appendChild(wrap);
}

async function renderAdminStatsAndMeta() {
  const statsBox = $("adminStatsSummary");
  let stats = null;
  try { stats = await apiFetch("/admin/stats?limit=20"); } catch {
    try { stats = await apiFetch("/admin/stats"); } catch { stats = null; }
  }

  if (statsBox) {
    const items = Array.isArray(state.historyItems) ? state.historyItems : [];
    const total = Number(stats?.total ?? items.length ?? 0);
    const phishing = Number(stats?.phishing ?? 0);
    const safe = Number(stats?.safe ?? 0);
    const ratio = total ? ((phishing / total) * 100).toFixed(1) : "0.0";

    const countMap = new Map();
    if (Array.isArray(stats?.top_indicators)) {
      for (const item of stats.top_indicators) {
        const code = item?.name || item?.indicator || item?.code || "";
        if (code) countMap.set(String(code).trim(), Number(item?.count ?? 0));
      }
    }

    const extra = [...countMap.keys()].filter((k) => !ALL_8_INDICATOR_CODES.includes(k));
    const ordered = [...ALL_8_INDICATOR_CODES, ...extra]
      .map((code) => [code, countMap.get(code) ?? 0])
      .sort((a, b) => b[1] - a[1]);

    const listHtml = ordered.map(
      ([code, cnt]) => `<li><strong>${escapeText(code)}</strong>: <strong>${cnt}</strong> <span class="muted-text">— ${escapeText(explainIndicatorVi(code))}</span></li>`
    ).join("");

    statsBox.innerHTML = `
      <div class="stats-cards">
        <div class="profile-item"><strong>Tổng quét</strong><div>${total}</div></div>
        <div class="profile-item"><strong>Cảnh báo lừa đảo</strong><div>${phishing} (${ratio}%)</div></div>
        <div class="profile-item"><strong>An toàn</strong><div>${safe}</div></div>
      </div>
      <div class="sub-label">Tất cả 8 dấu hiệu Ontology (tính theo lượt kích hoạt)</div>
      <ul class="mapping-list">${listHtml}</ul>
    `;
  }

  const metaBox = $("adminModelMetaBox");
  if (metaBox) {
    metaBox.innerHTML = `
      <div class="profile-item"><strong>Mô hình ML</strong><div>Random Forest (th=0.45) &amp; Logistic Regression baseline</div></div>
      <div class="profile-item"><strong>Kho tri thức</strong><div>RDF/OWL Ontology + SHACL validation (truy vấn qua API, không mở SPARQL công khai)</div></div>
      <div class="profile-item"><strong>Chính sách dữ liệu</strong><div>Giới hạn ${MAX_BATCH_URLS} URL/lô, escape XSS, không tạo link bấm trực tiếp cho URL nghi ngờ</div></div>
    `;
    renderOntologyCatalogIntoMetaBox(metaBox);
  }
}

async function loadAdminData() {
  const [dashRes, scansCountRes, fbRes, usersRes] = await Promise.allSettled([
    apiFetch("/admin/dashboard"),
    apiFetch("/scans?limit=200"),
    fetchFirstOk(["/feedbacks", "/admin/feedbacks"]),
    fetchFirstOk(["/admin/users", "/users"]),
  ]);
  const totalScans = dashRes.status === "fulfilled" && dashRes.value?.total_scans != null
    ? dashRes.value.total_scans
    : scansCountRes.status === "fulfilled" ? (scansCountRes.value?.count ?? scansCountRes.value?.total ?? "-") : "-";
  $("adminTotalScansText").textContent = `Tổng số bản ghi đang lưu trong lịch sử: ${totalScans}`;

  if (fbRes.status === "fulfilled") {
    state.feedbacks = Array.isArray(fbRes.value) ? fbRes.value : fbRes.value.items || fbRes.value.feedbacks || [];
    renderFeedbackTable();
  }
  if (usersRes.status === "fulfilled") {
    state.usersItems = Array.isArray(usersRes.value) ? usersRes.value : usersRes.value.items || usersRes.value.users || [];
    state.usersPage = 1;
    renderUsersTable();
  }
}

window.reviewFeedback = async (id, reviewStatus) => {
  await apiFetch(`/feedbacks/${id}/review`, { method: "PATCH", body: JSON.stringify({ review_status: reviewStatus }) });
  showToast(`Đã cập nhật phản hồi #${id} → ${reviewStatus}`);
  await loadAdminData();
};
window.promoteUser = async (id) => {
  await apiFetch(`/admin/users/${id}/role`, { method: "PATCH", body: JSON.stringify({ role: "admin" }) });
  showToast(`Đã nâng tài khoản #${id} lên admin.`);
  await loadAdminData();
};
window.demoteUser = async (id) => {
  if (state.user?.id === id) return showToast("Không thể tự hạ quyền tài khoản đang đăng nhập.", "error");
  if (!confirm("Hạ tài khoản admin này xuống user?")) return;
  await apiFetch(`/admin/users/${id}/role`, { method: "PATCH", body: JSON.stringify({ role: "user" }) });
  showToast(`Đã hạ tài khoản #${id} xuống user.`);
  await loadAdminData();
};
window.toggleLockUser = async (id, unlock) => {
  await apiFetch(`/admin/users/${id}/${unlock ? "unlock" : "lock"}`, { method: "POST" });
  showToast(`Đã ${unlock ? "mở khóa" : "khóa"} tài khoản #${id}.`);
  await loadAdminData();
};
window.deleteUser = async (id) => {
  if (!confirm("Xóa tài khoản người dùng này?")) return;
  await apiFetch(`/admin/users/${id}`, { method: "DELETE" });
  showToast(`Đã xóa tài khoản #${id}.`);
  await loadAdminData();
};
