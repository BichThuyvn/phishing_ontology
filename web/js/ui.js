function escapeText(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatError(errOrData, fallbackStatus = "") {
  const raw =
    errOrData?.detail ?? errOrData?.message ?? errOrData ?? fallbackStatus;
  if (typeof raw === "string") return raw;
  if (Array.isArray(raw))
    return raw
      .map((item) => item?.msg || item?.message || JSON.stringify(item))
      .join("; ");
  if (raw && typeof raw === "object")
    return raw.msg || raw.message || JSON.stringify(raw);
  return String(raw || "Lỗi không xác định");
}

function explainIndicatorVi(name) {
  const key = String(name || "").trim();
  return INDICATOR_VI[key] || "Dấu hiệu rủi ro được suy luận từ Ontology";
}

function showToast(message, type = "success", duration = 2400) {
  const container = $("toastContainer");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast ${type === "error" ? "error" : ""}`;
  toast.textContent = message;
  container.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add("show"));
  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => toast.remove(), 220);
  }, duration);
}

function setApiStatus(label) {
  const el = $("apiStatus");
  if (!el) return;
  el.textContent = label;
  el.title = `Endpoint đang dùng: ${label}`;
}

function syncApiStatusForView(viewId = state.currentView) {
  if (viewId === "adminView") {
    setApiStatus(
      ADMIN_TAB_API_LABELS[state.adminTab] || "GET /admin/dashboard",
    );
    return;
  }
  const mapped = VIEW_API_LABELS[viewId];
  const label = typeof mapped === "function" ? mapped() : mapped;
  if (label) setApiStatus(label);
}

function applyTheme(theme) {
  state.theme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", state.theme);
  localStorage.setItem(STORAGE_KEYS.theme, state.theme);
  const label = `Chế độ: ${state.theme === "light" ? "Sáng" : "Tối"}`;
  if ($("themeToggleBtn")) $("themeToggleBtn").textContent = label;
  if ($("themeNavToggleBtn")) $("themeNavToggleBtn").textContent = label;
}

function paginate(items, page, pageSize) {
  const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = (safePage - 1) * pageSize;
  return {
    page: safePage,
    totalPages,
    slice: items.slice(start, start + pageSize),
  };
}

function renderPagination(containerId, page, totalPages, totalItems, onPage) {
  const el = $(containerId);
  if (!el) return;
  if (!totalItems) {
    el.innerHTML = "";
    return;
  }
  el.innerHTML = `
    <span class="pagination-info">Trang ${page}/${totalPages} (${totalItems} bản ghi)</span>
    <button type="button" class="btn-mini" ${page <= 1 ? "disabled" : ""} data-p="${page - 1}">Trước</button>
    <button type="button" class="btn-mini" ${page >= totalPages ? "disabled" : ""} data-p="${page + 1}">Sau</button>
  `;
  el.querySelectorAll("button[data-p]").forEach((btn) =>
    btn.addEventListener("click", () => onPage(Number(btn.dataset.p))),
  );
}

function renderDebugJson(payload) {
  const slot = $("debugJsonSlot");
  if (!slot) return;
  if (!RELEASE_DEBUG_JSON || !SHOW_DEBUG_JSON) {
    slot.innerHTML = "";
    return;
  }
  slot.innerHTML = `<details class="debug-box"><summary>JSON phản hồi</summary><pre id="rawJson"></pre></details>`;
  const pre = $("rawJson");
  if (pre) pre.textContent = JSON.stringify(payload, null, 2);
}

function formatShaclSummary(raw) {
  if (raw == null) return "Đã kiểm tra qua API";
  if (typeof raw === "string") {
    const s = raw.trim().toLowerCase();
    if (!s) return "Đã kiểm tra qua API";
    if (s === "valid" || s === "conform" || s === "conforms") {
      return "Hợp lệ (0 vi phạm ràng buộc)";
    }
    if (s === "invalid" || s === "non_conform" || s === "error") {
      return s === "error"
        ? "Lỗi kiểm tra SHACL"
        : "Không hợp lệ (có vi phạm ràng buộc)";
    }
    return raw.trim();
  }
  if (typeof raw === "boolean") {
    return raw ? "Hợp lệ (không vi phạm ràng buộc)" : "Có vi phạm ràng buộc";
  }
  if (typeof raw === "object") {
    const violationsCount =
      typeof raw.violations_count === "number"
        ? raw.violations_count
        : Array.isArray(raw.violations)
          ? raw.violations.length
          : null;

    const statusLower = String(raw.status || "")
      .trim()
      .toLowerCase();
    if (statusLower === "error") {
      return raw.error
        ? `Lỗi kiểm tra SHACL (${raw.error})`
        : "Lỗi kiểm tra SHACL";
    }

    const conforms =
      typeof raw.conforms === "boolean"
        ? raw.conforms
        : typeof raw.valid === "boolean"
          ? raw.valid
          : statusLower === "valid"
            ? true
            : statusLower === "invalid"
              ? false
              : null;

    if (conforms === true) {
      return violationsCount != null
        ? `Hợp lệ (${violationsCount} vi phạm ràng buộc)`
        : "Hợp lệ (không vi phạm ràng buộc)";
    }
    if (conforms === false) {
      return violationsCount != null
        ? `Không hợp lệ (${violationsCount} vi phạm ràng buộc)`
        : "Không hợp lệ (có vi phạm ràng buộc)";
    }

    if (raw.message || raw.summary) {
      const base = String(raw.message || raw.summary);
      return violationsCount != null
        ? `${base} (${violationsCount} vi phạm)`
        : base;
    }
    if (violationsCount != null) {
      return violationsCount === 0
        ? "Hợp lệ (0 vi phạm ràng buộc)"
        : `${violationsCount} vi phạm ràng buộc`;
    }
    return "Đã kiểm tra (dữ liệu cấu trúc)";
  }
  return String(raw);
}

function extractTriggeredEvidenceMap(evidence) {
  const map = new Map();
  if (!Array.isArray(evidence)) return map;

  for (const item of evidence) {
    if (!item) continue;
    if (typeof item === "string") {
      map.set(item.trim(), "Phát hiện vi phạm");
      continue;
    }
    const code = String(
      item.indicator || item.name || item.code || item.rule || "",
    ).trim();
    if (!code) continue;

    const flag = item.triggered ?? item.violated ?? item.active;
    if (flag === false) continue;

    const detail =
      item.reason ||
      item.detail ||
      item.message ||
      (item.value != null ? `Giá trị: ${item.value}` : "Phát hiện vi phạm");
    map.set(code, String(detail));
  }
  return map;
}

function renderExplanationDetails(scan, exp, payload = {}) {
  const reasons = Array.isArray(exp.reasons) ? exp.reasons : [];
  const evidence = Array.isArray(exp.evidence) ? exp.evidence : [];
  const source = exp.decision_source || "ml_ontology_hybrid";
  const scanId = scan.id ?? "-";
  const domain = scan.domain || "-";
  const rawUrl =
    scan.raw_url ||
    exp.raw_url ||
    scan.normalized_url ||
    $("urlInput")?.value?.trim() ||
    "-";

  $("scannedUrlText").textContent = rawUrl;
  $("metaRow").innerHTML = `
    <span class="meta-item"><strong>Scan</strong> #${escapeText(scanId)}</span>
    <span class="meta-item"><strong>Domain</strong> ${escapeText(domain)}</span>
    <span class="meta-item"><strong>Nguồn</strong> ${escapeText(source)}</span>
  `;

  const reasonsEl = $("reasonsList");
  reasonsEl.innerHTML = reasons
    .map((r) => `<li>${escapeText(r)}</li>`)
    .join("");
  reasonsEl.classList.toggle("hidden", reasons.length === 0);

  const triggeredMap = extractTriggeredEvidenceMap(evidence);

  const evEl = $("evidenceBox");
  evEl.innerHTML = evidence
    .map((item) => {
      const code = String(item?.indicator || item?.name || item || "").trim();
      const vi = explainIndicatorVi(code);
      return `<span class="ev-tag" title="${escapeText(vi)}">${escapeText(code)} · ${escapeText(vi)}</span>`;
    })
    .join("");
  evEl.classList.toggle("hidden", evidence.length === 0);

  const recText = exp.recommendation || scan.detail || scan.explanation || "";
  const recEl = $("recommendationText");
  recEl.textContent = exp.recommendation
    ? `Khuyến nghị: ${exp.recommendation}`
    : recText;
  recEl.classList.toggle("hidden", !recText);

  const detailSlot = $("explainDetailsSlot");
  if (!detailSlot) return;

  const rfProb = Number(scan.risk_prob ?? payload.rf_prob);
  const lrProb = Number(exp.lr_baseline ?? exp.lr_prob);
  const hasBoth = !Number.isNaN(rfProb) && !Number.isNaN(lrProb);
  const diff = rfProb - lrProb;
  const diffText = hasBoth
    ? `Chênh lệch RF - LR: ${diff >= 0 ? "+" : ""}${diff.toFixed(4)}`
    : "Không có đối chiếu LR";
  const thresholdText = Number(scan.threshold_used ?? 0.45).toFixed(2);
  const shaclRaw = exp.shacl_validation ?? exp.shacl_status ?? exp.shacl;
  const shaclText = formatShaclSummary(shaclRaw);

  const catalog =
    typeof ONTOLOGY_RULES_CATALOG !== "undefined" &&
    Array.isArray(ONTOLOGY_RULES_CATALOG)
      ? ONTOLOGY_RULES_CATALOG
      : Object.entries(INDICATOR_VI || {}).map(([code, vi]) => ({
          code,
          vi,
          threshold: "-",
        }));

  const indicatorRows = catalog
    .map((rule, idx) => {
      const isViolated = triggeredMap.has(rule.code);
      const statusText = isViolated ? "Vi phạm" : "Không vi phạm";
      const statusCls = isViolated ? "is-violated" : "is-clean";
      const note = isViolated
        ? triggeredMap.get(rule.code)
        : rule.threshold && rule.threshold !== "-"
          ? `Ngưỡng: ${rule.threshold}`
          : "Không có dấu hiệu";
      return `
        <tr>
          <td>${idx + 1}</td>
          <td><strong>${escapeText(rule.vi || explainIndicatorVi(rule.code))}</strong><div class="muted-code">${escapeText(rule.code)}</div></td>
          <td><span class="ind-status ${statusCls}">${escapeText(statusText)}</span></td>
          <td>${escapeText(note)}</td>
        </tr>
      `;
    })
    .join("");

  const violatedCount = catalog.filter((r) => triggeredMap.has(r.code)).length;

  detailSlot.innerHTML = `
    <details class="explain-details" open>
      <summary>Chi tiết đối chiếu mô hình &amp; Ontology (${violatedCount}/${catalog.length || 8} dấu hiệu vi phạm)</summary>
      <div class="explain-grid">
        <div><strong>Nguồn phán quyết:</strong> ${escapeText(source)}</div>
        <div><strong>${escapeText(diffText)}</strong></div>
        <div><strong>Ngưỡng RF:</strong> ${escapeText(thresholdText)}</div>
        <div><strong>Kiểm tra SHACL:</strong> ${escapeText(shaclText)}</div>
      </div>
      <div class="table-wrap explain-table-wrap">
        <table class="explain-indicators-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Dấu hiệu Ontology</th>
              <th>Trạng thái</th>
              <th>Chi tiết</th>
            </tr>
          </thead>
          <tbody>${indicatorRows}</tbody>
        </table>
      </div>
    </details>
  `;
}

function renderResult(payload) {
  const scan = payload.scan || payload;
  const exp = scan.explanation_json || {};
  state.lastScanId = scan.id ?? payload.scan_id ?? null;

  const rawLabel = String(
    scan.verdict ?? payload.verdict ?? payload.label ?? "",
  ).toUpperCase();
  let cls = "warn",
    text = rawLabel || "UNKNOWN";
  if (rawLabel.includes("SAFE") || rawLabel === "1") {
    cls = "safe";
    text = "AN TOÀN";
  } else if (
    rawLabel.includes("PHISH") ||
    rawLabel === "0" ||
    rawLabel === "ERROR"
  ) {
    cls = "bad";
    text = rawLabel === "ERROR" ? "LỖI" : "RỦI RO";
  }

  const badge = $("verdictBadge");
  if (badge) {
    badge.className = `badge ${cls}`;
    badge.textContent = text;
  }

  const prob = Number(scan.risk_prob ?? payload.rf_prob ?? NaN);
  const threshold = Number(scan.threshold_used ?? 0.45);
  const lrProb = exp.lr_baseline ?? exp.lr_prob ?? null;
  const chips = [];
  if (!Number.isNaN(prob)) {
    chips.push(
      `<span class="metric-chip">RF p_phish: ${prob.toFixed(4)} (th=${threshold.toFixed(2)})</span>`,
    );
  }
  if (scan.risk_level) {
    chips.push(
      `<span class="metric-chip">Mức rủi ro: ${escapeText(RISK_VI[String(scan.risk_level).toLowerCase()] || scan.risk_level)}</span>`,
    );
  }
  if (lrProb !== null && lrProb !== undefined) {
    chips.push(
      `<span class="metric-chip">LR baseline: ${Number(lrProb).toFixed(4)}</span>`,
    );
  }
  const metricsRow = $("metricsRow");
  if (metricsRow) metricsRow.innerHTML = chips.join("");

  renderExplanationDetails(scan, exp, payload);
  renderDebugJson(payload);
  $("resultCard")?.classList.remove("hidden");
}

// Ví dụ bổ sung cuối renderExplanationDetails() trong web/js/ui.js
// const slot = $("debugJsonSlot");
// if (slot && !RELEASE_DEBUG_JSON) {
//   const rfProb = Number(scan.risk_prob ?? payload.rf_prob);
//   const lrProb = Number(exp.lr_baseline ?? exp.lr_prob);
//   const diffText =
//     !Number.isNaN(rfProb) && !Number.isNaN(lrProb)
//       ? `Chênh lệch RF - LR: ${rfProb - lrProb >= 0 ? "+" : ""}${(rfProb - lrProb).toFixed(4)}`
//       : "Không có đối chiếu LR";

//   slot.innerHTML = `
//     <details class="explain-details">
//       <summary>Chi tiết đối chiếu mô hình &amp; Ontology (${evidence.length}/8 dấu hiệu)</summary>
//       <div class="explain-grid">
//         <div><strong>Nguồn phán quyết:</strong> ${escapeText(source)}</div>
//         <div><strong>${escapeText(diffText)}</strong></div>
//         <div><strong>Ngưỡng RF:</strong> ${escapeText(Number(scan.threshold_used ?? 0.45).toFixed(2))}</div>
//       </div>
//     </details>
//   `;
// }
