(() => {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  let currentDays = 7;

  // Apply shared theme & font-size preference from Dashboard Settings
  try {
    const saved = JSON.parse(localStorage.getItem("ogk_dashboard_settings") || "{}");
    const mode = saved.theme || "light";
    const resolved =
      mode === "system"
        ? window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
          ? "dark"
          : "light"
        : mode === "dark"
          ? "dark"
          : "light";
    document.documentElement.setAttribute("data-theme", resolved);
    if (["small", "medium", "large"].includes(saved.fontSize)) {
      document.documentElement.setAttribute("data-font-size", saved.fontSize);
    }
  } catch (_ex) {
    // Ignore storage errors
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  async function api(url, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const headers = { ...(opts.headers || {}) };
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const res = await fetch(url, { credentials: "same-origin", ...opts, headers });
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("Hết phiên xem");
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `Lỗi (${res.status})`);
    return data;
  }

  function renderSvgChart(container, daily) {
    clearEl(container);
    if (!daily || daily.length === 0) {
      container.appendChild(makeEl("div", "muted", "Chưa có dữ liệu sử dụng."));
      return;
    }
    const W = 720;
    const H = 200;
    const padL = 36;
    const padR = 12;
    const padT = 16;
    const padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const maxVal = Math.max(60, ...daily.map((d) => Math.max(d.minutes, d.quota_min)));
    const maxY = Math.ceil(maxVal / 30) * 30;

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("class", "chart-svg");

    const n = daily.length;
    const stepX = plotW / n;
    const barW = Math.max(6, Math.min(28, stepX * 0.56));

    daily.forEach((pt, idx) => {
      const cx = padL + (idx + 0.5) * stepX;
      const h = (pt.minutes / maxY) * plotH;
      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", String(cx - barW / 2));
      rect.setAttribute("y", String(padT + plotH - h));
      rect.setAttribute("width", String(barW));
      rect.setAttribute("height", String(Math.max(2, h)));
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", pt.within_limit ? "#22c55e" : "#ea580c");
      const title = document.createElementNS(svgNS, "title");
      title.textContent = `${pt.date}: ${pt.minutes}/${pt.quota_min} phút`;
      rect.appendChild(title);
      svg.appendChild(rect);

      if (n <= 10 || idx === 0 || idx === n - 1 || idx % 5 === 0) {
        const lbl = document.createElementNS(svgNS, "text");
        lbl.setAttribute("x", String(cx));
        lbl.setAttribute("y", String(H - 8));
        lbl.setAttribute("text-anchor", "middle");
        lbl.setAttribute("font-size", "10");
        lbl.setAttribute("fill", "#64748b");
        lbl.textContent = n <= 10 ? pt.label : pt.date.slice(5);
        svg.appendChild(lbl);
      }
    });

    container.appendChild(svg);
  }

  function renderRankList(container, items, kind) {
    clearEl(container);
    if (!items || items.length === 0) {
      container.appendChild(makeEl("div", "muted", "Chưa có dữ liệu."));
      return;
    }
    items.forEach((it, idx) => {
      const row = makeEl("div", "item-row");
      row.appendChild(makeEl("strong", "", `#${idx + 1} ${it.subject}`));
      row.appendChild(
        makeEl(
          "span",
          "muted",
          kind === "app" ? `${it.minutes} phút` : `${it.queries} lượt`
        )
      );
      container.appendChild(row);
    });
  }

  async function loadAll() {
    const [me, rep, audit] = await Promise.all([
      api("/child/me"),
      api(`/child/report?days=${currentDays}`),
      api("/child/audit?page_size=20"),
    ]);

    document.getElementById("cv-name").textContent = me.nickname || "em";

    const gate = document.getElementById("cv-terms-gate");
    const mainContent = document.getElementById("cv-main-content");
    if (gate && mainContent) {
      const needTerms = rep.terms_accepted === false;
      gate.classList.toggle("hidden", !needTerms);
      mainContent.classList.toggle("hidden", needTerms);
      if (needTerms) setupTermsScroll();
    }

    const prefApps = document.getElementById("cv-pref-apps");
    const prefDomains = document.getElementById("cv-pref-domains");
    if (prefApps) prefApps.checked = rep.share_top_apps !== false;
    if (prefDomains) prefDomains.checked = rep.share_top_domains !== false;

    const propBanner = document.getElementById("cv-proposal-banner");
    if (propBanner) {
      const props = rep.pending_proposals || [];
      if (props.length > 0) {
        const names = props.map((f) => (f === "share_top_apps" ? "ứng dụng dùng nhiều" : "trang web chính"));
        propBanner.textContent = `Ba mẹ đề nghị em mở lại bảng xếp hạng ${names.join(" và ")} để cùng xem báo cáo — em có thể tích chọn lại bên dưới nếu đồng ý.`;
        propBanner.classList.remove("hidden");
      } else {
        propBanner.classList.add("hidden");
      }
    }

    document.getElementById("cv-today").textContent = `${rep.today_min} / ${rep.quota_today_min}p`;
    document.getElementById("cv-streak").textContent = `${rep.streak_days} ngày`;
    document.getElementById("cv-total").textContent = `${rep.period_total_min} phút`;
    document.getElementById("cv-blocked").textContent = String(rep.blocked_total);

    // Companion mascot pose, streak badge & short natural tip
    const heroMascot = document.getElementById("cv-hero-mascot");
    const badgeEl = document.getElementById("cv-streak-badge");
    const tipEl = document.getElementById("cv-companion-tip");
    if (heroMascot && badgeEl && tipEl) {
      const s = Number(rep.streak_days || 0);
      if (s >= 30) {
        badgeEl.textContent = "★ Nhà thám hiểm bền bỉ (30 ngày)";
        badgeEl.classList.remove("hidden");
        heroMascot.src = "/static/img/mascot_celebrate.png";
        tipEl.textContent = `${s} ngày giữ nhịp đều rồi — rất đáng khen!`;
      } else if (s >= 7) {
        badgeEl.textContent = "★ Tuần lễ cân bằng";
        badgeEl.classList.remove("hidden");
        heroMascot.src = "/static/img/mascot_celebrate.png";
        tipEl.textContent = `${s} ngày liên tiếp giữ đúng giờ — tiếp tục nhé!`;
      } else if (s >= 3) {
        badgeEl.textContent = "★ Khởi đầu đẹp";
        badgeEl.classList.remove("hidden");
        heroMascot.src = "/static/img/mascot_cheer.png";
        tipEl.textContent = `Đã được ${s} ngày giữ đúng giờ rồi đó, hay lắm!`;
      } else {
        badgeEl.classList.add("hidden");
        heroMascot.src =
          rep.delta_min < 0 ? "/static/img/mascot_cheer.png" : "/static/img/mascot_happy.png";
        tipEl.textContent =
          rep.delta_min < 0
            ? `Kỳ này em dùng ít hơn kỳ trước ${Math.abs(rep.delta_min)} phút — gọn gàng lắm!`
            : "Hôm nay cứ thoải mái học và nhớ nghỉ mắt đều nhé.";
      }
    }

    const deltaNote = document.getElementById("cv-delta-note");
    if (deltaNote) {
      const sign = rep.delta_min > 0 ? "+" : "";
      const pct = rep.delta_pct !== null && rep.delta_pct !== undefined ? ` (${sign}${rep.delta_pct}%)` : "";
      deltaNote.textContent = `So với ${rep.days} ngày trước: ${sign}${rep.delta_min} phút${pct}.`;
    }

    renderSvgChart(document.getElementById("cv-chart-wrap"), rep.daily);
    if (rep.share_top_apps === false) {
      const c = document.getElementById("cv-top-apps");
      clearEl(c);
      c.appendChild(makeEl("div", "muted", "Em đang chọn ẩn mục này."));
    } else {
      renderRankList(document.getElementById("cv-top-apps"), rep.top_apps, "app");
    }
    if (rep.share_top_domains === false) {
      const c = document.getElementById("cv-top-domains");
      clearEl(c);
      c.appendChild(makeEl("div", "muted", "Em đang chọn ẩn mục này."));
    } else {
      renderRankList(document.getElementById("cv-top-domains"), rep.top_domains, "domain");
    }

    const auditWrap = document.getElementById("cv-audit-list");
    clearEl(auditWrap);
    const items = audit.items || [];
    if (items.length === 0) {
      auditWrap.appendChild(makeEl("div", "muted", "Chưa có thay đổi luật nào."));
    } else {
      items.forEach((entry) => {
        const row = makeEl("div", "item-row");
        const left = makeEl("div");
        const actor = entry.who || "Ba mẹ";
        left.appendChild(makeEl("strong", "", `${entry.summary} (bởi ${actor})`));
        if (entry.details && entry.details.length > 0) {
          left.appendChild(makeEl("div", "muted", entry.details.join(" · ")));
        }
        row.appendChild(left);
        row.appendChild(
          makeEl("span", "muted", new Date(entry.ts).toLocaleString("vi-VN"))
        );
        auditWrap.appendChild(row);
      });
    }
  }

  document.querySelectorAll("[data-cv-days]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      currentDays = Number(btn.dataset.cvDays);
      document.querySelectorAll("[data-cv-days]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      await loadAll();
    });
  });

  let termsWired = false;
  function setupTermsScroll() {
    if (termsWired) return;
    termsWired = true;
    const box = document.getElementById("cv-terms-scroll");
    const cb = document.getElementById("cv-terms-cb");
    const btn = document.getElementById("cv-terms-accept-btn");
    const hint = document.getElementById("cv-terms-hint");
    if (!box || !cb || !btn) return;
    const unlock = () => {
      cb.disabled = false;
      if (hint) {
        hint.textContent = "✓ Em đã đọc đến cuối điều khoản. Tích chọn bên dưới để tiếp tục.";
        hint.style.color = "var(--accent-green)";
      }
    };
    const checkScroll = () => {
      if (box.scrollTop + box.clientHeight >= box.scrollHeight - 8) unlock();
    };
    box.addEventListener("scroll", checkScroll);
    if (box.scrollHeight <= box.clientHeight + 8) unlock();
    cb.addEventListener("change", () => {
      btn.disabled = !cb.checked;
    });
    btn.addEventListener("click", async () => {
      await api("/child/privacy", { method: "PUT", json: { terms_accepted: true } });
      await loadAll();
    });
  }

  ["cv-pref-apps", "cv-pref-domains"].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("change", async () => {
      const share_top_apps = document.getElementById("cv-pref-apps").checked;
      const share_top_domains = document.getElementById("cv-pref-domains").checked;
      await api("/child/privacy", {
        method: "PUT",
        json: { share_top_apps, share_top_domains },
      });
      await loadAll();
    });
  });

  document.getElementById("cv-logout-btn").addEventListener("click", async () => {
    await api("/auth/logout", { method: "POST" });
    window.location.href = "/login";
  });

  loadAll().catch(() => {});
})();
