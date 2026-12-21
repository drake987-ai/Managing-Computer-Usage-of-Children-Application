(() => {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  let currentDays = 7;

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
    document.getElementById("cv-today").textContent = `${rep.today_min} / ${rep.quota_today_min}p`;
    document.getElementById("cv-streak").textContent = `${rep.streak_days} ngày`;
    document.getElementById("cv-total").textContent = `${rep.period_total_min} phút`;
    document.getElementById("cv-blocked").textContent = String(rep.blocked_total);

    renderSvgChart(document.getElementById("cv-chart-wrap"), rep.daily);
    renderRankList(document.getElementById("cv-top-apps"), rep.top_apps, "app");
    renderRankList(document.getElementById("cv-top-domains"), rep.top_domains, "domain");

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

  document.getElementById("cv-logout-btn").addEventListener("click", async () => {
    await api("/auth/logout", { method: "POST" });
    window.location.href = "/login";
  });

  loadAll().catch(() => {});
})();
