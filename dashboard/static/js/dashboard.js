(() => {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  let csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const CATEGORIES = [
    ["education", "Giáo dục", "Wikipedia, Khan Academy, VioEdu"],
    ["entertainment", "Giải trí", "Phim, nhạc, đọc truyện"],
    ["social", "Mạng xã hội", "TikTok, Facebook, Instagram"],
    ["games", "Trò chơi", "Web game, nền tảng game"],
    ["age_inappropriate", "Không phù hợp lứa tuổi", "Chỉ miền mô phỏng (.test/.example)"],
    ["uncategorized", "Chưa phân loại", "Các trang ngoài bảng 241 miền"],
  ];

  const DOMAIN_PRESETS = {
    social: ["tiktok.com", "facebook.com", "instagram.com", "threads.net"],
    games: ["roblox.com", "poki.com", "crazygames.com"],
  };

  const DAYS_VI = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

  const state = {
    children: [],
    selectedChildId: null,
    policy: null,
    policyVersion: 1,
    localUnlockSet: false,
    isAdmin: false,
    totpEnabled: false,
    pendingTotpSecret: "",
    scheduleBits: Array.from({ length: 7 }, () => Array(48).fill(0)),
    appRules: [],
    reportDays: 7,
    auditPage: 1,
  };

  const SETTINGS_KEY = "ogk_dashboard_settings";
  const DEFAULT_SETTINGS = {
    theme: "light",
    fontSize: "medium",
    eyeRestMin: 20,
    soundEnabled: true,
    soundKind: "chime",
  };

  function loadSettings() {
    try {
      const raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
      return { ...DEFAULT_SETTINGS, ...raw };
    } catch (_ex) {
      return { ...DEFAULT_SETTINGS };
    }
  }

  function saveSettings(cfg) {
    try {
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(cfg));
    } catch (_ex) {
      // Ignore storage quota errors
    }
  }

  function resolveTheme(mode) {
    if (mode === "system") {
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
    }
    return mode === "dark" ? "dark" : "light";
  }

  function applySettings(cfg) {
    const root = document.documentElement;
    root.setAttribute("data-theme", resolveTheme(cfg.theme));
    const size = ["small", "medium", "large"].includes(cfg.fontSize) ? cfg.fontSize : "medium";
    root.setAttribute("data-font-size", size);
  }

  function playAlertSound(kind) {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.connect(gain);
      gain.connect(ctx.destination);
      const now = ctx.currentTime;
      if (kind === "drop") {
        osc.type = "sine";
        osc.frequency.setValueAtTime(660, now);
        osc.frequency.exponentialRampToValueAtTime(420, now + 0.18);
        gain.gain.setValueAtTime(0.12, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
        osc.start(now);
        osc.stop(now + 0.24);
      } else if (kind === "soft_beep") {
        osc.type = "triangle";
        osc.frequency.setValueAtTime(520, now);
        gain.gain.setValueAtTime(0.1, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.14);
        osc.start(now);
        osc.stop(now + 0.16);
      } else {
        osc.type = "sine";
        osc.frequency.setValueAtTime(587.33, now);
        osc.frequency.setValueAtTime(880, now + 0.12);
        gain.gain.setValueAtTime(0.1, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
        osc.start(now);
        osc.stop(now + 0.38);
      }
      setTimeout(() => ctx.close().catch(() => {}), 500);
    } catch (_ex) {
      // Audio blocked by browser autoplay policy
    }
  }

  let uiSettings = loadSettings();
  applySettings(uiSettings);

  function showToast(msg, isError = false) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.className = isError ? "toast error" : "toast";
    el.style.display = "block";
    clearTimeout(el._timer);
    el._timer = setTimeout(() => {
      el.style.display = "none";
    }, 3600);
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
      throw new Error("Phiên đăng nhập đã hết hạn");
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Lỗi (${res.status})`);
    }
    return data;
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

  function formatTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleString("vi-VN");
  }

  function renderSvgChart(container, daily) {
    clearEl(container);
    if (!daily || daily.length === 0) {
      container.appendChild(makeEl("div", "muted", "Chưa có dữ liệu sử dụng trong kỳ này."));
      return;
    }
    const W = 720;
    const H = 210;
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

    [0, Math.round(maxY / 2), maxY].forEach((val) => {
      const y = padT + plotH - (val / maxY) * plotH;
      const line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", String(padL));
      line.setAttribute("x2", String(W - padR));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("stroke", "#e2e8f0");
      svg.appendChild(line);

      const txt = document.createElementNS(svgNS, "text");
      txt.setAttribute("x", String(padL - 6));
      txt.setAttribute("y", String(y + 4));
      txt.setAttribute("text-anchor", "end");
      txt.setAttribute("font-size", "10");
      txt.setAttribute("fill", "#64748b");
      txt.textContent = `${val}p`;
      svg.appendChild(txt);
    });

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
      title.textContent = `${pt.date} (${pt.label}): ${pt.minutes}/${pt.quota_min} phút · Chặn: ${pt.blocked_count}`;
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
      container.appendChild(makeEl("div", "muted", "Chưa có dữ liệu ghi nhận."));
      return;
    }
    items.forEach((it, idx) => {
      const row = makeEl("div", "item-row");
      const left = makeEl("div");
      const title = makeEl("strong", "", `#${idx + 1} ${it.subject}`);
      left.appendChild(title);
      const rightText =
        kind === "app"
          ? `${it.minutes} phút · ${it.launches} lượt · chặn ${it.blocked_count}`
          : `${it.queries} lượt · chặn ${it.blocked_count}`;
      row.appendChild(left);
      row.appendChild(makeEl("span", "muted", rightText));
      container.appendChild(row);
    });
  }

  function slotTimeLabel(slotIdx) {
    const startH = String(Math.floor(slotIdx / 2)).padStart(2, "0");
    const startM = slotIdx % 2 === 0 ? "00" : "30";
    const endSlot = slotIdx + 1;
    const endH = String(Math.floor(endSlot / 2)).padStart(2, "0");
    const endM = endSlot % 2 === 0 ? "00" : "30";
    return `${startH}:${startM}–${endH}:${endM}`;
  }

  let isDraggingSched = false;
  let dragTargetVal = 1;
  document.addEventListener("pointerup", () => {
    isDraggingSched = false;
  });
  document.addEventListener("pointercancel", () => {
    isDraggingSched = false;
  });

  function populateScheduleRangeSelectors() {
    const startSel = document.getElementById("sched-range-start");
    const endSel = document.getElementById("sched-range-end");
    if (!startSel || !endSel || startSel.options.length > 0) return;
    for (let s = 0; s < 48; s += 1) {
      const hh = String(Math.floor(s / 2)).padStart(2, "0");
      const mm = s % 2 === 0 ? "00" : "30";
      const o1 = document.createElement("option");
      o1.value = String(s);
      o1.textContent = `${hh}:${mm}`;
      startSel.appendChild(o1);
    }
    for (let s = 1; s <= 48; s += 1) {
      const hh = String(Math.floor(s / 2)).padStart(2, "0");
      const mm = s % 2 === 0 ? "00" : "30";
      const o2 = document.createElement("option");
      o2.value = String(s);
      o2.textContent = `${hh}:${mm}`;
      endSel.appendChild(o2);
    }
    startSel.value = "14"; // 07:00
    endSel.value = "41"; // 20:30
  }

  function renderScheduleGrid() {
    populateScheduleRangeSelectors();
    const grid = document.getElementById("schedule-grid");
    const hoverInfo = document.getElementById("sched-hover-info");
    clearEl(grid);
    state.scheduleBits.forEach((rowBits, dayIdx) => {
      const row = makeEl("div", "sched-day-row");
      row.appendChild(makeEl("span", "sched-day-label", DAYS_VI[dayIdx]));

      rowBits.forEach((bit, slotIdx) => {
        const cell = makeEl("button", bit ? "sched-cell on" : "sched-cell");
        cell.type = "button";
        const rangeTxt = slotTimeLabel(slotIdx);
        const updateHover = () => {
          const allowed = Boolean(state.scheduleBits[dayIdx][slotIdx]);
          if (hoverInfo) {
            hoverInfo.textContent = `${DAYS_VI[dayIdx]} · ${rangeTxt} (${allowed ? "Cho phép" : "Khóa"})`;
          }
        };
        const paint = (val) => {
          state.scheduleBits[dayIdx][slotIdx] = val;
          cell.classList.toggle("on", Boolean(val));
          updateHover();
        };
        cell.title = `${DAYS_VI[dayIdx]} ${rangeTxt}`;
        cell.addEventListener("pointerdown", (ev) => {
          ev.preventDefault();
          // Touch pointers are implicitly captured by the first cell, so pointerenter would
          // never reach the other cells: release it to let a finger drag paint the row.
          if (cell.hasPointerCapture && cell.hasPointerCapture(ev.pointerId)) {
            cell.releasePointerCapture(ev.pointerId);
          }
          isDraggingSched = true;
          dragTargetVal = state.scheduleBits[dayIdx][slotIdx] ? 0 : 1;
          paint(dragTargetVal);
        });
        cell.addEventListener("pointerenter", () => {
          if (isDraggingSched) {
            paint(dragTargetVal);
          } else {
            updateHover();
          }
        });
        cell.addEventListener("focus", updateHover);
        row.appendChild(cell);
      });

      const quickWrap = makeEl("div", "row");
      quickWrap.style.gap = "4px";
      const onBtn = makeEl("button", "btn btn-secondary btn-sm", "Mở");
      onBtn.type = "button";
      onBtn.style.padding = "4px 8px";
      onBtn.addEventListener("click", () => {
        state.scheduleBits[dayIdx].fill(1);
        renderScheduleGrid();
      });
      const offBtn = makeEl("button", "btn btn-secondary btn-sm", "Khóa");
      offBtn.type = "button";
      offBtn.style.padding = "4px 8px";
      offBtn.addEventListener("click", () => {
        state.scheduleBits[dayIdx].fill(0);
        renderScheduleGrid();
      });
      quickWrap.appendChild(onBtn);
      quickWrap.appendChild(offBtn);
      row.appendChild(quickWrap);

      grid.appendChild(row);
    });
  }

  function applyScheduleRange(value) {
    const start = Number(document.getElementById("sched-range-start").value);
    const end = Number(document.getElementById("sched-range-end").value);
    const group = document.getElementById("sched-range-days").value;
    if (end <= start) {
      showToast("Giờ kết thúc phải sau giờ bắt đầu.", true);
      return;
    }
    const days =
      group === "weekdays" ? [0, 1, 2, 3, 4] : group === "weekend" ? [5, 6] : [0, 1, 2, 3, 4, 5, 6];
    days.forEach((d) => {
      for (let s = start; s < end; s += 1) {
        state.scheduleBits[d][s] = value;
      }
    });
    renderScheduleGrid();
    showToast(value ? "Đã mở khung giờ vừa chọn." : "Đã khóa khung giờ vừa chọn.");
  }

  function renderCategoryChecks(selected) {
    const wrap = document.getElementById("category-checks");
    clearEl(wrap);
    const set = new Set(selected || []);
    CATEGORIES.forEach(([key, label, hint]) => {
      const lbl = makeEl("label", "cat-pill");
      lbl.style.alignItems = "flex-start";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = key;
      cb.checked = set.has(key);
      cb.style.marginTop = "2px";
      const txtWrap = document.createElement("div");
      txtWrap.appendChild(makeEl("div", "", label));
      if (hint) {
        const sub = makeEl("div", "muted", hint);
        sub.style.fontWeight = "500";
        sub.style.fontSize = "11px";
        txtWrap.appendChild(sub);
      }
      lbl.appendChild(cb);
      lbl.appendChild(txtWrap);
      wrap.appendChild(lbl);
    });
  }

  function renderAppRules() {
    const wrap = document.getElementById("app-rules-list");
    clearEl(wrap);
    if (state.appRules.length === 0) {
      wrap.appendChild(makeEl("div", "muted", "Chưa có luật ứng dụng riêng."));
      return;
    }
    state.appRules.forEach((rule, idx) => {
      const row = makeEl("div", "item-row");
      const left = makeEl("div");
      const modeLabel = rule.mode === "block" ? "Chặn" : "Cho phép";
      left.appendChild(makeEl("strong", "", `[${modeLabel}] ${rule.name || rule.sha256}`));
      if (rule.name && rule.sha256) {
        left.appendChild(makeEl("div", "muted", `SHA-256: ${rule.sha256.slice(0, 12)}…`));
      }
      if (rule.reason) {
        left.appendChild(makeEl("div", "muted", `Lý do: ${rule.reason}`));
      }
      const del = makeEl("button", "btn btn-danger btn-sm", "Xóa");
      del.type = "button";
      del.addEventListener("click", () => {
        state.appRules.splice(idx, 1);
        renderAppRules();
      });
      row.appendChild(left);
      row.appendChild(del);
      wrap.appendChild(row);
    });
  }

  function renderRequestRow(req) {
    const card = makeEl("div", "item-row");
    card.style.alignItems = "flex-start";
    const info = makeEl("div");
    info.style.flex = "1";
    info.style.minWidth = "220px";

    const kindText = req.kind === "more_time" ? "Xin thêm giờ" : "Báo chặn nhầm";
    const subj = req.subject ? ` · ${req.subject}` : "";
    info.appendChild(makeEl("strong", "", `${kindText}${subj}`));
    info.appendChild(
      makeEl("div", "muted", `Lý do: ${req.reason_code || "other"} · ${formatTime(req.created_at)}`)
    );
    if (req.response) {
      info.appendChild(makeEl("div", "muted", `Phản hồi: ${req.response}`));
    }

    const badgeMap = {
      pending: ["Đang chờ", "badge badge-pending"],
      approved: ["Đã đồng ý", "badge badge-approved"],
      denied: ["Từ chối", "badge badge-denied"],
    };
    const [bText, bClass] = badgeMap[req.status] || [req.status, "badge"];
    const right = makeEl("div", "stack");
    right.style.minWidth = "240px";
    const badgeRow = makeEl("div", "row");
    badgeRow.style.justifyContent = "flex-end";
    badgeRow.appendChild(makeEl("span", bClass, bText));
    right.appendChild(badgeRow);

    if (req.status === "pending") {
      const ctrl = makeEl("div", "row");
      let minSel = null;
      if (req.kind === "more_time") {
        minSel = document.createElement("select");
        minSel.className = "inline-select";
        [15, 30, 60].forEach((m) => {
          const opt = document.createElement("option");
          opt.value = String(m);
          opt.textContent = `+${m} phút`;
          minSel.appendChild(opt);
        });
        ctrl.appendChild(minSel);
      }
      const noteIn = document.createElement("input");
      noteIn.type = "text";
      noteIn.maxLength = 280;
      noteIn.placeholder = "Lời nhắn ngắn cho con (tùy chọn)";
      noteIn.style.flex = "1";

      const approveBtn = makeEl("button", "btn btn-green btn-sm", "Đồng ý");
      approveBtn.type = "button";
      approveBtn.addEventListener("click", async () => {
        try {
          const payload = {
            decision: "approve",
            response: noteIn.value.trim() || null,
          };
          if (minSel) payload.minutes = Number(minSel.value);
          await api(`/parent/requests/${req.id}/answer`, { method: "POST", json: payload });
          showToast("Đã duyệt yêu cầu của trẻ!");
          await refreshChildData();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const denyBtn = makeEl("button", "btn btn-danger btn-sm", "Từ chối");
      denyBtn.type = "button";
      denyBtn.addEventListener("click", async () => {
        try {
          await api(`/parent/requests/${req.id}/answer`, {
            method: "POST",
            json: { decision: "deny", response: noteIn.value.trim() || null },
          });
          showToast("Đã phản hồi từ chối yêu cầu.");
          await refreshChildData();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      right.appendChild(noteIn);
      ctrl.appendChild(approveBtn);
      ctrl.appendChild(denyBtn);
      right.appendChild(ctrl);
    }

    card.appendChild(info);
    card.appendChild(right);
    return card;
  }

  async function loadChildren() {
    const data = await api("/parent/children?page_size=50");
    state.children = data.items || [];
    const sel = document.getElementById("child-select");
    clearEl(sel);
    state.children.forEach((c) => {
      const opt = document.createElement("option");
      opt.value = String(c.id);
      opt.textContent = `${c.nickname} (${c.age_band} tuổi)`;
      sel.appendChild(opt);
    });
    if (state.children.length > 0) {
      const stillExists = state.children.some((c) => c.id === state.selectedChildId);
      if (!stillExists) state.selectedChildId = state.children[0].id;
      sel.value = String(state.selectedChildId);
    } else {
      state.selectedChildId = null;
    }

    const list = document.getElementById("children-list");
    clearEl(list);
    state.children.forEach((c) => {
      const row = makeEl("div", "item-row");
      const left = makeEl("div");
      left.appendChild(makeEl("strong", "", `${c.nickname} (${c.age_band})`));
      left.appendChild(makeEl("div", "muted", `${c.device_count} thiết bị đã ghép`));
      const btns = makeEl("div", "row");
      const pick = makeEl("button", "btn btn-secondary btn-sm", "Chọn");
      pick.type = "button";
      pick.addEventListener("click", async () => {
        state.selectedChildId = c.id;
        sel.value = String(c.id);
        await refreshChildData();
      });
      const del = makeEl("button", "btn btn-danger btn-sm", "Xóa hồ sơ");
      del.type = "button";
      del.addEventListener("click", async () => {
        if (!confirm(`Xóa hồ sơ của ${c.nickname} cùng toàn bộ thiết bị và lịch sử?`)) return;
        try {
          await api(`/parent/children/${c.id}`, { method: "DELETE" });
          showToast("Đã xóa hồ sơ trẻ.");
          await loadChildren();
          await refreshChildData();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      btns.appendChild(pick);
      btns.appendChild(del);
      row.appendChild(left);
      row.appendChild(btns);
      list.appendChild(row);
    });
  }

  async function loadPolicy() {
    if (!state.selectedChildId) return;
    const pol = await api(`/parent/children/${state.selectedChildId}/policy`);
    state.policy = pol.body;
    state.policyVersion = pol.version;
    state.localUnlockSet = Boolean(pol.local_unlock_set);

    document.getElementById("pol-version").textContent = `v${pol.version}`;
    document.getElementById("pol-weekday").value = String(pol.body.quota.weekday_min);
    document.getElementById("pol-weekend").value = String(pol.body.quota.weekend_min);
    document.getElementById("pol-grace").value = String(pol.body.grace_sec);
    document.getElementById("pol-offline-days").value = String(pol.body.offline.max_days);
    document.getElementById("pol-safesearch").checked = Boolean(pol.body.safesearch);
    document.getElementById("pol-doh").checked = Boolean(pol.body.doh_block);
    document.getElementById("pol-domains-block").value = (pol.body.domains.block || []).join("\n");
    document.getElementById("pol-domains-allow").value = (pol.body.domains.allow || []).join("\n");
    document.getElementById("pol-domains-keywords").value = (
      pol.body.domains.keywords || []
    ).join("\n");

    const gamesGroup = (pol.body.app_groups || []).find((g) => g.id === "games");
    document.getElementById("pol-games-budget").value =
      gamesGroup && gamesGroup.budget_min !== null ? String(gamesGroup.budget_min) : "";

    const studyGroup = (pol.body.app_groups || []).find((g) => g.id === "study");
    document.getElementById("pol-study-apps").value = (
      (studyGroup && studyGroup.match) ||
      []
    )
      .map((m) => m.name)
      .filter(Boolean)
      .join("\n");

    state.scheduleBits = (pol.body.schedule || []).map((row) =>
      row.split("").map((ch) => (ch === "1" ? 1 : 0))
    );
    renderScheduleGrid();
    renderCategoryChecks(pol.body.categories_blocked);

    state.appRules = [
      ...(pol.body.apps.block || []).map((r) => ({ ...r, mode: "block" })),
      ...(pol.body.apps.allow || []).map((r) => ({ ...r, mode: "allow" })),
    ];
    renderAppRules();

    const luLbl = document.getElementById("local-unlock-state");
    luLbl.textContent = state.localUnlockSet
      ? "Đã cài đặt mật khẩu mở khóa tại máy (bảo vệ bằng Argon2id)."
      : "Chưa đặt mật khẩu mở khóa tại máy.";

    const pauseText = document.getElementById("pause-status-text");
    const pauseBtn = document.getElementById("toggle-pause-btn");
    const pausedUntil = pol.body.paused_until ? new Date(pol.body.paused_until) : null;
    if (pausedUntil && pausedUntil > new Date()) {
      pauseText.textContent = `Đang tạm nghỉ đến ${pausedUntil.toLocaleTimeString("vi-VN")}`;
      pauseBtn.textContent = "Kết thúc tạm nghỉ";
    } else {
      pauseText.textContent = "Đang áp dụng kiểm soát bình thường";
      pauseBtn.textContent = "Tạm nghỉ 2 giờ";
    }
  }

  function renderHiddenRankBox(container, field, label, alreadyProposed) {
    clearEl(container);
    const box = makeEl("div", "card card-cream stack");
    box.style.padding = "14px";
    box.appendChild(
      makeEl(
        "div",
        "muted",
        `Trẻ hiện đang chọn ẩn bảng xếp hạng ${label} (quyền riêng tư NT2). Biểu đồ tổng thời gian màn hình vẫn hoạt động bình thường.`
      )
    );
    const btn = makeEl(
      "button",
      alreadyProposed ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm",
      alreadyProposed ? "Đã gửi đề nghị — đang chờ trẻ đồng ý" : `Đề nghị trẻ mở lại ${label}`
    );
    btn.type = "button";
    btn.disabled = Boolean(alreadyProposed);
    btn.addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      try {
        await api(`/parent/children/${state.selectedChildId}/privacy-proposal`, {
          method: "POST",
          json: { field },
        });
        showToast("Đã gửi đề nghị mở lại mục thống kê chi tiết tới trẻ.");
        await loadReport();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    box.appendChild(btn);
    container.appendChild(box);
  }

  async function loadReport() {
    if (!state.selectedChildId) return;
    const rep = await api(
      `/parent/children/${state.selectedChildId}/report?days=${state.reportDays}`
    );
    document.getElementById("kpi-today").textContent = `${rep.today_min} / ${rep.quota_today_min}p`;
    document.getElementById("kpi-streak").textContent = `${rep.streak_days} ngày`;
    document.getElementById("kpi-pending").textContent = String(rep.pending_requests);
    document.getElementById("kpi-blocked").textContent = String(rep.blocked_total);

    const deltaEl = document.getElementById("report-delta-note");
    if (deltaEl) {
      const sign = rep.delta_min > 0 ? "+" : "";
      const pct = rep.delta_pct !== null && rep.delta_pct !== undefined ? ` (${sign}${rep.delta_pct}%)` : "";
      deltaEl.textContent = `Tổng ${rep.days} ngày: ${rep.period_total_min} phút · So với ${rep.days} ngày trước: ${sign}${rep.delta_min} phút${pct} (dữ liệu thời gian màn hình luôn sẵn có).`;
    }

    document.getElementById("export-csv-link").href =
      `/parent/children/${state.selectedChildId}/report.csv?days=${state.reportDays}`;

    renderSvgChart(document.getElementById("report-chart-wrap"), rep.daily);
    const proposals = new Set(rep.pending_proposals || []);
    if (rep.share_top_apps === false) {
      renderHiddenRankBox(
        document.getElementById("report-top-apps"),
        "share_top_apps",
        "ứng dụng dùng nhiều",
        proposals.has("share_top_apps")
      );
    } else {
      renderRankList(document.getElementById("report-top-apps"), rep.top_apps, "app");
    }
    if (rep.share_top_domains === false) {
      renderHiddenRankBox(
        document.getElementById("report-top-domains"),
        "share_top_domains",
        "tên miền chính",
        proposals.has("share_top_domains")
      );
    } else {
      renderRankList(document.getElementById("report-top-domains"), rep.top_domains, "domain");
    }
  }

  async function loadRequests() {
    if (!state.selectedChildId) return;
    const statusFilter = document.getElementById("req-status-filter").value;
    const qs = new URLSearchParams({ child_id: String(state.selectedChildId), page_size: "30" });
    if (statusFilter) qs.set("status", statusFilter);
    const data = await api(`/parent/requests?${qs.toString()}`);
    const items = data.items || [];

    const inbox = document.getElementById("requests-inbox");
    clearEl(inbox);
    if (items.length === 0) {
      inbox.appendChild(makeEl("div", "muted", "Chưa có yêu cầu nào."));
    } else {
      items.forEach((r) => inbox.appendChild(renderRequestRow(r)));
    }

    const overviewWrap = document.getElementById("overview-requests");
    clearEl(overviewWrap);
    const pendingOrRecent = items.slice(0, 3);
    if (pendingOrRecent.length === 0) {
      overviewWrap.appendChild(makeEl("div", "muted", "Hiện chưa có yêu cầu mới từ trẻ."));
    } else {
      pendingOrRecent.forEach((r) => overviewWrap.appendChild(renderRequestRow(r)));
    }
  }

  async function loadDevices() {
    if (!state.selectedChildId) return;
    const data = await api(`/parent/devices?child_id=${state.selectedChildId}&page_size=50`);
    const wrap = document.getElementById("devices-list");
    clearEl(wrap);
    const items = data.items || [];
    if (items.length === 0) {
      wrap.appendChild(
        makeEl("div", "muted", "Chưa có thiết bị nào ghép đôi. Hãy tạo mã ghép 8 ký tự ở tab Tổng quan.")
      );
      return;
    }
    items.forEach((d) => {
      const row = makeEl("div", "item-row");
      const info = makeEl("div");
      info.appendChild(makeEl("strong", "", d.label));
      const statusTxt = d.revoked
        ? "Đã thu hồi"
        : `Lần cuối liên lạc: ${formatTime(d.last_seen_at)} · Policy v${d.last_policy_version || "?"}`;
      info.appendChild(makeEl("div", "muted", statusTxt));

      const btns = makeEl("div", "row");
      if (!d.revoked) {
        const ren = makeEl("button", "btn btn-secondary btn-sm", "Đổi tên");
        ren.type = "button";
        ren.addEventListener("click", async () => {
          const next = prompt("Nhập tên mới cho thiết bị:", d.label);
          if (!next || !next.trim()) return;
          try {
            await api(`/parent/devices/${d.id}`, {
              method: "PATCH",
              json: { label: next.trim() },
            });
            showToast("Đã đổi tên thiết bị.");
            await loadDevices();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const rev = makeEl("button", "btn btn-danger btn-sm", "Thu hồi / Gỡ");
        rev.type = "button";
        rev.addEventListener("click", async () => {
          if (!confirm(`Thu hồi quyền của thiết bị "${d.label}"?`)) return;
          try {
            await api(`/parent/devices/${d.id}`, { method: "DELETE" });
            showToast("Đã thu hồi thiết bị.");
            await loadDevices();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        btns.appendChild(ren);
        btns.appendChild(rev);
      }
      row.appendChild(info);
      row.appendChild(btns);
      wrap.appendChild(row);
    });
  }

  async function loadAudit() {
    if (!state.selectedChildId) return;
    const data = await api(
      `/parent/audit?child_id=${state.selectedChildId}&page=${state.auditPage}&page_size=20`
    );
    document.getElementById("audit-page-info").textContent =
      `Trang ${data.page} (${data.total} mục)`;
    const tbody = document.getElementById("audit-tbody");
    clearEl(tbody);
    (data.items || []).forEach((row) => {
      const tr = document.createElement("tr");
      const tdTs = makeEl("td", "", formatTime(row.ts));
      const tdActor = makeEl("td", "", row.actor);
      const tdIp = makeEl("td", "", row.ip || "—");
      const tdSum = makeEl("td", "", row.summary || row.action);
      const tdDet = makeEl("td", "", (row.details || []).join(" | ") || "—");
      tr.append(tdTs, tdActor, tdIp, tdSum, tdDet);
      tbody.appendChild(tr);
    });
  }

  async function refreshChildData() {
    if (!state.selectedChildId) return;
    await Promise.all([loadPolicy(), loadReport(), loadRequests(), loadDevices(), loadAudit()]);
  }

  function collectPolicyBody(overridePausedUntil = undefined) {
    const base = state.policy ? JSON.parse(JSON.stringify(state.policy)) : {};
    const cats = Array.from(document.querySelectorAll("#category-checks input:checked")).map(
      (cb) => cb.value
    );
    const parseLines = (id) =>
      document
        .getElementById(id)
        .value.split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);

    const gamesVal = document.getElementById("pol-games-budget").value.trim();
    const otherGroups = (base.app_groups || []).filter(
      (g) => g.id !== "games" && g.id !== "study"
    );
    const gamesMatch = ((base.app_groups || []).find((g) => g.id === "games") || {}).match || [];
    const studyPrev = (base.app_groups || []).find((g) => g.id === "study") || {};
    const studyShaMatches = (studyPrev.match || []).filter((m) => m.sha256 && !m.name);
    const studyNameMatches = parseLines("pol-study-apps").map((name) => ({ name }));
    const groups = [
      ...otherGroups,
      {
        id: "study",
        budget_min: studyPrev.budget_min ?? null,
        match: [...studyNameMatches, ...studyShaMatches],
      },
      {
        id: "games",
        budget_min: gamesVal === "" ? null : Number(gamesVal),
        match: gamesMatch,
      },
    ];

    const body = {
      timezone: "Asia/Ho_Chi_Minh",
      quota: {
        weekday_min: Number(document.getElementById("pol-weekday").value),
        weekend_min: Number(document.getElementById("pol-weekend").value),
      },
      schedule: state.scheduleBits.map((r) => r.join("")),
      warnings_min: base.warnings_min || [10, 5, 1],
      grace_sec: Number(document.getElementById("pol-grace").value),
      apps: {
        block: state.appRules
          .filter((r) => r.mode === "block")
          .map(({ mode: _m, ...rest }) => rest),
        allow: state.appRules
          .filter((r) => r.mode === "allow")
          .map(({ mode: _m, ...rest }) => rest),
      },
      app_groups: groups,
      domains: {
        block: parseLines("pol-domains-block"),
        allow: parseLines("pol-domains-allow"),
        keywords: parseLines("pol-domains-keywords"),
      },
      categories_blocked: cats,
      safesearch: document.getElementById("pol-safesearch").checked,
      doh_block: document.getElementById("pol-doh").checked,
      offline: {
        max_days: Number(document.getElementById("pol-offline-days").value),
        on_expire: "keep_last_signed",
      },
      paused_until:
        overridePausedUntil !== undefined ? overridePausedUntil : base.paused_until || null,
    };
    return body;
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("hidden", p.id !== `tab-${target}`);
        });
      });
    });

    document.getElementById("child-select").addEventListener("change", async (e) => {
      state.selectedChildId = Number(e.target.value);
      state.auditPage = 1;
      await refreshChildData();
    });

    document.getElementById("logout-btn").addEventListener("click", async () => {
      await api("/auth/logout", { method: "POST" });
      window.location.href = "/login";
    });

    document.getElementById("open-child-view-btn").addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      const ok = confirm(
        "Chế độ Trẻ xem (NT5) sẽ chuyển phiên hiện tại sang chế độ chỉ đọc để bảo vệ cài đặt. " +
          "Khi muốn quay lại Bảng điều khiển Phụ huynh, bạn sẽ cần đăng nhập lại.\n\n" +
          "Bạn có muốn tiếp tục?"
      );
      if (!ok) return;
      try {
        const res = await api(`/parent/children/${state.selectedChildId}/child-view-session`, {
          method: "POST",
        });
        window.location.href = res.redirect || "/child-view";
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("cmd-lock-btn").addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      const reason = document.getElementById("lock-reason-input").value.trim() || null;
      try {
        await api(`/parent/children/${state.selectedChildId}/commands`, {
          method: "POST",
          json: { type: "lock_now", reason },
        });
        showToast("Đã gửi lệnh khóa ngay tới máy trẻ!");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("cmd-unlock-btn").addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      try {
        await api(`/parent/children/${state.selectedChildId}/commands`, {
          method: "POST",
          json: { type: "unlock" },
        });
        showToast("Đã gửi lệnh mở khóa tới máy trẻ!");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll("[data-add-min]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!state.selectedChildId) return;
        const minutes = Number(btn.dataset.addMin);
        try {
          await api(`/parent/children/${state.selectedChildId}/commands`, {
            method: "POST",
            json: { type: "add_minutes", minutes },
          });
          showToast(`Đã gửi lệnh cộng thêm ${minutes} phút!`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    document.getElementById("toggle-pause-btn").addEventListener("click", async () => {
      if (!state.selectedChildId || !state.policy) return;
      const current = state.policy.paused_until ? new Date(state.policy.paused_until) : null;
      const isPaused = current && current > new Date();
      const nextPause = isPaused
        ? null
        : new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
      try {
        await api(`/parent/children/${state.selectedChildId}/policy`, {
          method: "POST",
          json: collectPolicyBody(nextPause),
        });
        showToast(isPaused ? "Đã tắt chế độ tạm nghỉ." : "Đã bật tạm nghỉ kiểm soát trong 2 giờ.");
        await refreshChildData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // P-1: live 10' countdown for the pairing code. Counts from the server's ttl_seconds
    // (not the phone clock); hides the code when the parent switches to another child.
    let enrollTimer = null;
    function stopEnrollCountdown() {
      if (enrollTimer !== null) clearInterval(enrollTimer);
      enrollTimer = null;
    }
    function startEnrollCountdown(childId, ttlSeconds) {
      stopEnrollCountdown();
      const box = document.getElementById("enroll-box");
      const codeEl = document.getElementById("enroll-code-val");
      const textEl = document.getElementById("enroll-expiry-text");
      const deadline = Date.now() + Math.max(0, Number(ttlSeconds) || 0) * 1000;
      codeEl.classList.remove("expired");
      // Returns false once the countdown is over (expired or another child selected).
      const tick = () => {
        if (state.selectedChildId !== childId) {
          box.classList.add("hidden");
          stopEnrollCountdown();
          return false;
        }
        const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
        if (left === 0) {
          codeEl.classList.add("expired");
          textEl.textContent = "Mã đã hết hạn. Hãy bấm tạo mã mới.";
          stopEnrollCountdown();
          return false;
        }
        const mm = String(Math.floor(left / 60)).padStart(2, "0");
        const ss = String(left % 60).padStart(2, "0");
        textEl.textContent = `Còn ${mm}:${ss} để nhập mã trên máy của con (chỉ dùng 1 lần).`;
        return true;
      };
      if (tick()) enrollTimer = setInterval(tick, 1000);
    }

    document.getElementById("gen-enroll-btn").addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      const childId = state.selectedChildId;
      try {
        const res = await api(`/parent/children/${childId}/enroll-code`, {
          method: "POST",
        });
        document.getElementById("enroll-box").classList.remove("hidden");
        document.getElementById("enroll-code-val").textContent = res.code;
        startEnrollCountdown(childId, res.ttl_seconds);
        showToast("Đã tạo mã ghép thiết bị mới!");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("refresh-all-btn").addEventListener("click", async () => {
      await loadChildren();
      await refreshChildData();
      showToast("Đã làm mới dữ liệu.");
    });

    document.getElementById("add-child-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const nickname = document.getElementById("new-child-name").value.trim();
      const age_band = document.getElementById("new-child-age").value;
      try {
        const created = await api("/parent/children", {
          method: "POST",
          json: { nickname, age_band },
        });
        document.getElementById("new-child-name").value = "";
        state.selectedChildId = created.id;
        showToast(`Đã tạo hồ sơ cho ${created.nickname}!`);
        await loadChildren();
        await refreshChildData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("sched-preset-school").addEventListener("click", () => {
      state.scheduleBits = Array.from({ length: 7 }, (_, d) =>
        Array.from({ length: 48 }, (__, s) => {
          const start = d < 5 ? 14 : 16; // 07:00 weekdays, 08:00 weekends
          const end = d < 5 ? 40 : 41; // 20:30 weekdays, 21:00 weekends
          return s >= start && s <= end ? 1 : 0;
        })
      );
      renderScheduleGrid();
    });

    document.getElementById("sched-preset-open").addEventListener("click", () => {
      state.scheduleBits = Array.from({ length: 7 }, () => Array(48).fill(1));
      renderScheduleGrid();
    });

    document
      .getElementById("sched-range-allow")
      .addEventListener("click", () => applyScheduleRange(1));
    document.getElementById("sched-range-block").addEventListener("click", () => applyScheduleRange(0));

    document.querySelectorAll("[data-domain-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.domainPreset;
        const preset = DOMAIN_PRESETS[key] || [];
        const ta = document.getElementById("pol-domains-block");
        const existing = new Set(
          ta.value
            .split(/\r?\n/)
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
        );
        preset.forEach((d) => existing.add(d));
        ta.value = Array.from(existing).sort().join("\n");
        showToast("Đã thêm gợi ý tên miền — bấm 'Lưu & Ký chính sách' để áp dụng.");
      });
    });

    document.querySelectorAll("[data-kw-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const kw = (btn.dataset.kwPreset || "").trim().toLowerCase();
        if (!kw) return;
        const ta = document.getElementById("pol-domains-keywords");
        const existing = new Set(
          ta.value
            .split(/\r?\n/)
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
        );
        existing.add(kw);
        ta.value = Array.from(existing).sort().join("\n");
        showToast(`Đã thêm từ khóa “${kw}” — bấm 'Lưu & Ký chính sách' để áp dụng.`);
      });
    });

    document.getElementById("add-app-rule-btn").addEventListener("click", () => {
      const name = document.getElementById("app-rule-name").value.trim();
      const reason = document.getElementById("app-rule-reason").value.trim();
      const mode = document.getElementById("app-rule-mode").value;
      if (!name) {
        showToast("Hãy nhập tên file .exe (vd: game.exe)", true);
        return;
      }
      const sha256 = document.getElementById("app-rule-sha256").value.trim().toLowerCase();
      if (sha256 && !/^[0-9a-f]{64}$/.test(sha256)) {
        showToast("Mã SHA-256 phải gồm đúng 64 ký tự 0–9, a–f", true);
        return;
      }
      state.appRules.push({ name, sha256: sha256 || null, reason: reason || null, mode });
      document.getElementById("app-rule-name").value = "";
      document.getElementById("app-rule-sha256").value = "";
      document.getElementById("app-rule-reason").value = "";
      renderAppRules();
    });

    document.getElementById("save-policy-btn").addEventListener("click", async () => {
      if (!state.selectedChildId) return;
      try {
        await api(`/parent/children/${state.selectedChildId}/policy`, {
          method: "POST",
          json: collectPolicyBody(),
        });
        showToast("Đã lưu và ký chính sách mới!");
        await refreshChildData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("local-unlock-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.selectedChildId) return;
      try {
        await api(`/parent/children/${state.selectedChildId}/local-unlock`, {
          method: "PUT",
          json: {
            password: document.getElementById("lu-parent-pw").value,
            unlock_secret: document.getElementById("lu-secret").value,
          },
        });
        document.getElementById("lu-parent-pw").value = "";
        document.getElementById("lu-secret").value = "";
        showToast("Đã cập nhật mật khẩu mở khóa tại máy!");
        await refreshChildData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("purge-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.selectedChildId) return;
      if (!confirm("Xác nhận xóa toàn bộ dữ liệu sự kiện và yêu cầu của trẻ này?")) return;
      try {
        const res = await api(`/parent/children/${state.selectedChildId}/purge`, {
          method: "POST",
          json: { password: document.getElementById("purge-pw").value },
        });
        document.getElementById("purge-pw").value = "";
        showToast(
          `Đã xóa ${res.deleted_events} sự kiện và ${res.deleted_requests} yêu cầu trên server & gửi lệnh xóa xuống máy trẻ.`
        );
        await refreshChildData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("req-status-filter").addEventListener("change", loadRequests);

    document.querySelectorAll("[data-report-days]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        state.reportDays = Number(btn.dataset.reportDays);
        document.querySelectorAll("[data-report-days]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        await loadReport();
      });
    });

    document.getElementById("print-report-btn").addEventListener("click", () => window.print());

    document.getElementById("audit-prev").addEventListener("click", async () => {
      if (state.auditPage <= 1) return;
      state.auditPage -= 1;
      await loadAudit();
    });
    document.getElementById("audit-next").addEventListener("click", async () => {
      state.auditPage += 1;
      await loadAudit();
    });

    // Optional TOTP 2FA controls
    document.getElementById("totp-setup-btn").addEventListener("click", async () => {
      try {
        const res = await api("/auth/totp/setup", { method: "POST" });
        state.pendingTotpSecret = res.secret;
        document.getElementById("totp-secret-val").textContent = res.secret;
        document.getElementById("totp-uri-val").textContent = res.otpauth_uri;
        document.getElementById("totp-enable-form").classList.remove("hidden");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("totp-enable-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/auth/totp/enable", {
          method: "POST",
          json: {
            password: document.getElementById("totp-enable-pw").value,
            secret: state.pendingTotpSecret,
            code: document.getElementById("totp-enable-code").value.trim(),
          },
        });
        state.totpEnabled = true;
        state.pendingTotpSecret = "";
        document.getElementById("totp-enable-pw").value = "";
        document.getElementById("totp-enable-code").value = "";
        renderTotpState();
        showToast("Đã bật xác thực 2 bước (TOTP)!");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("totp-disable-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/auth/totp/disable", {
          method: "POST",
          json: {
            password: document.getElementById("totp-disable-pw").value,
            code: document.getElementById("totp-disable-code").value.trim(),
          },
        });
        state.totpEnabled = false;
        document.getElementById("totp-disable-pw").value = "";
        document.getElementById("totp-disable-code").value = "";
        renderTotpState();
        showToast("Đã tắt xác thực 2 bước (TOTP).");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Admin Category Catalog controls
    document.getElementById("admin-cat-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const domain = document.getElementById("admin-cat-domain").value.trim();
      const category = document.getElementById("admin-cat-select").value;
      try {
        await api("/admin/categories", {
          method: "POST",
          json: { domain, category },
        });
        document.getElementById("admin-cat-domain").value = "";
        showToast(`Đã lưu phân loại cho ${domain}.`);
        await loadAdminCategories();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("admin-cat-search-btn").addEventListener("click", loadAdminCategories);
    document.getElementById("admin-cat-filter").addEventListener("change", loadAdminCategories);

    // Dashboard Settings controls
    const setTheme = document.getElementById("set-theme");
    const setFont = document.getElementById("set-font-size");
    const setEye = document.getElementById("set-eye-rest-min");
    const setSoundOn = document.getElementById("set-sound-enabled");
    const setSoundKind = document.getElementById("set-sound-kind");
    const setSoundTest = document.getElementById("set-sound-test-btn");

    if (setTheme && setFont && setEye && setSoundOn && setSoundKind && setSoundTest) {
      setTheme.value = uiSettings.theme;
      setFont.value = uiSettings.fontSize;
      setEye.value = String(uiSettings.eyeRestMin);
      setSoundOn.checked = Boolean(uiSettings.soundEnabled);
      setSoundKind.value = uiSettings.soundKind;
      setSoundKind.disabled = !uiSettings.soundEnabled;

      const commitSettings = () => {
        uiSettings = {
          theme: setTheme.value,
          fontSize: setFont.value,
          eyeRestMin: Number(setEye.value),
          soundEnabled: setSoundOn.checked,
          soundKind: setSoundKind.value,
        };
        setSoundKind.disabled = !uiSettings.soundEnabled;
        saveSettings(uiSettings);
        applySettings(uiSettings);
        showToast("Đã lưu cài đặt giao diện.");
      };

      [setTheme, setFont, setEye, setSoundOn, setSoundKind].forEach((el) =>
        el.addEventListener("change", commitSettings)
      );
      setSoundTest.addEventListener("click", () => {
        if (!setSoundOn.checked) {
          showToast("Hãy bật âm báo trước khi nghe thử.", true);
          return;
        }
        playAlertSound(setSoundKind.value);
      });
    }

    const pwForm = document.getElementById("change-password-form");
    if (pwForm) {
      pwForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const curEl = document.getElementById("pw-current");
        const newEl = document.getElementById("pw-new");
        const cfmEl = document.getElementById("pw-confirm");
        if (newEl.value !== cfmEl.value) {
          showToast("Mật khẩu xác nhận không khớp.", true);
          return;
        }
        try {
          const res = await api("/auth/password", {
            method: "POST",
            json: {
              current_password: curEl.value,
              new_password: newEl.value,
            },
          });
          if (res && res.csrf_token) {
            csrfToken = res.csrf_token;
          }
          pwForm.reset();
          showToast("Đã đổi mật khẩu và đăng xuất tất cả phiên cũ trên thiết bị khác.");
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  }

  function renderTotpState() {
    const statusText = document.getElementById("totp-status-text");
    const offBox = document.getElementById("totp-off-box");
    const enableForm = document.getElementById("totp-enable-form");
    const disableForm = document.getElementById("totp-disable-form");
    if (state.totpEnabled) {
      statusText.textContent = "Đang bật — đăng nhập sẽ yêu cầu mã 6 số TOTP.";
      offBox.classList.add("hidden");
      disableForm.classList.remove("hidden");
    } else {
      statusText.textContent = "Chưa bật (mặc định tắt — phụ huynh tự bật nếu cần tăng bảo mật).";
      offBox.classList.remove("hidden");
      enableForm.classList.add("hidden");
      disableForm.classList.add("hidden");
    }
  }

  async function loadAdminCategories() {
    if (!state.isAdmin) return;
    const q = document.getElementById("admin-cat-q").value.trim();
    const cat = document.getElementById("admin-cat-filter").value;
    const qs = new URLSearchParams({ page_size: "50" });
    if (q) qs.set("q", q);
    if (cat) qs.set("category", cat);
    const data = await api(`/admin/categories?${qs.toString()}`);
    document.getElementById("admin-cat-total").textContent = `${data.total} tên miền`;
    const tbody = document.getElementById("admin-cat-tbody");
    clearEl(tbody);
    (data.items || []).forEach((item) => {
      const tr = document.createElement("tr");
      const tdDom = makeEl("td", "", item.domain);
      const tdCat = makeEl("td", "", item.category);
      const tdSrc = makeEl("td", "", item.source || "—");
      const tdAct = document.createElement("td");
      const delBtn = makeEl("button", "btn btn-danger btn-sm", "Xóa");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Xóa tên miền "${item.domain}" khỏi danh mục phân loại?`)) return;
        try {
          await api(`/admin/categories/${encodeURIComponent(item.domain)}`, { method: "DELETE" });
          showToast(`Đã xóa ${item.domain}.`);
          await loadAdminCategories();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(delBtn);
      tr.append(tdDom, tdCat, tdSrc, tdAct);
      tbody.appendChild(tr);
    });
  }

  async function init() {
    wireEvents();
    const sess = await api("/auth/session");
    if (!csrfToken) {
      csrfToken = sess.csrf_token || "";
    }
    state.isAdmin = Boolean(sess.is_admin);
    state.totpEnabled = Boolean(sess.totp_enabled);
    renderTotpState();
    if (state.isAdmin) {
      document.getElementById("admin-tab-btn").classList.remove("hidden");
      await loadAdminCategories();
    }
    await loadChildren();
    await refreshChildData();
  }

  init().catch((err) => showToast(err.message, true));
})();
