(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const state = {
    days: 7,
    hours: 24,
    mode: "day",
    authRequired: true,
    timers: [],
    timerBusy: false,
    cd: null,          // { remain, at, total, action }：at 是客户端时间锚点
    cdShown: 0,        // 已展示到的最小秒数，保证数字只减不增
    cdFired: false,    // 这一段倒计时是否已做过“到点”处理
    countdownBusy: false,
    optimistic: null,  // { on, at }：倒计时到点后先摆好开关，等后端确认
    pollTimer: null,
    busy: false,
    toggling: false,
  };

  function pad(n) { return String(n).padStart(2, "0"); }
  function defStatText(v) {
    if (Number(v) === 2) return "开启";
    if (Number(v) === 0) return "关闭";
    return "未知";
  }
  function num(v, d = 2) {
    const n = Number(v || 0);
    return n.toLocaleString("zh-CN", { minimumFractionDigits: d, maximumFractionDigits: d });
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }
  function timeStr(ts) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function maskSn(sn) {
    if (!sn) return "—";
    return sn.length > 8 ? `${sn.slice(0, 4)}****${sn.slice(-4)}` : sn;
  }

  // ---- 倒计时：本地锚点 + 单调递减 ----
  function countdownLeft() {
    const cd = state.cd;
    if (!cd) return 0;
    return Math.max(0, cd.remain - (Date.now() / 1000 - cd.at));
  }

  // 服务端给的是“采样那一刻”的剩余秒数（已按它自己的时钟折算），这里只负责从
  // 这一刻起自己数，不再依赖 server_time，也就不会因为回包早晚而抖。
  function applyCountdown(cd, exact) {
    const remain = Number(cd && cd.count) || 0;
    if (!cd || remain <= 0) {
      state.cd = null;
      state.cdShown = 0;
      state.cdFired = false;
      return;
    }
    const total = Number(cd.total) || remain;
    const action = Number(cd.action) || 0;
    const prev = state.cd;
    // 本端刚设置 / total 变了 / 明显变大：视为新的一段，重置显示下限
    const restarted = exact || !prev || remain > state.cdShown + 30 ||
      Math.abs(total - (prev.total || 0)) > 2;
    state.cd = { remain, at: Date.now() / 1000, total, action };
    if (restarted) {
      state.cdShown = remain;
      state.cdFired = false;
    }
  }

  async function api(path, opts = {}) {
    const init = { credentials: "same-origin", ...opts };
    if (init.body && typeof init.body !== "string") {
      init.body = JSON.stringify(init.body);
      init.headers = { "Content-Type": "application/json", ...(init.headers || {}) };
    }
    const res = await fetch(path, init);
    let data = {};
    try { data = await res.json(); } catch (_) {}
    if (res.status === 401) {
      if (path === "api/login") throw new Error(data.error || "bad_password");
      if (data.error === "cloud_auth") throw new Error(data.message || "云端登录已过期");
      showLogin();
      throw new Error("unauthorized");
    }
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function showLogin() {
    $("#app").classList.add("hidden");
    $("#login").classList.remove("hidden");
    setTimeout(() => $("#password").focus(), 50);
  }
  function showApp() {
    $("#login").classList.add("hidden");
    $("#app").classList.remove("hidden");
  }

  function banner(text, isError = false) {
    const el = $("#banner");
    if (!text) { el.classList.add("hidden"); return; }
    el.textContent = text;
    el.classList.toggle("error", isError);
    el.classList.remove("hidden");
  }

  async function boot() {
    try {
      const s = await api("api/state");
      showApp();
      renderState(s);
      await Promise.all([loadStats(), loadHistory(), loadTimers(), loadCountdown()]);
      startPolling();
    } catch (e) {
      if (e.message !== "unauthorized") {
        showApp();
        banner(`加载失败：${e.message}`, true);
      }
    }
  }

  async function loadState() {
    if (state.busy) return;
    state.busy = true;
    try {
      const s = await api("api/state");
      renderState(s);
    } catch (e) {
      if (e.message !== "unauthorized") banner(`连接失败：${e.message}`, true);
    } finally {
      state.busy = false;
    }
  }

  function paintPower(on, syncing) {
    $("#powerLabel").textContent = syncing
      ? (on ? "正在开启…" : "正在关闭…")
      : (on === true ? "已开启" : on === false ? "已关闭" : "未知");
    $("#toggleBtn").classList.toggle("on", on === true);
  }

  function renderState(s) {
    $("#plugName").textContent = s.name || "插座";
    $("#subtitle").textContent = `${s.model || "—"} · ${maskSn(s.sn)}`;
    const dot = $("#onlineDot");
    dot.className = "dot " + (s.online ? "on" : (s.auth_error ? "off" : "off"));
    dot.title = s.online ? "在线" : "离线";

    state.authRequired = s.auth_required !== false;
    $("#logoutBtn").classList.toggle("hidden", !state.authRequired);

    const syncing = !!s.syncing;
    let on = s.on;
    // 倒计时到点后本端先按结果摆好开关；后端还没回读到确定值时沿用这个目标，
    // 免得云端缓存慢一拍就把开关弹回去。
    if (state.optimistic) {
      if (Date.now() - state.optimistic.at >= 30000) {
        state.optimistic = null;
      } else if (syncing || on === null || on === undefined) {
        on = state.optimistic.on;
      } else {
        state.optimistic = null;
      }
    }
    paintPower(on, syncing);
    $("#powerW").textContent = on === false ? "0" : num(s.power_w, 1);
    $("#voltage").textContent = s.online ? num(s.voltage_v, 1) : "—";
    $("#current").textContent = s.online ? num(s.current_a, 3) : "—";
    $("#updated").textContent = timeStr(s.last_update);

    const sw = $("#toggleBtn");
    sw.disabled = state.toggling || !!s.auth_error;

    if (s.auth_error) {
      banner("云端登录已过期。请在设置里导入新的 token。", true);
    } else if (s.error) {
      banner(`云端连接失败：${s.error}`, true);
    } else if (s.electric_error) {
      banner(`实时电力读取失败：${s.electric_error}`, false);
    } else if (syncing) {
      banner("正在同步插座状态…", false);
    } else if (!s.online && s.last_update) {
      banner("插座当前离线，显示的是最后一次读数。", false);
    } else {
      banner("");
    }

    const mem = $("#powerMemoryHint");
    if (mem) mem.textContent = `断电记忆：${defStatText(s.def_stat)}`;
    if (!state.countdownBusy) applyCountdown(s.countdown);
    renderCountdown();
  }

  let reconcileSeq = 0;

  async function togglePower() {
    if (state.toggling) return;
    const sw = $("#toggleBtn");
    const target = !sw.classList.contains("on");
    state.toggling = true;
    sw.disabled = true;
    state.optimistic = null;
    // Optimistic UI: the plug is fast; don't wait for a cloud round-trip
    // before moving the switch. The backend confirms and clears syncing.
    sw.classList.toggle("on", target);
    $("#powerLabel").textContent = target ? "正在开启…" : "正在关闭…";
    banner("正在同步插座状态…", false);
    const seq = ++reconcileSeq;
    try {
      const r = await api("api/toggle", { method: "POST", body: { on: target } });
      if (r.busy) {
        banner("上一条指令还在执行，请稍等。", true);
        await loadState();
        return;
      }
      sw.classList.toggle("on", !!r.on);
      // The response is immediate now; don't hold the switch disabled while
      // the cloud acknowledges. Reconcile in the background.
      state.toggling = false;
      sw.disabled = false;
      reconcile(target, seq);
    } catch (e) {
      banner(`操作失败：${e.message}`, true);
      await loadState();
    } finally {
      state.toggling = false;
      sw.disabled = false;
    }
  }

  async function reconcile(target, seq) {
    for (let i = 0; i < 24; i++) {
      await new Promise((resolve) => setTimeout(resolve, 600));
      // 用户又拨了一次：这一轮的结论已经过期，别拿旧结果去覆盖新状态
      if (seq !== reconcileSeq) return;
      try {
        const s = await api("api/state");
        if (seq !== reconcileSeq) return;
        renderState(s);
        if (!s.syncing) {
          if (s.on !== target) banner("插座状态已回读，和指令不一致。", true);
          return;
        }
      } catch (e) {
        if (e.message === "unauthorized") return;
      }
    }
    banner("插座状态同步较慢，请点刷新。", true);
  }

  async function loadStats() {
    try {
      const s = await api("api/stats");
      $("#today").textContent = num(s.today_kwh, 2);
      $("#week").textContent = num(s.week_kwh, 2);
      $("#month").textContent = num(s.month_kwh, 2);
      $("#lastmonth").textContent = num(s.lastmonth_kwh, 2);
      $("#total").textContent = num(s.total_kwh, 2);
      $("#statsUpdated").textContent = s.updated ? `更新 ${timeStr(s.updated)}` : "";
      $("#baselineHint").textContent = s.baseline_kwh > 0
        ? `累计 = 基线 ${num(s.baseline_kwh, 2)} kWh + 自部署起本地累计`
        : "统计自部署开始，本地按 10 秒采样积分";
    } catch (e) {
      if (e.message !== "unauthorized") console.warn(e);
    }
  }

  async function loadHistory() {
    try {
      const path = state.mode === "hour"
        ? `api/history?hours=${state.hours}`
        : `api/history?days=${state.days}`;
      const h = await api(path);
      drawChart(h.items || []);
    } catch (e) {
      if (e.message !== "unauthorized") $("#chartHint").textContent = `曲线加载失败：${e.message}`;
    }
  }

  function drawChart(items) {
    const canvas = $("#chart");
    const hint = $("#chartHint");
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 320;
    const cssH = 180;
    canvas.width = Math.round(cssW * dpr);
    canvas.height = Math.round(cssH * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const styles = getComputedStyle(document.documentElement);
    const accent = styles.getPropertyValue("--accent").trim() || "#2f9e6f";
    const line = styles.getPropertyValue("--line").trim() || "#e5e7eb";
    const muted = styles.getPropertyValue("--muted").trim() || "#737780";

    const padL = 8, padR = 8, padT = 10, padB = 22;
    const w = cssW - padL - padR;
    const h = cssH - padT - padB;
    const values = items.map((x) => Number(x.kwh) || 0);
    const max = Math.max(...values, 0.01);
    const n = values.length || 1;
    const gap = n > 40 ? 1 : n > 14 ? 2 : 6;
    const bw = Math.max(2, (w - gap * (n - 1)) / n);

    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const y = padT + (h * i) / 3 + 0.5;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + w, y); ctx.stroke();
    }

    const allZero = values.every((v) => v <= 0);
    for (let i = 0; i < n; i++) {
      const v = values[i];
      const bh = allZero ? 0 : Math.max(1, (v / max) * (h - 4));
      const x = padL + i * (bw + gap);
      const y = padT + h - bh;
      ctx.fillStyle = v > 0 ? accent : line;
      ctx.globalAlpha = v > 0 ? 0.9 : 0.5;
      ctx.beginPath();
      const r = Math.min(3, bw / 2);
      ctx.roundRect ? ctx.roundRect(x, y, bw, bh, r) : ctx.rect(x, y, bw, bh);
      ctx.fill();
      ctx.globalAlpha = 1;
    }

    const labelEvery = n <= 10 ? 1 : n <= 24 ? 3 : n <= 30 ? 5 : 15;
    ctx.fillStyle = muted;
    ctx.font = "10px -apple-system, sans-serif";
    ctx.textAlign = "center";
    for (let i = 0; i < n; i += labelEvery) {
      const x = padL + i * (bw + gap) + bw / 2;
      const label = items[i].label || items[i].date || "";
      ctx.fillText(label, x, cssH - 6);
    }

    if (allZero) {
      hint.textContent = "还没有足够的用电数据；运行一段时间后这里会出现柱状图。";
    } else {
      hint.textContent = `最高 ${num(max, 2)} kWh · 共 ${n} ${state.mode === "hour" ? "小时" : "天"}`;
    }
  }

  function daysLabel(mask) {
    const m = Number(mask) || 0;
    if (m === 0) return "仅一次";
    if (m === 127) return "每天";
    const names = ["日", "一", "二", "三", "四", "五", "六"];
    const on = names.filter((_, i) => m & (1 << i));
    return "周" + on.join("、");
  }

  async function loadTimers() {
    if (state.timerBusy) return;
    try {
      const r = await api("api/timers");
      if (state.timerBusy) return;
      state.timers = r.items || [];
      renderTimers();
    } catch (e) {
      if (e.message !== "unauthorized") {
        $("#timers").innerHTML = `<div class="muted small">定时加载失败：${esc(e.message)}</div>`;
      }
    }
  }

  function renderTimers() {
    const box = $("#timers");
    if (!state.timers.length) {
      box.innerHTML = `<div class="muted small">还没有定时任务</div>`;
      return;
    }
    box.innerHTML = state.timers.map((t) => {
      const mins = Number(t.time) || 0;
      const hh = pad(Math.floor(mins / 60));
      const mm = pad(mins % 60);
      const enabled = Number(t.enabled) === 1;
      const action = Number(t.action) === 1 ? "开启" : "关闭";
      const pending = String(t.timer_id).startsWith("pending-");
      const actions = pending
        ? `<span class="muted small">同步中…</span>`
        : `<button data-act="state">${enabled ? "停用" : "启用"}</button>
           <button data-act="del">删除</button>`;
      return `<div class="timer-item ${enabled ? "" : "disabled"}" data-id="${esc(t.timer_id)}">
        <div class="timer-time">${hh}:${mm}</div>
        <div class="timer-meta">
          <div>${esc(daysLabel(t.repeat))} · ${action}</div>
          <div class="muted">${enabled ? "启用中" : "已停用"}</div>
        </div>
        <div class="timer-actions">${actions}</div>
      </div>`;
    }).join("");
  }

  async function addTimer(e) {
    e.preventDefault();
    const time = $("#timerTime").value;
    if (!time) return;
    const [hh, mm] = time.split(":").map(Number);
    let mask = 0;
    document.querySelectorAll("#timerDays input:checked").forEach((el) => {
      mask |= 1 << Number(el.dataset.bit);
    });
    if (!mask) {
      banner("至少选择一天", true);
      return;
    }
    const action = Number($("#timerAction").value);
    const enabled = $("#timerEnabled").checked;
    const pendingId = `pending-${Date.now()}`;
    state.timers = [...state.timers, {
      timer_id: pendingId, time: hh * 60 + mm, repeat: mask, action,
      enabled: enabled ? 1 : 0,
    }];
    renderTimers();
    $("#timerForm").classList.add("hidden");
    $("#addTimerBtn").classList.remove("hidden");
    state.timerBusy = true;
    try {
      const r = await api("api/timers", {
        method: "POST",
        body: { time: hh * 60 + mm, repeat: mask, action, enabled },
      });
      let merged = r.items;
      if (merged) {
        if (r.item && !merged.some((x) => String(x.timer_id) === String(r.item.timer_id))) {
          merged = [...merged, r.item];
        }
        state.timers = merged;
      } else {
        const idx = state.timers.findIndex((x) => String(x.timer_id) === pendingId);
        if (idx >= 0 && r.item) state.timers[idx] = r.item;
      }
      renderTimers();
      banner("");
    } catch (err) {
      state.timers = state.timers.filter((x) => String(x.timer_id) !== pendingId);
      renderTimers();
      banner(`添加定时失败：${err.message}`, true);
    } finally {
      state.timerBusy = false;
    }
  }

  async function timerAction(e) {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const item = btn.closest(".timer-item");
    const id = item?.dataset.id;
    if (!id || id.startsWith("pending-")) return;
    const idx = state.timers.findIndex((x) => String(x.timer_id) === String(id));
    if (idx < 0) return;
    const act = btn.dataset.act;
    if (act === "del") {
      const removed = state.timers[idx];
      state.timers.splice(idx, 1);
      renderTimers();
      state.timerBusy = true;
      try {
        const r = await api("api/timers/delete", { method: "POST", body: { timer_id: id } });
        if (r.items) {
          state.timers = r.items.filter((x) => String(x.timer_id) !== String(id));
          renderTimers();
        }
        banner("");
      } catch (err) {
        state.timers.splice(idx, 0, removed);
        renderTimers();
        banner(`删除定时失败：${err.message}`, true);
      } finally {
        state.timerBusy = false;
      }
      return;
    }
    if (act === "state") {
      const cur = state.timers[idx];
      const old = cur.enabled;
      const target = !(Number(old) === 1);
      cur.enabled = target ? 1 : 0;
      renderTimers();
      state.timerBusy = true;
      try {
        const r = await api("api/timers/state", {
          method: "POST", body: { timer_id: id, enabled: target },
        });
        if (r.timer_id) cur.timer_id = r.timer_id;
        if (r.items && r.items.length) {
          const staleOld = r.items.some((x) => String(x.timer_id) === String(id)
            && Number(x.enabled) !== (target ? 1 : 0));
          if (!staleOld) state.timers = r.items;
        }
        renderTimers();
        banner("");
      } catch (err) {
        cur.enabled = old;
        renderTimers();
        banner(`切换定时失败：${err.message}`, true);
      } finally {
        state.timerBusy = false;
      }
    }
  }

  async function loadCountdown() {
    if (state.countdownBusy) return;
    try {
      const r = await api("api/state");
      applyCountdown(r.countdown);
      renderCountdown();
    } catch (_) {}
  }

  function renderCountdown() {
    const box = $("#countdownBox");
    const cd = state.cd;
    const raw = Math.floor(countdownLeft());
    // 只减不增：云端 remain 抖一下也不会把数字顶回去
    const count = cd ? Math.min(raw, state.cdShown || raw) : 0;
    if (!cd || count <= 0) {
      box.className = "countdown muted";
      box.textContent = "无进行中的倒计时";
      return;
    }
    state.cdShown = count;
    const total = Math.max(Number(cd?.total || count || 1), 1);
    const action = Number(cd?.action ?? cd?.raw?.action) === 1 ? "开启" : "关闭";
    const mm = Math.floor(count / 60);
    const ss = count % 60;
    const pct = Math.max(0, Math.min(100, (count / total) * 100));
    box.className = "countdown";
    box.innerHTML = `<b>${mm}:${pad(ss)}</b> 后${action}
      <div class="bar"><i style="width:${pct}%"></i></div>`;
  }

  async function startCountdown(e) {
    e.preventDefault();
    const minutes = Number($("#countdownMinutes").value);
    if (!minutes || minutes < 1) return;
    const action = Number($("#countdownAction").value);
    const total = Math.round(minutes * 60);
    const prev = state.cd;
    state.countdownBusy = true;
    state.optimistic = null;
    applyCountdown({ count: total, total, action }, true);
    renderCountdown();
    try {
      const r = await api("api/countdown", { method: "POST", body: { seconds: total, action } });
      state.countdownBusy = false;
      applyCountdown(r, true);
      renderCountdown();
      banner("");
      await loadState();
    } catch (err) {
      state.countdownBusy = false;
      state.cd = prev;
      renderCountdown();
      banner(`倒计时设置失败：${err.message}`, true);
    }
  }

  async function cancelCountdown() {
    const prev = state.cd;
    state.countdownBusy = true;
    state.optimistic = null;
    applyCountdown(null, true);
    renderCountdown();
    try {
      const r = await api("api/countdown/delete", { method: "POST", body: {} });
      state.countdownBusy = false;
      applyCountdown(r, true);
      renderCountdown();
      await loadState();
    } catch (err) {
      state.countdownBusy = false;
      state.cd = prev;
      renderCountdown();
      banner(`取消失败：${err.message}`, true);
    }
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    const tick = () => {
      if (document.visibilityState === "visible") loadState();
    };
    state.pollTimer = setInterval(tick, 5000);
    if (state.tickTimer) clearInterval(state.tickTimer);
    state.tickTimer = setInterval(() => {
      if (!state.cd) return;
      if (countdownLeft() <= 0) {
        if (!state.cdFired) {
          // 插座到点会自己动作。先把开关按结果摆好，再去后端确认，
          // 否则要等下一次 5s 轮询（云端缓存慢时更久）才会变。
          const target = Number(state.cd.action) === 1;
          state.cdFired = true;
          state.cd = null;
          state.cdShown = 0;
          state.optimistic = { on: target, at: Date.now() };
          paintPower(target, true);
          banner("倒计时到点，正在确认插座状态…", false);
          renderCountdown();
          loadState();
          setTimeout(loadState, 1500);
        }
        return;
      }
      renderCountdown();
    }, 1000);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") loadState();
    });
    setInterval(() => {
      if (document.visibilityState === "visible") {
        loadStats();
        loadHistory();
        loadCountdown();
      }
    }, 60000);
  }

  async function openSettings() {
    $("#settings").classList.remove("hidden");
    $("#settingsMsg").textContent = "";
    try {
      const c = await api("api/config");
      $("#cfgName").value = c.name || "";
      $("#cfgBaseline").value = c.baseline_kwh || 0;
      $("#cfgInterval").value = c.poll_interval || 10;
      $("#cfgLed").checked = c.led === true;
      $("#cfgPowerMemory").textContent = defStatText(c.def_stat);
    } catch (e) {
      $("#settingsMsg").textContent = e.message;
    }
  }

  async function saveConfig() {
    try {
      await api("api/config", {
        method: "POST",
        body: {
          name: $("#cfgName").value.trim() || "插座",
          baseline_kwh: Number($("#cfgBaseline").value) || 0,
          poll_interval: Number($("#cfgInterval").value) || 10,
        },
      });
      $("#settings").classList.add("hidden");
      await loadState();
      await loadStats();
    } catch (e) {
      $("#settingsMsg").textContent = `保存失败：${e.message}`;
    }
  }

  async function importToken() {
    const raw = $("#tokenJson").value.trim();
    if (!raw) return;
    try {
      const r = await api("api/token", { method: "POST", body: { token: raw } });
      $("#settingsMsg").textContent = `导入成功：${r.model || ""} ${r.sn || ""}`;
      $("#tokenJson").value = "";
      await loadState();
      await loadTimers();
    } catch (e) {
      $("#settingsMsg").textContent = `导入失败：${e.message}`;
    }
  }

  async function logout() {
    try { await api("api/logout", { method: "POST", body: {} }); } catch (_) {}
    $("#settings").classList.add("hidden");
    showLogin();
  }

  async function copyText(text, btn) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      const old = btn.textContent;
      btn.textContent = "已复制";
      setTimeout(() => { btn.textContent = old; }, 1500);
    } catch (e) {
      banner(`复制失败：${e.message}`, true);
    }
  }

  $("#copyLoginUrl").addEventListener("click", (e) =>
    copyText("https://login.oray.com", e.currentTarget));
  $("#copyTokenUrl").addEventListener("click", (e) =>
    copyText("https://user-api-v2.oray.com/authorization/session-token", e.currentTarget));

  // events
  $("#loginBtn").addEventListener("click", async () => {
    const pw = $("#password").value;
    $("#loginError").textContent = "";
    try {
      await api("api/login", { method: "POST", body: { password: pw } });
      $("#password").value = "";
      await boot();
    } catch (e) {
      $("#loginError").textContent = e.message === "bad_password" ? "密码不对" : e.message;
    }
  });
  $("#password").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("#loginBtn").click();
  });

  $("#toggleBtn").addEventListener("click", togglePower);
  $("#refreshBtn").addEventListener("click", async () => {
    await loadState(); await loadStats(); await loadHistory(); await loadTimers(); await loadCountdown();
  });

  $("#rangeSeg").addEventListener("click", (e) => {
    const hourBtn = e.target.closest("button[data-hours]");
    const dayBtn = e.target.closest("button[data-days]");
    const btn = hourBtn || dayBtn;
    if (!btn) return;
    document.querySelectorAll("#rangeSeg button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    if (hourBtn) {
      state.mode = "hour";
      state.hours = Number(hourBtn.dataset.hours);
    } else {
      state.mode = "day";
      state.days = Number(dayBtn.dataset.days);
    }
    loadHistory();
  });

  $("#addTimerBtn").addEventListener("click", () => {
    $("#timerForm").classList.remove("hidden");
    $("#addTimerBtn").classList.add("hidden");
  });
  $("#cancelTimer").addEventListener("click", () => {
    $("#timerForm").classList.add("hidden");
    $("#addTimerBtn").classList.remove("hidden");
  });
  $("#timerForm").addEventListener("submit", addTimer);
  $("#timers").addEventListener("click", timerAction);

  $("#countdownForm").addEventListener("submit", startCountdown);
  $("#cancelCountdown").addEventListener("click", cancelCountdown);

  $("#settingsBtn").addEventListener("click", openSettings);
  $("#closeSettings").addEventListener("click", () => $("#settings").classList.add("hidden"));
  $("#saveConfig").addEventListener("click", saveConfig);
  $("#cfgLed").addEventListener("change", async (e) => {
    try {
      await api("api/led", { method: "POST", body: { on: e.target.checked } });
      $("#settingsMsg").textContent = e.target.checked ? "LED 已开启" : "LED 已关闭";
      await loadState();
    } catch (err) {
      e.target.checked = !e.target.checked;
      $("#settingsMsg").textContent = `LED 设置失败：${err.message}`;
    }
  });
  $("#importToken").addEventListener("click", importToken);
  $("#logoutBtn").addEventListener("click", logout);
  $("#settings").addEventListener("click", (e) => {
    if (e.target.id === "settings") $("#settings").classList.add("hidden");
  });

  window.addEventListener("resize", () => {
    clearTimeout(window.__chartResize);
    window.__chartResize = setTimeout(loadHistory, 200);
  });

  boot();
})();
