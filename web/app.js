(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const state = {
    days: 7,
    hours: 24,
    mode: "day",
    authRequired: true,
    timers: [],
    countdown: null,
    countdownBusy: false,
    serverTime: 0,
    serverOffset: 0,
    pollTimer: null,
    busy: false,
    toggling: false,
  };

  function pad(n) { return String(n).padStart(2, "0"); }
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

  function renderState(s) {
    $("#plugName").textContent = s.name || "插座";
    $("#subtitle").textContent = `${s.model || "—"} · ${maskSn(s.sn)}`;
    const dot = $("#onlineDot");
    dot.className = "dot " + (s.online ? "on" : (s.auth_error ? "off" : "off"));
    dot.title = s.online ? "在线" : "离线";

    state.authRequired = s.auth_required !== false;
    $("#logoutBtn").classList.toggle("hidden", !state.authRequired);

    const on = s.on;
    const syncing = !!s.syncing;
    $("#powerLabel").textContent = syncing
      ? (on ? "正在开启…" : "正在关闭…")
      : (on === true ? "已开启" : on === false ? "已关闭" : "未知");
    $("#powerW").textContent = on === false ? "0" : num(s.power_w, 1);
    $("#voltage").textContent = s.online ? num(s.voltage_v, 1) : "—";
    $("#current").textContent = s.online ? num(s.current_a, 3) : "—";
    $("#updated").textContent = timeStr(s.last_update);

    const sw = $("#toggleBtn");
    sw.classList.toggle("on", on === true);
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

    if (!state.countdownBusy) state.countdown = s.countdown || null;
    state.serverTime = s.server_time || Math.floor(Date.now() / 1000);
    state.serverOffset = state.serverTime - Date.now() / 1000;
    renderCountdown();
  }

  async function togglePower() {
    if (state.toggling) return;
    const sw = $("#toggleBtn");
    const target = !sw.classList.contains("on");
    state.toggling = true;
    sw.disabled = true;
    // Optimistic UI: the plug is fast; don't wait for a cloud round-trip
    // before moving the switch. The backend confirms and clears syncing.
    sw.classList.toggle("on", target);
    $("#powerLabel").textContent = target ? "正在开启…" : "正在关闭…";
    banner("正在同步插座状态…", false);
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
      reconcile(target);
    } catch (e) {
      banner(`操作失败：${e.message}`, true);
      await loadState();
    } finally {
      state.toggling = false;
      sw.disabled = false;
    }
  }

  async function reconcile(target) {
    for (let i = 0; i < 20; i++) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      try {
        const s = await api("api/state");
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
    try {
      const r = await api("api/timers");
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
      return `<div class="timer-item ${enabled ? "" : "disabled"}" data-id="${esc(t.timer_id)}">
        <div class="timer-time">${hh}:${mm}</div>
        <div class="timer-meta">
          <div>${esc(daysLabel(t.repeat))} · ${action}</div>
          <div class="muted">${enabled ? "启用中" : "已停用"}</div>
        </div>
        <div class="timer-actions">
          <button data-act="del">删除</button>
        </div>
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
    const action = Number($("#timerAction").value);
    const enabled = $("#timerEnabled").checked;
    try {
      const r = await api("api/timers", {
        method: "POST",
        body: { time: hh * 60 + mm, repeat: mask, action, enabled },
      });
      state.timers = r.items || [];
      renderTimers();
      $("#timerForm").classList.add("hidden");
      $("#addTimerBtn").classList.remove("hidden");
      banner("");
    } catch (err) {
      banner(`添加定时失败：${err.message}`, true);
    }
  }

  async function timerAction(e) {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const item = btn.closest(".timer-item");
    const id = item?.dataset.id;
    if (!id) return;
    try {
      const r = await api("api/timers/delete", { method: "POST", body: { timer_id: id } });
      state.timers = r.items || [];
      renderTimers();
    } catch (err) {
      banner(`删除定时失败：${err.message}`, true);
    }
  }

  async function loadCountdown() {
    if (state.countdownBusy) return;
    try {
      const r = await api("api/state");
      state.countdown = r.countdown;
      state.serverTime = r.server_time || state.serverTime;
      state.serverOffset = state.serverTime - Date.now() / 1000;
      renderCountdown();
    } catch (_) {}
  }

  function renderCountdown() {
    const box = $("#countdownBox");
    const cd = state.countdown;
    const base = Number(cd?.count || 0);
    const sampled = Number(cd?.sampled_at || 0);
    const now = Date.now() / 1000 + (state.serverOffset || 0);
    let elapsed = 0;
    if (sampled) {
      elapsed = Math.max(0, now - sampled);
    } else if (state.serverTime) {
      elapsed = Math.max(0, now - state.serverTime);
    }
    const count = Math.max(0, Math.floor(base - elapsed));
    if (!count) {
      box.className = "countdown muted";
      box.textContent = "无进行中的倒计时";
      return;
    }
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
    const prev = state.countdown;
    state.countdownBusy = true;
    const optimisticAt = Date.now() / 1000 + (state.serverOffset || 0);
    state.countdown = { count: total, total, action, sampled_at: optimisticAt };
    renderCountdown();
    try {
      const r = await api("api/countdown", { method: "POST", body: { seconds: total, action } });
      state.countdown = r;
      state.countdownBusy = false;
      renderCountdown();
      banner("");
      await loadState();
    } catch (err) {
      state.countdownBusy = false;
      state.countdown = prev;
      renderCountdown();
      banner(`倒计时设置失败：${err.message}`, true);
    }
  }

  async function cancelCountdown() {
    const prev = state.countdown;
    state.countdownBusy = true;
    state.countdown = { count: 0, total: 0, action: 0, sampled_at: Date.now() / 1000 + (state.serverOffset || 0) };
    renderCountdown();
    try {
      const r = await api("api/countdown/delete", { method: "POST", body: {} });
      state.countdown = r;
      state.countdownBusy = false;
      renderCountdown();
      await loadState();
    } catch (err) {
      state.countdownBusy = false;
      state.countdown = prev;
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
      if (state.countdown && Number(state.countdown.count) > 0) renderCountdown();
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
