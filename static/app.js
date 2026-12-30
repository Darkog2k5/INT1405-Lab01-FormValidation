/**
 * Frontend Application Controller for INT1405 Lab 01
 * Điều phối giao diện, đo thời gian phản hồi thực tế bằng performance.now(),
 * và minh họa 3 luồng: Split Layout, Server-Only, và Security Bypass/Tampering.
 */

(function () {
  "use strict";

  const FIELDS = ["username", "email", "password", "confirm_password", "age", "phone"];

  const state = {
    latencyMs: 800,
    history: [],
    savedRtts: 0,
    serverInvalidTimes: [],
    clientInvalidTimes: [],
    validCounter: 1,
  };

  const els = {
    slider: document.getElementById("latencySlider"),
    latencyValue: document.getElementById("latencyValue"),
    form: document.getElementById("registrationForm"),
    resultBanner: document.getElementById("resultBanner"),
    resultTitle: document.getElementById("resultTitle"),
    resultMessage: document.getElementById("resultMessage"),
    resultMeta: document.getElementById("resultMeta"),
    kpiLastTime: document.getElementById("kpiLastTime"),
    kpiSavedRtt: document.getElementById("kpiSavedRtt"),
    kpiAvgServerErr: document.getElementById("kpiAvgServerErr"),
    kpiAvgClientErr: document.getElementById("kpiAvgClientErr"),
    deltaSummary: document.getElementById("deltaSummary"),
    historyBody: document.getElementById("historyBody"),
    userList: document.getElementById("userList"),
    userCount: document.getElementById("userCount"),
    btnSplit: document.getElementById("btnSubmitSplit"),
    btnServerOnly: document.getElementById("btnSubmitServerOnly"),
    btnBypassJs: document.getElementById("btnBypassJs"),
  };

  function getFormData() {
    const data = {};
    for (const f of FIELDS) {
      data[f] = document.getElementById(f).value;
    }
    return data;
  }

  function clearFieldErrors() {
    for (const f of FIELDS) {
      document.getElementById(f).classList.remove("input-error");
      document.getElementById(`err-${f}`).textContent = "";
    }
  }

  function showFieldErrors(errors) {
    clearFieldErrors();
    for (const [field, msg] of Object.entries(errors || {})) {
      const input = document.getElementById(field);
      const errEl = document.getElementById(`err-${field}`);
      if (input) input.classList.add("input-error");
      if (errEl) errEl.textContent = msg;
    }
  }

  function showBanner(type, title, message, metaText) {
    els.resultBanner.className = `result-banner ${type}`;
    els.resultTitle.textContent = title;
    els.resultMessage.textContent = message;
    els.resultMeta.textContent = metaText;
  }

  function setBusy(busy) {
    els.btnSplit.disabled = busy;
    els.btnServerOnly.disabled = busy;
    els.btnBypassJs.disabled = busy;
  }

  function avg(arr) {
    if (!arr.length) return null;
    return arr.reduce((a, b) => a + b, 0) / arr.length;
  }

  function updateMetrics(lastTotalMs) {
    els.kpiLastTime.textContent = `${lastTotalMs.toFixed(2)} ms`;
    els.kpiSavedRtt.textContent = `${state.savedRtts} lượt`;

    const avgServer = avg(state.serverInvalidTimes);
    const avgClient = avg(state.clientInvalidTimes);

    els.kpiAvgServerErr.textContent = avgServer !== null ? `${avgServer.toFixed(1)} ms` : "—";
    els.kpiAvgClientErr.textContent = avgClient !== null ? `${avgClient.toFixed(2)} ms` : "—";

    if (avgServer !== null && avgClient !== null) {
      const delta = avgServer - avgClient;
      const reductionPct = avgServer > 0 ? ((delta / avgServer) * 100).toFixed(2) : "0.00";
      els.deltaSummary.innerHTML =
        `Độ chênh lệch hiệu năng cho dữ liệu lỗi: <strong>Δt = ${delta.toFixed(2)} ms</strong> ` +
        `(giảm <strong>${reductionPct}%</strong> thời gian chờ và <strong>100%</strong> lưu lượng WAN).`;
    }
  }

  function renderHistory() {
    if (!state.history.length) {
      els.historyBody.innerHTML = `<tr><td colspan="8" class="muted center">Chưa có lượt gửi nào.</td></tr>`;
      return;
    }
    els.historyBody.innerHTML = state.history
      .map((item, idx) => {
        const tagCls =
          item.kind === "ok" ? "tag-ok" : item.kind === "local" ? "tag-local" : "tag-err";
        return `
          <tr>
            <td>${state.history.length - idx}</td>
            <td>${item.modeLabel}</td>
            <td>${item.layer}</td>
            <td><span class="tag ${tagCls}">${item.statusText}</span></td>
            <td>${item.clientMs.toFixed(2)}</td>
            <td>${item.networkMs.toFixed(2)}</td>
            <td><strong>${item.totalMs.toFixed(2)}</strong></td>
            <td>${item.note}</td>
          </tr>
        `;
      })
      .join("");
  }

  function addHistory(entry) {
    state.history.unshift(entry);
    if (state.history.length > 25) state.history.pop();
    updateMetrics(entry.totalMs);
    renderHistory();
  }

  async function refreshUsers() {
    try {
      const res = await fetch("/api/v1/users");
      const json = await res.json();
      const users = json.users || [];
      els.userCount.textContent = String(users.length);
      if (!users.length) {
        els.userList.innerHTML = `<li class="muted">Chưa có tài khoản nào được đăng ký.</li>`;
        return;
      }
      els.userList.innerHTML = users
        .map(
          (u) =>
            `<li><strong>${u.username}</strong> — ${u.email} (Tuổi: ${u.age}, SĐT: ${u.phone})</li>`
        )
        .join("");
    } catch (_) {
      // ignore transient UI error
    }
  }

  async function postToServer(endpoint, payload, clientValidated) {
    const t0 = performance.now();
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Simulated-Latency-Ms": String(state.latencyMs),
        "X-Client-Validated": clientValidated ? "true" : "false",
      },
      body: JSON.stringify(payload),
    });
    const networkMs = performance.now() - t0;
    const body = await res.json();
    return { status: res.status, body, networkMs };
  }

  // Luồng 1: Split Layout (Client Validation -> Server Authoritative Re-Validation)
  async function handleSplitSubmit() {
    clearFieldErrors();
    const payload = getFormData();
    const clientCheck = window.ClientValidator.validateRegistrationClient(payload);

    if (!clientCheck.isValid) {
      showFieldErrors(clientCheck.errors);
      state.savedRtts += 1;
      state.clientInvalidTimes.push(clientCheck.elapsedMs);
      showBanner(
        "client-err",
        "Chặn lỗi tức thì tại Client (Latency Hiding — 0 WAN RTT)",
        "JavaScript đã phát hiện lỗi định dạng cục bộ ngay trên trình duyệt. Không có gói tin nào bị gửi qua mạng WAN.",
        `client_validation=${clientCheck.elapsedMs.toFixed(3)} ms | network_rtt=0.00 ms | bytes_sent=0 B`
      );
      addHistory({
        modeLabel: "Split Layout",
        layer: "Client JS (Local)",
        statusText: "Blocked Locally",
        kind: "local",
        clientMs: clientCheck.elapsedMs,
        networkMs: 0,
        totalMs: clientCheck.elapsedMs,
        note: `Tiết kiệm 1 WAN RTT (~${state.latencyMs} ms)`,
      });
      return;
    }

    setBusy(true);
    try {
      const { status, body, networkMs } = await postToServer(
        "/api/v1/register/split-layout",
        payload,
        true
      );
      const totalMs = clientCheck.elapsedMs + networkMs;

      if (body.ok) {
        showBanner(
          "success",
          `Đăng ký thành công (HTTP ${status})`,
          body.message,
          `client_js=${clientCheck.elapsedMs.toFixed(2)} ms | network_rtt=${networkMs.toFixed(1)} ms | revalidated_on_server=${body.revalidated_on_server}`
        );
        addHistory({
          modeLabel: "Split Layout",
          layer: "Client + Server",
          statusText: `HTTP ${status} Created`,
          kind: "ok",
          clientMs: clientCheck.elapsedMs,
          networkMs,
          totalMs,
          note: "Hợp lệ cả Client & Server",
        });
        await refreshUsers();
      } else {
        showFieldErrors(body.errors);
        showBanner(
          "server-err",
          `Server từ chối (HTTP ${status})`,
          body.message,
          `network_rtt=${networkMs.toFixed(1)} ms | revalidated_on_server=${body.revalidated_on_server}`
        );
        addHistory({
          modeLabel: "Split Layout",
          layer: "Server Authoritative",
          statusText: `HTTP ${status}`,
          kind: "err",
          clientMs: clientCheck.elapsedMs,
          networkMs,
          totalMs,
          note: status === 409 ? "Trùng tài khoản (Stateful check)" : "Bị chặn bởi Server",
        });
      }
    } finally {
      setBusy(false);
    }
  }

  // Luồng 2: Server-Only (Truyền thống — Không kiểm tra ở Client)
  async function handleServerOnlySubmit() {
    clearFieldErrors();
    const payload = getFormData();
    setBusy(true);
    try {
      const { status, body, networkMs } = await postToServer(
        "/api/v1/register/server-only",
        payload,
        false
      );
      if (body.ok) {
        showBanner(
          "success",
          `Server-Only: Đăng ký thành công (HTTP ${status})`,
          body.message,
          `network_rtt=${networkMs.toFixed(1)} ms | simulated_wan=${body.simulated_wan_latency_ms} ms`
        );
        addHistory({
          modeLabel: "Server-Only",
          layer: "Server Only",
          statusText: `HTTP ${status} Created`,
          kind: "ok",
          clientMs: 0,
          networkMs,
          totalMs: networkMs,
          note: "Đăng ký hợp lệ qua WAN",
        });
        await refreshUsers();
      } else {
        showFieldErrors(body.errors);
        if (status === 422) {
          state.serverInvalidTimes.push(networkMs);
        }
        showBanner(
          "server-err",
          `Server-Only: Bị phạt độ trễ WAN (HTTP ${status})`,
          `${body.message} Người dùng phải chờ đủ ${networkMs.toFixed(1)} ms mới biết mình nhập sai!`,
          `client_js=0.00 ms | network_rtt=${networkMs.toFixed(1)} ms | simulated_wan=${body.simulated_wan_latency_ms} ms`
        );
        addHistory({
          modeLabel: "Server-Only",
          layer: "Server Only",
          statusText: `HTTP ${status} Error`,
          kind: "err",
          clientMs: 0,
          networkMs,
          totalMs: networkMs,
          note: "Tốn 1 WAN RTT vô ích cho dữ liệu lỗi",
        });
      }
    } finally {
      setBusy(false);
    }
  }

  // Luồng 3: Giả lập Bypass Client JS (Chứng minh Server Security Re-Validation)
  async function handleBypassJsSubmit() {
    clearFieldErrors();
    const payload = getFormData();
    setBusy(true);
    try {
      const { status, body, networkMs } = await postToServer(
        "/api/v1/register/split-layout",
        payload,
        false
      );
      if (!body.ok) {
        showFieldErrors(body.errors);
        showBanner(
          "server-err",
          `Bảo mật thành công: Server chặn request Bypass JS (HTTP ${status})`,
          body.message,
          `client_js=BYPASSED | client_bypass_detected=${body.client_bypass_detected} | revalidated_on_server=${body.revalidated_on_server} | network_rtt=${networkMs.toFixed(1)} ms`
        );
        addHistory({
          modeLabel: "Bypass JS (Tamper)",
          layer: "Server Re-Validation",
          statusText: `HTTP ${status} Blocked`,
          kind: "err",
          clientMs: 0,
          networkMs,
          totalMs: networkMs,
          note: "Server re-validation bảo vệ an toàn",
        });
      } else {
        showBanner(
          "success",
          `Bypass JS nhưng dữ liệu hợp lệ → Server chấp nhận (HTTP ${status})`,
          body.message,
          `revalidated_on_server=${body.revalidated_on_server} | network_rtt=${networkMs.toFixed(1)} ms`
        );
        addHistory({
          modeLabel: "Bypass JS (Valid)",
          layer: "Server Re-Validation",
          statusText: `HTTP ${status} Created`,
          kind: "ok",
          clientMs: 0,
          networkMs,
          totalMs: networkMs,
          note: "Dữ liệu đạt chuẩn sau khi Server kiểm tra lại",
        });
        await refreshUsers();
      }
    } finally {
      setBusy(false);
    }
  }

  // Quick-fill helpers
  function fillForm(values) {
    clearFieldErrors();
    for (const f of FIELDS) {
      document.getElementById(f).value = values[f] ?? "";
    }
  }

  document.getElementById("btnFillInvalid").addEventListener("click", () => {
    fillForm({
      username: "a!",
      email: "sai-dinh-dang-email",
      password: "123",
      confirm_password: "456",
      age: "12",
      phone: "12345",
    });
  });

  document.getElementById("btnFillValid").addEventListener("click", () => {
    const n = state.validCounter++;
    fillForm({
      username: `student_${n}`,
      email: `student${n}@student.ptithcm.edu.vn`,
      password: "Password123",
      confirm_password: "Password123",
      age: "21",
      phone: "0912345678",
    });
  });

  document.getElementById("btnClearForm").addEventListener("click", () => {
    fillForm({});
    els.resultBanner.classList.add("hidden");
  });

  document.getElementById("btnClearLog").addEventListener("click", () => {
    state.history = [];
    state.savedRtts = 0;
    state.serverInvalidTimes = [];
    state.clientInvalidTimes = [];
    els.kpiLastTime.textContent = "—";
    els.kpiSavedRtt.textContent = "0 lượt";
    els.kpiAvgServerErr.textContent = "—";
    els.kpiAvgClientErr.textContent = "—";
    els.deltaSummary.innerHTML =
      'Hãy gửi thử dữ liệu lỗi ở cả chế độ <strong>Server-Only</strong> và <strong>Split Layout</strong> để quan sát độ chênh lệch thời gian (Δt).';
    renderHistory();
  });

  document.getElementById("btnResetUsers").addEventListener("click", async () => {
    await fetch("/api/v1/reset", { method: "POST" });
    await refreshUsers();
  });

  els.slider.addEventListener("input", (e) => {
    state.latencyMs = Number(e.target.value);
    els.latencyValue.textContent = `${state.latencyMs} ms`;
  });

  document.querySelectorAll(".btn-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const val = Number(btn.dataset.latency);
      state.latencyMs = val;
      els.slider.value = String(val);
      els.latencyValue.textContent = `${val} ms`;
    });
  });

  els.btnSplit.addEventListener("click", handleSplitSubmit);
  els.btnServerOnly.addEventListener("click", handleServerOnlySubmit);
  els.btnBypassJs.addEventListener("click", handleBypassJsSubmit);

  // Sync initial latency from server health endpoint
  fetch("/api/v1/health")
    .then((r) => r.json())
    .then((info) => {
      if (typeof info.default_wan_latency_ms === "number") {
        state.latencyMs = info.default_wan_latency_ms;
        els.slider.value = String(state.latencyMs);
        els.latencyValue.textContent = `${state.latencyMs} ms`;
      }
      refreshUsers();
    })
    .catch(() => {});
})();
