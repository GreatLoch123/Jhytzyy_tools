(function () {
  const viewNames = ["topology", "navs", "locate", "remote", "settings"];
  const viewLabels = {
    topology: "动态拓扑",
    navs: "网址导航",
    locate: "IP 定位",
    remote: "远程检测",
    settings: "采集设置",
  };
  const initialized = {};
  const sections = Array.from(document.querySelectorAll(".view"));
  const navButtons = Array.from(document.querySelectorAll(".nav-item[data-view]"));
  let currentView = "topology";
  let collectPolling = false;
  let pollingStarted = false;

  function canAccess(view) {
    const user = NetOps.currentUser;
    return Boolean(user && (user.is_admin || (user.permissions || []).includes(view)));
  }

  function showAuthGate(setup, message = "") {
    NetOps.currentUser = null;
    NetOps.csrfToken = "";
    collectPolling = false;
    const gate = document.getElementById("authGate");
    const title = setup ? "初始化管理账号" : "登录医院网络综合管理台";
    const intro = setup
      ? "首次使用请创建管理员账号。管理员可以创建账号并分配模块访问权限。"
      : "请输入管理员或已分配权限的账号。";
    gate.innerHTML = `
      <section class="auth-card" role="dialog" aria-modal="true" aria-labelledby="authTitle">
        <div class="auth-brand"><span class="brand-mark">网</span><span>医院网络综合管理台</span></div>
        <h1 id="authTitle">${title}</h1>
        <p class="auth-intro">${intro}</p>
        <form id="authForm" class="auth-form">
          <label><span>账号</span><input id="authUsername" name="username" autocomplete="username" required minlength="2" maxlength="64" /></label>
          <label><span>密码</span><input id="authPassword" name="password" type="password" autocomplete="${setup ? "new-password" : "current-password"}" required maxlength="256" /></label>
          ${setup ? '<label><span>确认密码</span><input id="authPasswordConfirm" type="password" autocomplete="new-password" required maxlength="256" /></label>' : ""}
          <p id="authError" class="auth-error" role="alert">${NetOps.esc(message)}</p>
          <button class="primary-btn auth-submit" type="submit">${setup ? "创建管理员" : "登录"}</button>
        </form>
      </section>
    `;
    gate.hidden = false;
    const form = gate.querySelector("#authForm");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const username = gate.querySelector("#authUsername").value.trim();
      const password = gate.querySelector("#authPassword").value;
      if (setup && password !== gate.querySelector("#authPasswordConfirm").value) {
        gate.querySelector("#authError").textContent = "两次输入的密码不一致";
        return;
      }
      const submit = form.querySelector("button[type=submit]");
      submit.disabled = true;
      gate.querySelector("#authError").textContent = "";
      try {
        const result = await NetOps.api(setup ? "/api/auth/setup" : "/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username, password }),
        });
        enterApp(result.user, result.csrf_token);
      } catch (err) {
        gate.querySelector("#authError").textContent = err.message;
        submit.disabled = false;
      }
    });
    gate.querySelector("#authUsername").focus();
  }

  function activate(view) {
    if (!viewNames.includes(view) || !canAccess(view)) return;
    currentView = view;
    sections.forEach((section) => section.classList.toggle("active", section.id === `view-${view}`));
    navButtons.forEach((button) => button.classList.toggle("active", button.dataset.view === view));
    if (!initialized[view]) {
      initialized[view] = true;
      if (view === "topology") NetOps.initTopology();
      if (view === "navs") NetOps.initNavs();
      if (view === "locate") NetOps.initLocate();
      if (view === "remote") NetOps.initRemote();
      if (view === "settings") NetOps.initSettings();
    } else {
      if (view === "navs") NetOps.refreshNavs();
      if (view === "locate") NetOps.refreshLocate();
      if (view === "remote") NetOps.refreshRemote();
      if (view === "settings") NetOps.refreshSettings();
    }
    NetOps.refreshIcons();
    window.history.replaceState(null, "", `#${view}`);
  }

  function updateCollectStatus() {
    if (!collectPolling) return;
    NetOps.api("/api/collect/status")
      .then((status) => {
        const pill = document.getElementById("collectStatus");
        const label = pill.querySelector("b");
        const last = status.lastRuns && status.lastRuns[0];
        pill.classList.toggle("running", Boolean(status.running));
        if (status.running) label.textContent = "采集中";
        else if (last) label.textContent = `最近 ${String(last.started_at).slice(5, 16)}`;
        else label.textContent = "未采集";
      })
      .catch(() => {});
  }

  function enterApp(user, csrfToken) {
    NetOps.currentUser = user;
    NetOps.csrfToken = csrfToken || "";
    document.getElementById("authGate").hidden = true;
    document.getElementById("accountBadge").hidden = false;
    document.getElementById("accountName").textContent = `${user.username}${user.is_admin ? " · 管理员" : ""}`;
    navButtons.forEach((button) => {
      button.hidden = !canAccess(button.dataset.view);
    });
    collectPolling = true;
    document.getElementById("logoutBtn").onclick = async () => {
      try {
        await NetOps.api("/api/auth/logout", { method: "POST", body: "{}" });
      } catch (err) {
        // Expired sessions are cleared by the login screen as well.
      }
      document.getElementById("accountBadge").hidden = true;
      showAuthGate(false);
    };

    const allowed = viewNames.filter(canAccess);
    const requested = window.location.hash.slice(1);
    const firstView = viewNames.includes(requested) && canAccess(requested) ? requested : allowed[0];
    activate(firstView);
    updateCollectStatus();
    if (!pollingStarted) {
      pollingStarted = true;
      window.setInterval(updateCollectStatus, 15000);
    }
  }

  navButtons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.view));
  });

  window.addEventListener("netops:unauthorized", () => {
    document.getElementById("accountBadge").hidden = true;
    showAuthGate(false, "登录已过期，请重新登录");
  });

  NetOps.moduleLabels = viewLabels;
  NetOps.canAccess = canAccess;

  NetOps.api("/api/auth/status")
    .then((state) => {
      if (state.setup_required) showAuthGate(true);
      else if (!state.authenticated) showAuthGate(false);
      else enterApp(state.user, state.csrf_token);
    })
    .catch((err) => showAuthGate(false, `无法连接服务：${err.message}`));
})();
