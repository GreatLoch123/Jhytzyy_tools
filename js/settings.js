(function () {
  window.NetOps = window.NetOps || {};

  let switches = [];
  let runs = [];
  let statusData = {};
  let snapshot = {};
  let discoverySettings = {};
  let topologyRefreshSettings = { interval_seconds: 60 };
  let portFilterGroups = [];
  let portFilterQuery = "";
  let accounts = [];
  let initialized = false;

  function init() {
    if (initialized) return;
    initialized = true;
    document.getElementById("addSwitchBtn").addEventListener("click", () => openSwitchForm());
    document.getElementById("toggleSwitchListBtn").addEventListener("click", toggleSwitchList);
    document.getElementById("togglePortFilterListBtn").addEventListener("click", togglePortFilterList);
    document.getElementById("collectAllBtn").addEventListener("click", () => triggerCollect("all"));
    document.getElementById("collectArpBtn").addEventListener("click", () => triggerCollect("arp"));
    document.getElementById("collectMacBtn").addEventListener("click", () => triggerCollect("mac"));
    document.getElementById("saveDiscoveryBtn").addEventListener("click", saveDiscoverySettings);
    document.getElementById("saveTopologyRefreshBtn").addEventListener("click", saveTopologyRefreshSettings);
    document.getElementById("addPortFilterBtn").addEventListener("click", () => openPortFilterForm());
    document.getElementById("importPortFiltersBtn").addEventListener("click", openPortFilterImport);
    document.getElementById("exportPortFiltersBtn").addEventListener("click", exportPortFilters);
    document.getElementById("syncAutoFiltersBtn").addEventListener("click", syncAutoFilters);
    document.getElementById("portFilterSearch").addEventListener("input", (event) => {
      portFilterQuery = event.target.value;
      renderPortFilters();
    });
    document.getElementById("switchTable").addEventListener("click", handleSwitchClick);
    document.getElementById("portFilterList").addEventListener("click", handlePortFilterClick);
    document.getElementById("addAccountBtn").addEventListener("click", () => openAccountForm());
    document.getElementById("accountTable").addEventListener("click", handleAccountClick);
    load();
  }

  async function load() {
    try {
      const [statusResult, switchResult, runResult, snapshotResult, filterResult, discoveryResult, topologyRefreshResult] = await Promise.all([
        NetOps.api("/api/collect/status"),
        NetOps.api("/api/switches"),
        NetOps.api("/api/collect/runs?limit=1"),
        NetOps.api("/api/snapshot/stats"),
        NetOps.api("/api/port-filters"),
        NetOps.api("/api/discovery-settings"),
        NetOps.currentUser?.is_admin ? NetOps.api("/api/topology-settings") : Promise.resolve(null),
      ]);
      statusData = statusResult || {};
      switches = switchResult.items || [];
      runs = runResult.items || [];
      snapshot = snapshotResult || {};
      portFilterGroups = filterResult.groups || [];
      discoverySettings = discoveryResult || {};
      topologyRefreshSettings = topologyRefreshResult || { interval_seconds: 60 };
      render();
      if (NetOps.currentUser?.is_admin) await loadAccounts();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function render() {
    const metaEl = document.getElementById("collectMeta");
    const statsEl = document.getElementById("collectStats");
    const summaryEl = document.getElementById("switchSummary");
    const tableBody = document.getElementById("switchTable");
    const emptyEl = document.getElementById("switchEmpty");
    const runsBody = document.getElementById("collectRunsTable");
    const runsEmpty = document.getElementById("runsEmpty");
    const discoveryEnabled = document.getElementById("discoveryEnabled");
    const discoveryInterval = document.getElementById("discoveryInterval");
    const discoveryStatus = document.getElementById("discoveryStatus");
    const discoveryMeta = document.getElementById("discoveryMeta");
    const isAdmin = Boolean(NetOps.currentUser?.is_admin);
    const topologyRefreshPanel = document.getElementById("topologyRefreshSettingsPanel");
    const topologyRefreshInterval = topologyRefreshSettings.interval_seconds || 60;
    topologyRefreshPanel.hidden = !isAdmin;
    document.getElementById("topologyRefreshInterval").value = topologyRefreshInterval;
    document.getElementById("topologyRefreshStatus").textContent = `每 ${topologyRefreshInterval} 秒`;
    document.getElementById("topologyRefreshStatus").className = "status-badge ok";
    document.getElementById("topologyRefreshMeta").textContent =
      `动态拓扑和 Zabbix 告警每 ${topologyRefreshInterval} 秒自动刷新`;
    document.getElementById("accountManagementPanel").hidden = !isAdmin;

    const enabledCount = switches.filter((item) => item.enabled).length;
    metaEl.textContent = `自动发现：${discoverySettings.enabled ? `每 ${discoverySettings.interval_minutes} 分钟` : "已关闭"} · 最近：${NetOps.esc(
      statusData.lastRuns?.[0]?.started_at || "--",
    )}`;
    discoveryEnabled.checked = Boolean(discoverySettings.enabled);
    discoveryInterval.value = discoverySettings.interval_minutes || 60;
    discoveryStatus.textContent = discoverySettings.enabled ? "已启用" : "已关闭";
    discoveryStatus.className = `status-badge ${discoverySettings.enabled ? "ok" : "muted"}`;
    discoveryMeta.textContent = discoverySettings.enabled
      ? `下次：${discoverySettings.next_run_at || "正在安排"} · 上次完成：${discoverySettings.last_finished_at || "--"}`
      : `上次完成：${discoverySettings.last_finished_at || "--"}`;
    statsEl.innerHTML = `
      <div class="stat-card ${statusData.running ? "accent-coral" : ""}">
        <span class="stat-value">${statusData.running ? "采集中" : "空闲"}</span>
        <span class="stat-label">采集状态</span>
      </div>
      <div class="stat-card"><span class="stat-value">${switches.length}</span><span class="stat-label">交换机总数</span></div>
      <div class="stat-card accent-green"><span class="stat-value">${enabledCount}</span><span class="stat-label">已启用</span></div>
      <div class="stat-card accent-cyan"><span class="stat-value">${snapshot.arpRows ?? 0}</span><span class="stat-label">ARP 记录</span></div>
      <div class="stat-card accent-amber"><span class="stat-value">${snapshot.macRows ?? 0}</span><span class="stat-label">MAC 记录</span></div>
      <div class="stat-card"><span class="stat-value small">${discoverySettings.enabled ? `${discoverySettings.interval_minutes} 分钟` : "已关闭"}</span><span class="stat-label">自动发现</span></div>
    `;
    summaryEl.textContent = `${switches.length} 台 · 启用 ${enabledCount} 台`;

    if (switches.length === 0) {
      tableBody.innerHTML = "";
      emptyEl.style.display = "block";
    } else {
      emptyEl.style.display = "none";
      tableBody.innerHTML = switches
        .map((item, index) => {
          const previous = switches[index - 1];
          const next = switches[index + 1];
          const canMoveUp = previous && Number(previous.level) === Number(item.level);
          const canMoveDown = next && Number(next.level) === Number(item.level);
          return `
            <tr data-id="${item.id}">
              <td><input data-field="name" class="text-input sm switch-name-input" value="${NetOps.esc(item.name)}" /></td>
              <td><input data-field="ip" class="text-input sm switch-ip-input mono" value="${NetOps.esc(item.ip)}" /></td>
              <td><input data-field="uplink_ip" class="text-input sm switch-ip-input mono" value="${NetOps.esc(item.uplink_ip || "")}" /></td>
              <td><input data-field="uplink_port" class="text-input sm switch-port-input" value="${NetOps.esc(item.uplink_port || "")}" /></td>
              <td><input data-field="level" class="text-input sm switch-level-input" type="number" min="0" max="99" value="${Number(item.level) || 0}" /></td>
              <td>
                <select data-field="status" class="select-input sm">
                  <option value="up" ${item.status !== "down" ? "selected" : ""}>正常</option>
                  <option value="down" ${item.status === "down" ? "selected" : ""}>断开</option>
                </select>
              </td>
              <td>
                <select data-field="role" class="select-input sm">
                  <option value="both" ${item.role === "both" ? "selected" : ""}>全部</option>
                  <option value="core" ${item.role === "core" ? "selected" : ""}>核心</option>
                  <option value="access" ${item.role === "access" ? "selected" : ""}>接入</option>
                </select>
              </td>
              <td><input data-field="snmp_community" class="text-input sm switch-community-input" value="${NetOps.esc(item.snmp_community || "public")}" /></td>
              <td><label class="switch-check"><input type="checkbox" data-field="enabled" ${item.enabled ? "checked" : ""} /></label></td>
              <td>
                <button class="icon-btn sm" type="button" data-action="move-up" title="同层级上移" aria-label="${NetOps.esc(item.name)} 同层级上移" ${canMoveUp ? "" : "disabled"}>
                  <i data-lucide="arrow-up"></i>
                </button>
                <button class="icon-btn sm" type="button" data-action="move-down" title="同层级下移" aria-label="${NetOps.esc(item.name)} 同层级下移" ${canMoveDown ? "" : "disabled"}>
                  <i data-lucide="arrow-down"></i>
                </button>
                <button class="secondary-btn sm" type="button" data-action="save">
                  <i data-lucide="check"></i><span>保存</span>
                </button>
                <button class="secondary-btn sm danger" type="button" data-action="delete">
                  <i data-lucide="trash-2"></i><span>删除</span>
                </button>
              </td>
            </tr>
          `;
        })
        .join("");
    }

    if (runs.length === 0) {
      runsBody.innerHTML = "";
      runsEmpty.style.display = "block";
    } else {
      runsEmpty.style.display = "none";
      const kindLabel = { all: "全部", arp: "ARP", mac: "MAC" };
      const statusLabel = { running: "采集中", ok: "成功", partial: "部分失败" };
      const statusClass = { running: "running", ok: "ok", partial: "warn" };
      runsBody.innerHTML = runs
        .map(
          (run) => `
            <tr>
              <td class="muted">${NetOps.esc(run.started_at || "--")}</td>
              <td>${kindLabel[run.kind] || NetOps.esc(run.kind)}</td>
              <td>${run.switch_count ?? 0}</td>
              <td>${run.success_count ?? 0}</td>
              <td>${run.record_count ?? 0} / ${run.change_count ?? 0}</td>
              <td><span class="status-badge ${statusClass[run.status] || "muted"}">${statusLabel[run.status] || NetOps.esc(run.status)}</span></td>
              <td class="muted fail-cell" title="${NetOps.esc(run.failed || "")}">
                ${run.failed ? NetOps.esc(String(run.failed).split("\n")[0]) : "--"}
              </td>
            </tr>
          `,
        )
        .join("");
    }
    NetOps.refreshIcons();
    renderPortFilters();
  }

  async function loadAccounts() {
    if (!NetOps.currentUser?.is_admin) return;
    try {
      const data = await NetOps.api("/api/accounts");
      accounts = data.items || [];
      renderAccounts();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function renderAccounts() {
    const body = document.getElementById("accountTable");
    const empty = document.getElementById("accountEmpty");
    if (!accounts.length) {
      body.innerHTML = "";
      empty.style.display = "block";
      return;
    }
    empty.style.display = "none";
    body.innerHTML = accounts.map((account) => {
      const modules = account.is_admin
        ? "全部模块"
        : account.permissions.map((key) => NetOps.moduleLabels[key] || key).join("、") || "无";
      return `
        <tr data-id="${account.id}">
          <td><strong>${NetOps.esc(account.username)}</strong></td>
          <td>${account.is_admin ? "管理员" : "普通账号"}</td>
          <td>${NetOps.esc(modules)}</td>
          <td><span class="status-badge ${account.enabled ? "ok" : "muted"}">${account.enabled ? "启用" : "停用"}</span></td>
          <td>
            <button class="secondary-btn sm" type="button" data-action="edit"><i data-lucide="pencil"></i><span>编辑</span></button>
            <button class="secondary-btn sm danger" type="button" data-action="delete"><i data-lucide="trash-2"></i><span>删除</span></button>
          </td>
        </tr>
      `;
    }).join("");
    NetOps.refreshIcons();
  }

  function handleAccountClick(event) {
    const button = event.target.closest("button[data-action]");
    const row = button?.closest("tr[data-id]");
    if (!button || !row) return;
    const account = accounts.find((item) => item.id === Number(row.dataset.id));
    if (!account) return;
    if (button.dataset.action === "edit") openAccountForm(account);
    if (button.dataset.action === "delete") deleteAccount(account);
  }

  function openAccountForm(account) {
    const moduleFields = Object.entries(NetOps.moduleLabels).map(([key, label]) => {
      const checked = account && (account.is_admin || account.permissions.includes(key)) ? "checked" : "";
      return `
        <label class="checkbox-line"><input type="checkbox" data-permission="${key}" ${checked} /><span>${NetOps.esc(label)}</span></label>
      `;
    }).join("");
    NetOps.modal.open({
      title: account ? "编辑账号" : "添加账号",
      body: `
        <div class="form-grid">
          <label><span>账号</span><input id="accountUsername" type="text" minlength="2" maxlength="64" value="${NetOps.esc(account?.username || "")}" /></label>
          <label><span>${account ? "重设密码（留空则不修改）" : "初始密码"}</span><input id="accountPassword" type="password" autocomplete="new-password" ${account ? "" : "required"} maxlength="256" /></label>
          <label class="checkbox-line"><input id="accountAdmin" type="checkbox" ${account?.is_admin ? "checked" : ""} /><span>管理员（拥有全部模块权限）</span></label>
          <label class="checkbox-line"><input id="accountEnabled" type="checkbox" ${account?.enabled === false ? "" : "checked"} /><span>账号启用</span></label>
          <div class="permission-grid"><strong>允许访问的模块</strong>${moduleFields}</div>
        </div>
      `,
      footer:
        '<button class="ghost-btn" data-action="cancel" type="button">取消</button>' +
        '<button class="primary-btn" data-action="save" type="button"><i data-lucide="check"></i><span>保存</span></button>',
      onMount(dialog) {
        const adminToggle = dialog.querySelector("#accountAdmin");
        const permissionInputs = Array.from(dialog.querySelectorAll("[data-permission]"));
        const syncPermissions = () => permissionInputs.forEach((input) => { input.disabled = adminToggle.checked; });
        adminToggle.addEventListener("change", syncPermissions);
        syncPermissions();
        dialog.querySelector('[data-action="cancel"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="save"]').addEventListener("click", async () => {
          const password = dialog.querySelector("#accountPassword").value;
          const payload = {
            username: dialog.querySelector("#accountUsername").value.trim(),
            password,
            is_admin: adminToggle.checked,
            enabled: dialog.querySelector("#accountEnabled").checked,
            permissions: permissionInputs.filter((input) => input.checked).map((input) => input.dataset.permission),
          };
          if (!payload.username || (!account && !password)) {
            NetOps.toast("请填写账号和密码", "warn");
            return;
          }
          try {
            if (account) {
              await NetOps.api(`/api/accounts/${account.id}`, { method: "PUT", body: JSON.stringify(payload) });
            } else {
              await NetOps.api("/api/accounts", { method: "POST", body: JSON.stringify(payload) });
            }
            NetOps.modal.close();
            if (account && account.id === NetOps.currentUser?.id) {
              window.location.reload();
              return;
            }
            await loadAccounts();
            NetOps.toast("账号已保存");
          } catch (err) {
            NetOps.toast(err.message, "error");
          }
        });
      },
    });
  }

  async function deleteAccount(account) {
    const ok = await NetOps.modal.confirm(`确定删除账号“${account.username}”？`, "删除账号");
    if (!ok) return;
    try {
      await NetOps.api(`/api/accounts/${account.id}`, { method: "DELETE" });
      await loadAccounts();
      NetOps.toast("账号已删除");
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  async function saveDiscoverySettings() {
    const interval = Number(document.getElementById("discoveryInterval").value);
    const enabled = document.getElementById("discoveryEnabled").checked;
    if (!Number.isInteger(interval) || interval < 5 || interval > 10080) {
      NetOps.toast("采集间隔需为 5 到 10080 分钟之间的整数", "warn");
      return;
    }
    try {
      const result = await NetOps.api("/api/discovery-settings", {
        method: "POST", body: JSON.stringify({ enabled, interval_minutes: interval }),
      });
      discoverySettings = result || {};
      NetOps.toast(enabled ? `自动发现已启用，每 ${interval} 分钟采集一次` : "自动发现已关闭");
      render();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  async function saveTopologyRefreshSettings() {
    const interval = Number(document.getElementById("topologyRefreshInterval").value);
    if (!Number.isInteger(interval) || interval < 15 || interval > 3600) {
      NetOps.toast("自动刷新间隔需为 15 到 3600 秒之间的整数", "warn");
      return;
    }
    try {
      topologyRefreshSettings = await NetOps.api("/api/topology-settings", {
        method: "POST",
        body: JSON.stringify({ interval_seconds: interval }),
      });
      document.getElementById("topologyRefreshStatus").textContent = `每 ${interval} 秒`;
      document.getElementById("topologyRefreshStatus").className = "status-badge ok";
      document.getElementById("topologyRefreshMeta").textContent =
        `动态拓扑和 Zabbix 告警每 ${interval} 秒自动刷新`;
      window.dispatchEvent(new CustomEvent("netops:topology-refresh-settings", {
        detail: topologyRefreshSettings,
      }));
      NetOps.toast(`拓扑与 Zabbix 自动刷新间隔已设为 ${interval} 秒`);
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function renderPortFilters() {
    const listEl = document.getElementById("portFilterList");
    const emptyEl = document.getElementById("portFilterEmpty");
    const summaryEl = document.getElementById("portFilterSummary");
    const query = portFilterQuery.trim().toLowerCase();
    const total = portFilterGroups.reduce((sum, group) => sum + group.port_filters.length, 0);
    summaryEl.textContent = `${total} 条排除规则`;

    const groups = portFilterGroups
      .filter((group) => {
        if (!query) return true;
        return (
          `${group.switch_name} ${group.switch_ip} ${group.port_filters
            .map((item) => item.port_name)
            .join(" ")}`.toLowerCase().includes(query)
        );
      })
      .filter((group) => group.port_filters.length > 0);

    if (groups.length === 0) {
      listEl.innerHTML = "";
      emptyEl.style.display = "block";
      NetOps.refreshIcons();
      return;
    }
    emptyEl.style.display = "none";

    listEl.innerHTML = groups
      .map(
        (group) => `
          <div class="port-filter-group">
            <div class="port-filter-group-head">
              <strong>${NetOps.esc(group.switch_name || group.switch_ip)}</strong>
              <span class="mono">${NetOps.esc(group.switch_ip)}</span>
              <span class="muted">${group.port_filters.length} 个端口</span>
            </div>
            <div class="port-filter-tags">
              ${group.port_filters
                .map(
                  (item) => `
                    <span class="port-filter-tag ${item.auto_generated ? "auto" : ""}">
                      <span class="mono">${NetOps.esc(item.port_name)}</span>
                      <small>${NetOps.esc(item.reason || (item.auto_generated ? "自动排除" : "手动排除"))}</small>
                      <button class="icon-btn sm" type="button" data-action="edit" data-id="${item.id}" title="编辑">
                        <i data-lucide="pencil"></i>
                      </button>
                      <button class="icon-btn sm danger" type="button" data-action="delete" data-id="${item.id}" title="删除">
                        <i data-lucide="x"></i>
                      </button>
                    </span>
                  `,
                )
                .join("")}
            </div>
          </div>
        `,
      )
      .join("");
    NetOps.refreshIcons();
  }

  function handlePortFilterClick(event) {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const id = Number(button.dataset.id);
    let item = null;
    portFilterGroups.forEach((group) => {
      const found = group.port_filters.find((entry) => entry.id === id);
      if (found) item = { ...found, switch_name: group.switch_name };
    });
    if (!item) return;
    if (button.dataset.action === "edit") openPortFilterForm(item);
    if (button.dataset.action === "delete") deletePortFilter(item);
  }

  function openPortFilterForm(item) {
    NetOps.modal.open({
      title: item ? "编辑排除端口" : "添加排除端口",
      body: `
        <div class="form-grid">
          <label><span>交换机</span>
            <select id="pfSwitch">
              ${switches
                .map(
                  (sw) =>
                    `<option value="${NetOps.esc(sw.ip)}" ${item?.switch_ip === sw.ip ? "selected" : ""}>${NetOps.esc(sw.name)} (${NetOps.esc(sw.ip)})</option>`,
                )
                .join("")}
            </select>
          </label>
          <label><span>端口</span><input id="pfPort" type="text" placeholder="例如 GigabitEthernet1/0/10" value="${NetOps.esc(item?.port_name || "")}" /></label>
          <label class="full"><span>原因</span><input id="pfReason" type="text" placeholder="例如 下联交换机口 / 级联口" value="${NetOps.esc(item?.reason || "")}" /></label>
        </div>
      `,
      footer:
        '<button class="ghost-btn" data-action="cancel" type="button">取消</button>' +
        '<button class="primary-btn" data-action="save" type="button"><i data-lucide="check"></i><span>保存</span></button>',
      onMount(dialog) {
        dialog.querySelector('[data-action="cancel"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="save"]').addEventListener("click", async () => {
          const payload = {
            switch_ip: dialog.querySelector("#pfSwitch").value,
            port_name: dialog.querySelector("#pfPort").value.trim(),
            reason: dialog.querySelector("#pfReason").value.trim(),
          };
          if (!payload.port_name) {
            NetOps.toast("端口不能为空", "warn");
            return;
          }
          try {
            if (item) {
              await NetOps.api(`/api/port-filters/${item.id}`, { method: "PUT", body: JSON.stringify(payload) });
            } else {
              await NetOps.api("/api/port-filters", { method: "POST", body: JSON.stringify(payload) });
            }
            NetOps.modal.close();
            NetOps.toast("已保存");
            load();
          } catch (err) {
            NetOps.toast(err.message, "error");
          }
        });
      },
    });
  }

  async function deletePortFilter(item) {
    const ok = await NetOps.modal.confirm(`删除端口 ${item.port_name} 的排除规则？`, "删除排除规则");
    if (!ok) return;
    try {
      await NetOps.api(`/api/port-filters/${item.id}`, { method: "DELETE" });
      NetOps.toast("已删除");
      load();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  async function syncAutoFilters() {
    try {
      const result = await NetOps.api("/api/port-filters/sync-auto", { method: "POST", body: "{}" });
      NetOps.toast(`自动补全完成：新增 ${result.added ?? 0} 条`);
      load();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  async function exportPortFilters() {
    try {
      const data = await NetOps.api("/api/port-filters/export");
      const rows = data.items || [];
      NetOps.downloadCsv(
        `端口排除清单_${new Date().toISOString().slice(0, 10)}.csv`,
        ["交换机IP", "端口", "原因", "自动生成", "更新时间"],
        rows.map((item) => [item.switch_ip, item.port_name, item.reason, item.auto_generated ? "是" : "否", item.updated_at]),
      );
      NetOps.toast(`已导出 ${rows.length} 条规则`);
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function openPortFilterImport() {
    NetOps.modal.open({
      title: "导入端口排除清单",
      body: `
        <div class="form-grid single">
          <label><span>文件</span><input id="pfImportFile" type="file" accept=".csv,.txt,.xlsx" /></label>
          <p class="panel-hint">表头需包含“交换机IP”和“端口”；“原因”为可选列。可先导出清单后编辑再导入。</p>
        </div>
      `,
      footer:
        '<button class="ghost-btn" data-action="cancel" type="button">取消</button>' +
        '<button class="primary-btn" data-action="import" type="button"><i data-lucide="upload"></i><span>导入</span></button>',
      onMount(dialog) {
        dialog.querySelector('[data-action="cancel"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="import"]').addEventListener("click", async () => {
          const file = dialog.querySelector("#pfImportFile").files?.[0];
          if (!file) {
            NetOps.toast("请选择导入文件", "warn");
            return;
          }
          try {
            const result = await NetOps.api("/api/port-filters/import", {
              method: "POST", raw: true, headers: { "Content-Type": "application/octet-stream", "X-Filename": file.name }, body: file,
            });
            NetOps.modal.close();
            NetOps.toast(`导入完成：新增 ${result.imported ?? 0}，更新 ${result.updated ?? 0}，跳过 ${result.skipped ?? 0}`);
            load();
          } catch (err) {
            NetOps.toast(err.message, "error");
          }
        });
      },
    });
  }

  function handleSwitchClick(event) {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const row = button.closest("tr");
    const id = Number(row.dataset.id);
    if (button.dataset.action === "move-up" || button.dataset.action === "move-down") {
      reorderSwitch(id, button.dataset.action === "move-up" ? -1 : 1);
      return;
    }
    if (button.dataset.action === "delete") {
      deleteSwitch(id, row.querySelector('[data-field="name"]')?.value || "该交换机");
      return;
    }
    if (button.dataset.action !== "save") return;
    const payload = {
      name: row.querySelector('[data-field="name"]').value.trim(),
      ip: row.querySelector('[data-field="ip"]').value.trim(),
      uplink_ip: row.querySelector('[data-field="uplink_ip"]').value.trim(),
      uplink_port: row.querySelector('[data-field="uplink_port"]').value.trim(),
      level: Number(row.querySelector('[data-field="level"]').value || 0),
      status: row.querySelector('[data-field="status"]').value,
      role: row.querySelector('[data-field="role"]').value,
      snmp_community: row.querySelector('[data-field="snmp_community"]').value.trim(),
      enabled: row.querySelector('[data-field="enabled"]').checked,
    };
    NetOps.api(`/api/switches/${id}`, { method: "PUT", body: JSON.stringify(payload) })
      .then(() => {
        NetOps.toast("已保存");
        load();
      })
      .catch((err) => NetOps.toast(err.message, "error"));
  }

  async function reorderSwitch(id, direction) {
    const current = switches.find((item) => Number(item.id) === id);
    if (!current) return;
    const levelItems = switches.filter((item) => Number(item.level) === Number(current.level));
    const currentIndex = levelItems.findIndex((item) => Number(item.id) === id);
    const targetIndex = currentIndex + direction;
    if (targetIndex < 0 || targetIndex >= levelItems.length) return;
    [levelItems[currentIndex], levelItems[targetIndex]] = [levelItems[targetIndex], levelItems[currentIndex]];
    try {
      await NetOps.api("/api/switches/reorder", {
        method: "POST",
        body: JSON.stringify({ ids: levelItems.map((item) => item.id) }),
      });
      NetOps.toast("拓扑顺序已保存");
      await load();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  async function deleteSwitch(id, name) {
    const ok = await NetOps.modal.confirm(`删除采集清单中的“${name}”？对应端口排除规则也会删除，历史采集数据保留。`, "删除采集对象");
    if (!ok) return;
    try {
      await NetOps.api(`/api/switches/${id}`, { method: "DELETE" });
      NetOps.toast("已删除采集对象");
      load();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function toggleSwitchList() {
    toggleSettingsSection("toggleSwitchListBtn", "switchListContent", "交换机清单");
  }

  function togglePortFilterList() {
    toggleSettingsSection("togglePortFilterListBtn", "portFilterContent", "端口排除清单");
  }

  function toggleSettingsSection(buttonId, contentId, title) {
    const content = document.getElementById(contentId);
    const button = document.getElementById(buttonId);
    const expanded = button.getAttribute("aria-expanded") === "true";
    button.setAttribute("aria-expanded", String(!expanded));
    const label = `${expanded ? "展开" : "折叠"}${title}`;
    button.title = label;
    button.setAttribute("aria-label", label);
    content.hidden = expanded;
  }

  function openSwitchForm() {
    NetOps.modal.open({
      title: "新增交换机",
      body: `
        <div class="form-grid">
          <label><span>交换机名称</span><input id="switchName" type="text" required /></label>
          <label><span>IP 地址</span><input id="switchIp" type="text" placeholder="例如 192.168.1.10" required /></label>
          <label><span>上联交换机 IP（可选）</span><input id="switchUplinkIp" type="text" /></label>
          <label><span>上联端口（可选）</span><input id="switchUplinkPort" type="text" placeholder="例如 GigabitEthernet1/0/48" /></label>
          <label><span>层级（0 表示自动推断）</span><input id="switchLevel" type="number" min="0" max="99" value="0" /></label>
          <label><span>静态链路状态</span><select id="switchStatus"><option value="up">正常</option><option value="down">断开</option></select></label>
          <label><span>采集角色</span><select id="switchRole"><option value="both">全部</option><option value="core">核心</option><option value="access">接入</option></select></label>
          <label><span>SNMP 团体名</span><input id="switchCommunity" type="text" value="public" /></label>
          <label class="checkbox-line"><input id="switchEnabled" type="checkbox" checked /><span>启用采集</span></label>
        </div>
      `,
      footer:
        '<button class="ghost-btn" data-action="cancel" type="button">取消</button>' +
        '<button class="primary-btn" data-action="save" type="button"><i data-lucide="check"></i><span>添加</span></button>',
      onMount(dialog) {
        dialog.querySelector('[data-action="cancel"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="save"]').addEventListener("click", async () => {
          const payload = {
            name: dialog.querySelector("#switchName").value.trim(),
            ip: dialog.querySelector("#switchIp").value.trim(),
            uplink_ip: dialog.querySelector("#switchUplinkIp").value.trim(),
            uplink_port: dialog.querySelector("#switchUplinkPort").value.trim(),
            level: Number(dialog.querySelector("#switchLevel").value || 0),
            status: dialog.querySelector("#switchStatus").value,
            role: dialog.querySelector("#switchRole").value,
            snmp_community: dialog.querySelector("#switchCommunity").value.trim(),
            enabled: dialog.querySelector("#switchEnabled").checked,
          };
          try {
            await NetOps.api("/api/switches", { method: "POST", body: JSON.stringify(payload) });
            NetOps.modal.close();
            NetOps.toast("交换机已添加");
            load();
          } catch (err) {
            NetOps.toast(err.message, "error");
          }
        });
      },
    });
  }

  function triggerCollect(kind) {
    NetOps.api(`/api/collect/now?kind=${kind}`, { method: "POST", body: "{}" })
      .then(() => {
        NetOps.toast("采集任务已启动", "warn");
        pollRunning();
      })
      .catch((err) => NetOps.toast(err.message, "error"));
  }

  async function pollRunning() {
    for (let attempt = 0; attempt < 60; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 3000));
      try {
        const status = await NetOps.api("/api/collect/status");
        if (!status.running) {
          load();
          return;
        }
      } catch (err) {
        return;
      }
    }
    load();
  }

  NetOps.initSettings = init;
  NetOps.refreshSettings = load;
})();
