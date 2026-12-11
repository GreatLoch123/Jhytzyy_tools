(function () {
  window.NetOps = window.NetOps || {};

  let presets = [];
  let logs = [];
  let running = false;
  let initialized = false;

  function init() {
    if (initialized) return;
    initialized = true;
    document.getElementById("manageRemotePresetsBtn").addEventListener("click", openPresetManager);
    document.getElementById("quickTestBtn").addEventListener("click", quickTest);
    document.getElementById("customTestBtn").addEventListener("click", customTest);
    document.getElementById("portPresets").addEventListener("click", (event) => {
      const chip = event.target.closest("button[data-port]");
      if (!chip) return;
      document.getElementById("testPorts").value = chip.dataset.port;
    });
    loadRemotePresets();
  }

  async function loadRemotePresets() {
    try {
      const data = await NetOps.api("/api/remote-presets");
      presets = data.items || [];
      renderPresets();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function renderPresets() {
    const container = document.getElementById("portPresets");
    const enabled = presets.filter((item) => item.enabled);
    document.getElementById("remotePresetMeta").textContent = `${enabled.length} 个启用项 · 一键检测会检查这些端口`;
    if (!enabled.length) {
      container.innerHTML = '<div class="empty-state small">没有启用的检测项，请点击“管理一键检测项”添加</div>';
      return;
    }
    container.innerHTML = enabled
      .map((item) => `<button data-port="${item.port}" type="button">${NetOps.esc(item.name)} · ${item.port}</button>`)
      .join("");
  }

  function parsePorts(value) {
    return String(value || "")
      .split(/[,，;\s]+/)
      .map((part) => Number(part))
      .filter((port) => Number.isInteger(port) && port > 0 && port <= 65535);
  }

  function serviceName(port) {
    const match = presets.find((item) => item.port === port && item.enabled);
    if (match) return match.name;
    if (port === 445) return "SMB";
    if (port === 21) return "FTP";
    if(port ===3899) return "Radmin"
    return "自定义端口";
  }

  function setTestStatus(text, type = "muted") {
    const badge = document.getElementById("testStatus");
    badge.className = `status-badge ${type}`;
    badge.textContent = text;
  }

  async function runPortTest(host, ports, label) {
    const parsed = [...new Set(ports)];
    if (!host || parsed.length === 0) {
      NetOps.toast("请输入目标地址和端口", "warn");
      return;
    }
    if (running) return;
    running = true;
    setTestStatus("检测中...", "running");
    try {
      const data = await NetOps.api("/api/port-test", {
        method: "POST",
        body: JSON.stringify({ host, ports: parsed, target: label }),
      });
      logs = (data.results || []).map((item) => ({
        ...item,
        service: serviceName(item.port),
        host,
      }));
      renderLogs();
      const openCount = logs.filter((item) => item.result === "open").length;
      setTestStatus(
        `完成 · ${parsed.length} 个端口，${openCount} 个可用`,
        openCount > 0 ? "ok" : "warn",
      );
    } catch (err) {
      setTestStatus("检测失败", "error");
      NetOps.toast(err.message, "error");
    } finally {
      running = false;
    }
  }

  function quickTest() {
    const host = document.getElementById("testHost").value.trim();
    const ports = presets.filter((item) => item.enabled).map((item) => item.port);
    if (ports.length === 0) {
      NetOps.toast("请先在“管理一键检测项”中添加并启用端口", "warn");
      return;
    }
    runPortTest(host, ports, "常用远程检测");
  }

  function customTest() {
    const host = document.getElementById("testHost").value.trim();
    const ports = parsePorts(document.getElementById("testPorts").value);
    if (!host) {
      NetOps.toast("请输入目标地址", "warn");
      return;
    }
    if (ports.length === 0) {
      NetOps.toast("请输入要测试的端口", "warn");
      return;
    }
    runPortTest(host, ports, "自定义端口检测");
  }

  function renderLogs() {
    const body = document.getElementById("portTestResults");
    const empty = document.getElementById("portTestEmpty");
    if (logs.length === 0) {
      body.innerHTML = "";
      empty.style.display = "block";
      return;
    }
    empty.style.display = "none";
    const classMap = { open: "ok", closed: "muted", timeout: "warn", error: "error" };
    const labelMap = { open: "开放", closed: "关闭", timeout: "超时", error: "错误" };
    body.innerHTML = logs
      .map(
        (log) => `
          <tr>
            <td class="mono">${log.port}</td>
            <td>${NetOps.esc(log.service || "--")}</td>
            <td><span class="status-badge ${classMap[log.result] || "muted"}">${labelMap[log.result] || NetOps.esc(log.result)}</span></td>
            <td class="muted">${NetOps.esc(log.detail || "--")}</td>
          </tr>
        `,
      )
      .join("");
  }

  function openPresetManager() {
    const rows = presets.map((item) => `
      <div class="preset-manage-row" data-id="${item.id}">
        <span class="preset-manage-name">${NetOps.esc(item.name)}</span>
        <span class="mono">${item.port}</span>
        <span class="status-badge ${item.enabled ? "ok" : "muted"}">${item.enabled ? "启用" : "停用"}</span>
        <button class="icon-btn sm" type="button" data-action="edit" title="编辑"><i data-lucide="pencil"></i></button>
        <button class="icon-btn sm danger" type="button" data-action="delete" title="删除"><i data-lucide="trash-2"></i></button>
      </div>
    `).join("");
    NetOps.modal.open({
      title: "管理一键检测项",
      body: `<p class="panel-hint">启用的检测项会加入“一键检测常用远程”；点击端口标签可填入自定义检测框。</p>
        <div class="preset-manage-list">${rows || '<div class="empty-state small">尚未添加检测项</div>'}</div>`,
      footer:
        '<button class="ghost-btn" data-action="close" type="button">完成</button>' +
        '<button class="primary-btn" data-action="add" type="button"><i data-lucide="plus"></i><span>添加检测项</span></button>',
      onMount(dialog) {
        dialog.querySelector('[data-action="close"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="add"]').addEventListener("click", () => openPresetForm());
        dialog.querySelector(".preset-manage-list").addEventListener("click", (event) => {
          const button = event.target.closest("button[data-action]");
          if (!button) return;
          const row = button.closest("[data-id]");
          const item = presets.find((entry) => entry.id === Number(row?.dataset.id));
          if (!item) return;
          if (button.dataset.action === "edit") openPresetForm(item);
          if (button.dataset.action === "delete") deletePreset(item);
        });
      },
    });
  }

  function openPresetForm(item) {
    NetOps.modal.open({
      title: item ? "编辑一键检测项" : "添加一键检测项",
      body: `
        <div class="form-grid">
          <label><span>名称</span><input id="presetName" type="text" maxlength="80" value="${NetOps.esc(item?.name || "")}" /></label>
          <label><span>端口</span><input id="presetPort" type="number" min="1" max="65535" value="${item?.port ?? ""}" /></label>
          <label><span>排序</span><input id="presetSort" type="number" value="${item?.sort_order ?? presets.length + 1}" /></label>
          <label class="checkbox-line"><input id="presetEnabled" type="checkbox" ${item?.enabled === false || item?.enabled === 0 ? "" : "checked"} /><span>启用</span></label>
        </div>
      `,
      footer:
        '<button class="ghost-btn" data-action="cancel" type="button">取消</button>' +
        '<button class="primary-btn" data-action="save" type="button"><i data-lucide="check"></i><span>保存</span></button>',
      onMount(dialog) {
        dialog.querySelector('[data-action="cancel"]').addEventListener("click", NetOps.modal.close);
        dialog.querySelector('[data-action="save"]').addEventListener("click", async () => {
          const payload = {
            name: dialog.querySelector("#presetName").value.trim(),
            port: Number(dialog.querySelector("#presetPort").value),
            sort_order: Number(dialog.querySelector("#presetSort").value || 0),
            enabled: dialog.querySelector("#presetEnabled").checked,
          };
          if (!payload.name || !Number.isInteger(payload.port) || payload.port < 1 || payload.port > 65535) {
            NetOps.toast("请填写名称和 1 到 65535 之间的有效端口", "warn");
            return;
          }
          try {
            if (item) {
              await NetOps.api(`/api/remote-presets/${item.id}`, { method: "PUT", body: JSON.stringify(payload) });
            } else {
              await NetOps.api("/api/remote-presets", { method: "POST", body: JSON.stringify(payload) });
            }
            NetOps.modal.close();
            await loadRemotePresets();
            NetOps.toast("检测项已保存");
          } catch (err) {
            NetOps.toast(err.message, "error");
          }
        });
      },
    });
  }

  async function deletePreset(item) {
    const ok = await NetOps.modal.confirm(`删除检测项“${item.name} · ${item.port}”？`, "删除检测项");
    if (!ok) {
      openPresetManager();
      return;
    }
    try {
      await NetOps.api(`/api/remote-presets/${item.id}`, { method: "DELETE" });
      await loadRemotePresets();
      NetOps.toast("检测项已删除");
      openPresetManager();
    } catch (err) {
      NetOps.toast(err.message, "error");
    }
  }

  function refreshRemote() {
    return loadRemotePresets();
  }

  NetOps.initRemote = init;
  NetOps.refreshRemote = refreshRemote;
})();
