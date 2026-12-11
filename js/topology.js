(function () {
  window.NetOps = window.NetOps || {};

  const topologyData = {
    switches: [
      { id: "core-a", name: "Core-A", ip: "10.10.0.1", x: 600, y: 110 },
      { id: "agg-a", name: "Agg-A", ip: "10.10.1.1", x: 330, y: 295 },
      { id: "agg-b", name: "Agg-B", ip: "10.10.2.1", x: 870, y: 295 },
      { id: "edge-a", name: "Edge-A", ip: "10.10.11.1", x: 180, y: 560 },
      { id: "edge-b", name: "Edge-B", ip: "10.10.12.1", x: 470, y: 590 },
      { id: "edge-c", name: "Edge-C", ip: "10.10.21.1", x: 730, y: 590 },
      { id: "edge-d", name: "Edge-D", ip: "10.10.22.1", x: 1020, y: 560 },
    ],
    links: [
      { id: "l1", source: "core-a", target: "agg-a", status: "up", bandwidth: "40G" },
      { id: "l2", source: "core-a", target: "agg-b", status: "up", bandwidth: "40G" },
      { id: "l3", source: "agg-a", target: "agg-b", status: "up", bandwidth: "20G" },
      { id: "l4", source: "agg-a", target: "edge-a", status: "up", bandwidth: "10G" },
      { id: "l5", source: "agg-a", target: "edge-b", status: "down", bandwidth: "10G" },
      { id: "l6", source: "agg-b", target: "edge-c", status: "up", bandwidth: "10G" },
      { id: "l7", source: "agg-b", target: "edge-d", status: "up", bandwidth: "10G" },
    ],
  };

  let initialized = false;

  function createSvgElement(tag, attributes = {}) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, value));
    return element;
  }

  function nodeById(data) {
    return new Map(data.switches.map((item) => [item.id, item]));
  }

  function hasDownLink(data, switchId) {
    return data.links.some(
      (link) => link.status === "down" && (link.source === switchId || link.target === switchId),
    );
  }

  function curvedPath(source, target) {
    const midX = (source.x + target.x) / 2;
    const midY = (source.y + target.y) / 2;
    const dx = target.x - source.x;
    const dy = target.y - source.y;
    const normal = Math.max(Math.min(Math.hypot(dx, dy) * 0.12, 62), 24);
    const controlX = midX - (dy / Math.max(Math.hypot(dx, dy), 1)) * normal;
    const controlY = midY + (dx / Math.max(Math.hypot(dx, dy), 1)) * normal;

    return `M ${source.x} ${source.y} Q ${controlX} ${controlY} ${target.x} ${target.y}`;
  }

  function init() {
    if (initialized) return;
    initialized = true;

    const svg = document.querySelector("#topologySvg");
    const linksLayer = document.querySelector("#linksLayer");
    const nodesLayer = document.querySelector("#nodesLayer");
    const linkList = document.querySelector("#linkList");
    const switchCount = document.querySelector("#switchCount");
    const linkCount = document.querySelector("#linkCount");
    const downCount = document.querySelector("#downCount");
    const downLinkCount = document.querySelector("#downLinkCount");
    const simulateBtn = document.querySelector("#simulateBtn");
    const zabbixStatus = document.querySelector("#zabbixStatus");
    const topologyMeta = document.querySelector("#topologyMeta");
    const reloadBtn = document.querySelector("#reloadTopologyBtn");
    const reloadAlertsBtn = document.querySelector("#reloadAlertsBtn");
    const alertPanel = document.querySelector(".alert-panel");
    const alertViewport = document.querySelector("#alertViewport");
    const alertsContainer = document.querySelector("#zabbixAlerts");
    const catastropheSection = document.querySelector("#catastropheSection");
    const catastropheAlerts = document.querySelector("#catastropheAlerts");
    const disasterCount = document.querySelector("#disasterCount");
    const allAlertCount = document.querySelector("#allAlertCount");
    const disasterFilterCount = document.querySelector("#disasterFilterCount");
    const alertFilterAll = document.querySelector("#alertFilterAll");
    const alertFilterDisaster = document.querySelector("#alertFilterDisaster");
    const alertCount = document.querySelector("#alertCount");
    const alertKpi = document.querySelector("#alertKpi");
    const alertUpdated = document.querySelector("#alertUpdated");

    let currentData = structuredClone(topologyData);
    let loadingTopology = false;
    let loadingAlerts = false;
    let alertAutoScrollTimer = null;
    let topologyRefreshTimer = null;
    let currentAlerts = [];
    let currentAlertFilter = "all";

    function renderLinks(data) {
      const nodes = nodeById(data);
      linksLayer.replaceChildren();

      data.links.forEach((link) => {
        const source = nodes.get(link.source);
        const target = nodes.get(link.target);
        if (!source || !target) return;

        const pathId = `path-${link.id}`;
        const path = createSvgElement("path", {
          id: pathId,
          class: `backbone ${link.status === "down" ? "down" : ""}`,
          d: curvedPath(source, target),
        });

        const packet = createSvgElement("circle", {
          r: link.status === "down" ? 7 : 5,
          class: `packet ${link.status === "down" ? "down" : ""}`,
        });
        const motion = createSvgElement("animateMotion", {
          dur: link.status === "down" ? "1.6s" : "3.2s",
          repeatCount: "indefinite",
          path: curvedPath(source, target),
        });

        packet.appendChild(motion);
        linksLayer.append(path, packet);
      });
    }

    function renderNodes(data) {
      nodesLayer.replaceChildren();

      data.switches.forEach((item) => {
        const isDown = hasDownLink(data, item.id);
        const group = createSvgElement("g", {
          class: `switch-card ${isDown ? "down" : ""}`,
          transform: `translate(${item.x - 94} ${item.y - 58})`,
          role: "img",
          "aria-label": `${item.name}，${item.ip}${isDown ? "，存在断链" : "，链路正常"}`,
        });

        const title = createSvgElement("title");
        title.textContent = `${item.name} · ${item.ip}${isDown ? " · 链路异常" : " · 正常"}`;
        const body = createSvgElement("rect", {
          class: "switch-body",
          width: 188,
          height: 116,
          rx: 12,
        });
        const screen = createSvgElement("rect", {
          class: "switch-screen",
          x: 11,
          y: 9,
          width: 166,
          height: 54,
          rx: 7,
        });
        const label = createSvgElement("text", {
          class: "switch-label",
          x: 94,
          y: 34,
          "text-anchor": "middle",
        });
        const ip = createSvgElement("text", {
          class: "switch-ip",
          x: 94,
          y: 54,
          "text-anchor": "middle",
        });

        label.textContent = item.name;
        const labelWidth = [...String(item.name || "")].reduce(
          (width, char) => width + (char.codePointAt(0) > 0x2e7f ? 1 : 0.62) * 25,
          0,
        );
        if (labelWidth > 166) {
          label.setAttribute("textLength", "166");
          label.setAttribute("lengthAdjust", "spacingAndGlyphs");
        }
        ip.textContent = item.ip;
        group.append(title, body, screen, label, ip);

        if (isDown) {
          const badge = createSvgElement("rect", {
            class: "node-status-badge",
            x: 53,
            y: 69,
            width: 82,
            height: 18,
            rx: 9,
          });
          const status = createSvgElement("text", {
            class: "node-status-label",
            x: 94,
            y: 82,
            "text-anchor": "middle",
          });
          status.textContent = "链路异常";
          group.append(badge, status);
        }

        for (let index = 0; index < 8; index += 1) {
          group.appendChild(
            createSvgElement("rect", {
              class: `port ${isDown && index < 2 ? "down" : "active"}`,
              x: 27 + index * 18,
              y: 101,
              width: 10,
              height: 5,
              rx: 1,
            }),
          );
        }

        nodesLayer.appendChild(group);
      });
    }

    function renderPanel(data) {
      const nodes = nodeById(data);
      const downLinks = data.links.filter((link) => link.status === "down");

      switchCount.textContent = data.switches.length;
      linkCount.textContent = data.links.length;
      downCount.textContent = downLinks.length;
      downLinkCount.textContent = `${downLinks.length} 条异常`;
      downLinkCount.className = `status-badge ${downLinks.length ? "error" : "ok"}`;

      if (downLinks.length === 0) {
        linkList.innerHTML = '<div class="no-down-links"><i data-lucide="circle-check"></i><span>当前拓扑链路正常</span></div>';
        NetOps.refreshIcons?.();
        return;
      }

      linkList.innerHTML = downLinks.map((link) => {
        const source = nodes.get(link.source);
        const target = nodes.get(link.target);
        const endpoint = (node, fallback) => `
          <span class="link-endpoint">
            <strong>${NetOps.esc(node?.name || fallback || "未知设备")}</strong>
            <small>${NetOps.esc(node?.ip || "未配置 IP")}</small>
          </span>`;
        return `
          <article class="link-item down">
            <span class="link-dot" aria-hidden="true"></span>
            ${endpoint(source, link.source)}
            <span class="link-arrow" aria-hidden="true">×</span>
            ${endpoint(target, link.target)}
            <span class="link-status">断开${link.bandwidth ? ` · ${NetOps.esc(link.bandwidth)}` : ""}</span>
          </article>`;
      }).join("");
    }

    function render(data) {
      currentData = structuredClone(data);
      if (currentData.canvas?.width && currentData.canvas?.height) {
        svg.setAttribute("viewBox", `0 0 ${currentData.canvas.width} ${currentData.canvas.height}`);
      }
      renderLinks(currentData);
      renderNodes(currentData);
      renderPanel(currentData);
    }

    function updateTopology(nextData) {
      render({
        switches: nextData.switches ?? currentData.switches,
        links: nextData.links ?? currentData.links,
      });
    }

    function simulateDisconnect() {
      const next = structuredClone(currentData);
      const candidates = next.links.filter((link) => link.status === "up");
      if (candidates.length === 0) {
        next.links.forEach((link) => {
          link.status = "up";
        });
      } else {
        candidates[Math.floor(Math.random() * candidates.length)].status = "down";
      }
      render(next);
    }

    async function loadRemoteTopology() {
      if (loadingTopology) return;
      loadingTopology = true;
      try {
        const testResp = await fetch("/api/zabbix/test", { cache: "no-store" });
        if (testResp.ok) {
          const testData = await testResp.json();
          if (testData.enabled === false && testData.reason) {
            zabbixStatus.className = "zabbix-status status-warn";
            zabbixStatus.textContent = "Zabbix 未启用：" + testData.reason;
          } else if (testData.versionError) {
            zabbixStatus.className = "zabbix-status status-error";
            zabbixStatus.textContent = "Zabbix 连接失败：" + testData.versionError;
          } else if (testData.matchedHostCount === 0) {
            zabbixStatus.className = "zabbix-status status-warn";
            zabbixStatus.textContent =
              "Zabbix 匹配率 0/" + testData.matchingRate?.split("/")[1] + "，未找到对应主机";
            if (testData.hint) zabbixStatus.title = testData.hint;
          } else if (testData.hostSearchError) {
            zabbixStatus.className = "zabbix-status status-error";
            zabbixStatus.textContent = "主机搜索失败：" + testData.hostSearchError;
          } else {
            zabbixStatus.className = "zabbix-status status-ok";
            zabbixStatus.textContent = "Zabbix 已连接（匹配 " + (testData.matchingRate || "?") + "）";
          }
        }

        const response = await fetch("/api/topology", { cache: "no-store" });
        if (!response.ok) {
          const errBody = await response.json().catch(() => ({}));
          console.warn("拓扑数据 API 错误:", response.status, errBody);
          return;
        }

        const data = await response.json();
        if (Array.isArray(data.switches) && Array.isArray(data.links)) {
          if (data.meta?.zabbix?.error) {
            console.warn("Zabbix 数据获取失败:", data.meta.zabbix.error);
            zabbixStatus.className = "zabbix-status status-error";
            zabbixStatus.textContent = "Zabbix 异常: " + data.meta.zabbix.error.slice(0, 60);
          } else if (zabbixStatus && !zabbixStatus.className.includes("error") && data.meta?.zabbix?.enabled) {
            zabbixStatus.className = "zabbix-status status-ok";
            zabbixStatus.textContent =
              "Zabbix 已同步（匹配 " + (data.meta.zabbix.matchedHosts || "0") + " 台主机）";
          }
          topologyMeta.textContent = `数据源：${data.meta?.collector || "--"} · ${data.switches.length} 台交换机`;
          render(data);
        } else {
          console.warn("拓扑数据格式异常:", data);
        }
      } catch (err) {
        console.warn("拓扑数据获取失败:", err.message);
        zabbixStatus.className = "zabbix-status status-error";
        zabbixStatus.textContent = "拓扑数据获取失败";
      } finally {
        loadingTopology = false;
      }
    }

    function updateAlertTimestamp() {
      const time = new Intl.DateTimeFormat("zh-CN", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).format(new Date());
      alertUpdated.textContent = `更新时间：${time}`;
    }

    function formatAlertDuration(startedAt) {
      const timestamp = Number(startedAt);
      if (!Number.isFinite(timestamp) || timestamp <= 0) return "--";

      const totalMinutes = Math.floor(Math.max(0, Date.now() / 1000 - timestamp) / 60);
      if (totalMinutes < 1) return "不足 1 分钟";

      const days = Math.floor(totalMinutes / 1440);
      const hours = Math.floor((totalMinutes % 1440) / 60);
      const minutes = totalMinutes % 60;
      if (days > 0) {
        return [`${days} 天`, hours ? `${hours} 小时` : "", minutes ? `${minutes} 分钟` : ""]
          .filter(Boolean)
          .join(" ");
      }
      if (hours > 0) return `${hours} 小时${minutes ? ` ${minutes} 分钟` : ""}`;
      return `${minutes} 分钟`;
    }

    function clearAlertAutoScroll() {
      if (alertAutoScrollTimer) {
        window.clearInterval(alertAutoScrollTimer);
        alertAutoScrollTimer = null;
      }
      alertViewport.scrollTop = 0;
    }

    function createAlertGroup(alerts) {
      const severityNames = ["未分类", "信息", "警告", "一般", "严重", "灾难"];
      const group = document.createElement("div");
      group.className = "alert-group";

      alerts.forEach((item) => {
        const severity = Math.max(0, Math.min(5, Number(item.severity) || 0));
        const hostText = (item.hosts || []).filter(Boolean).join("、") || "未关联主机";
        const card = document.createElement("article");
        card.className = `zabbix-alert-item severity-${severity}`;
        card.innerHTML = `
          <div class="alert-item-top">
            <span class="alert-severity"><i aria-hidden="true"></i>${severityNames[severity]}</span>
            <span class="alert-duration" title="从问题发生至今的持续时长">
              <span>持续时长</span><strong>${NetOps.esc(formatAlertDuration(item.clock))}</strong>
            </span>
          </div>
          <strong>${NetOps.esc(item.name || "未命名告警")}</strong>
          <span class="alert-host">${NetOps.esc(hostText)}</span>
          <div class="alert-meta-row">
            <span class="alert-time"><span class="alert-time-label">开始时间</span>${NetOps.esc(item.occurred_at || "--")}</span>
            <span class="alert-ack ${item.acknowledged ? "acknowledged" : ""}">${item.acknowledged ? "已确认" : "未确认"}</span>
          </div>
        `;
        group.appendChild(card);
      });

      return group;
    }

    function startAlertAutoScroll(primaryGroup) {
      const primaryHeight = primaryGroup.getBoundingClientRect().height;
      if (
        primaryHeight <= alertViewport.clientHeight + 4 ||
        window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
      ) return;

      const duplicate = primaryGroup.cloneNode(true);
      duplicate.setAttribute("aria-hidden", "true");
      alertsContainer.appendChild(duplicate);
      alertViewport.scrollTop = 0;

      // Allow the list to advance when idle; hovering/focusing pauses it so the
      // native wheel/trackpad scrolling remains fully under the user's control.
      alertAutoScrollTimer = window.setInterval(() => {
        if (document.hidden || alertPanel.matches(":hover, :focus-within")) return;
        if (alertViewport.scrollHeight <= alertViewport.clientHeight) return;

        alertViewport.scrollTop += 0.7;
        if (alertViewport.scrollTop >= primaryHeight) alertViewport.scrollTop = 0;
      }, 40);
    }

    function showAlertMessage(message, state = "muted", label = "暂无数据") {
      alertCount.className = `status-badge ${state}`;
      alertCount.textContent = label;
      alertKpi.textContent = state === "error" ? "!" : "—";
      currentAlerts = [];
      allAlertCount.textContent = "0";
      disasterFilterCount.textContent = "0";
      alertFilterAll.disabled = true;
      alertFilterDisaster.disabled = true;
      clearAlertAutoScroll();
      catastropheSection.hidden = true;
      catastropheAlerts.replaceChildren();
      disasterCount.textContent = "0";
      const group = document.createElement("div");
      group.className = "alert-group";
      const empty = document.createElement("div");
      empty.className = "empty-state small";
      empty.textContent = message;
      group.appendChild(empty);
      alertsContainer.replaceChildren(group);
      updateAlertTimestamp();
    }

    function renderAlertCards(alerts) {
      clearAlertAutoScroll();
      currentAlerts = alerts;
      const disasters = alerts.filter((item) => Number(item.severity) === 5);
      const regularAlerts = alerts.filter((item) => Number(item.severity) !== 5);
      allAlertCount.textContent = String(alerts.length);
      disasterFilterCount.textContent = String(disasters.length);
      catastropheSection.hidden = currentAlertFilter !== "all" || disasters.length === 0;
      disasterCount.textContent = String(disasters.length);
      catastropheAlerts.replaceChildren(createAlertGroup(disasters));

      const visibleAlerts = currentAlertFilter === "disaster" ? disasters : regularAlerts;
      const group = visibleAlerts.length
        ? createAlertGroup(visibleAlerts)
        : (() => {
            const emptyGroup = document.createElement("div");
            emptyGroup.className = "alert-group";
            const message = currentAlertFilter === "disaster"
              ? "当前没有灾难级告警"
              : disasters.length ? "暂无其他级别告警" : "当前没有未恢复告警";
            emptyGroup.innerHTML = `<div class="empty-state small">${message}</div>`;
            return emptyGroup;
          })();
      alertsContainer.replaceChildren(group);
      if (currentAlertFilter === "all") {
        window.requestAnimationFrame(() => startAlertAutoScroll(group));
      }
    }

    function selectAlertFilter(filter) {
      currentAlertFilter = filter;
      const showAll = filter === "all";
      alertFilterAll.classList.toggle("active", showAll);
      alertFilterAll.setAttribute("aria-pressed", String(showAll));
      alertFilterDisaster.classList.toggle("active", !showAll);
      alertFilterDisaster.setAttribute("aria-pressed", String(!showAll));
      renderAlertCards(currentAlerts);
    }

    async function loadZabbixAlerts() {
      if (loadingAlerts) return;
      loadingAlerts = true;
      try {
        const data = await NetOps.api("/api/zabbix/alerts");
        const alerts = data.alerts || [];
        if (!data.enabled) {
          showAlertMessage(data.error || "未配置 Zabbix 告警接口", "muted", "未启用");
          return;
        }
        if (data.error) {
          showAlertMessage(data.error, "error", "读取失败");
          return;
        }
        alertFilterAll.disabled = false;
        alertFilterDisaster.disabled = false;
        alertCount.className = `status-badge ${alerts.length ? "warn" : "ok"}`;
        alertCount.textContent = `${alerts.length} 条`;
        alertKpi.textContent = alerts.length;
        allAlertCount.textContent = String(alerts.length);
        if (!alerts.length) {
          showAlertMessage("当前没有未恢复告警", "ok", "0 条");
          alertKpi.textContent = "0";
          return;
        }
        renderAlertCards(alerts);
        updateAlertTimestamp();
      } catch (err) {
        showAlertMessage(err.message, "error", "读取失败");
      } finally {
        loadingAlerts = false;
      }
    }

    function refreshTopology() {
      loadRemoteTopology();
      loadZabbixAlerts();
    }

    function scheduleTopologyRefresh(seconds) {
      const interval = Number(seconds);
      const safeInterval = Number.isInteger(interval) && interval >= 15 && interval <= 3600 ? interval : 60;
      if (topologyRefreshTimer) window.clearInterval(topologyRefreshTimer);
      topologyRefreshTimer = window.setInterval(refreshTopology, safeInterval * 1000);
    }

    async function loadTopologyRefreshSettings() {
      try {
        const settings = await NetOps.api("/api/topology-settings");
        scheduleTopologyRefresh(settings.interval_seconds);
      } catch (err) {
        console.warn("读取拓扑自动刷新设置失败，使用默认 60 秒间隔:", err.message);
      }
    }

    simulateBtn.addEventListener("click", simulateDisconnect);
    reloadBtn.addEventListener("click", refreshTopology);
    reloadAlertsBtn.addEventListener("click", loadZabbixAlerts);
    alertFilterAll.addEventListener("click", () => selectAlertFilter("all"));
    alertFilterDisaster.addEventListener("click", () => selectAlertFilter("disaster"));
    window.addEventListener("netops:topology-refresh-settings", (event) => {
      scheduleTopologyRefresh(event.detail?.interval_seconds);
    });

    render(currentData);
    refreshTopology();
    scheduleTopologyRefresh(60);
    loadTopologyRefreshSettings();
  }

  NetOps.initTopology = init;
})();
