(function () {
  "use strict";

  const SCREEN_WIDTH = 1920;
  const SCREEN_HEIGHT = 1080;
  const REFRESH_SECONDS = 30;
  const SEVERITY_NAMES = ["未分类", "信息", "警告", "一般", "严重", "灾难"];
  const MAX_ALERTS = 20;

  const $ = (id) => document.getElementById(id);
  const screen = $("screen");
  const charts = {};
  const numberTargets = new WeakMap();

  let refreshLeft = REFRESH_SECONDS;
  let loading = false;
  let alertScrollTimer = null;
  let alertPaused = false;
  let hasData = false;

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => {
      const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
      return map[char];
    });
  }

  function fitScreen() {
    const scale = Math.min(window.innerWidth / SCREEN_WIDTH, window.innerHeight / SCREEN_HEIGHT);
    screen.style.transform = `translate(-50%, -50%) scale(${scale})`;
  }

  function updateClock() {
    const now = new Date();
    const pad = (value) => String(value).padStart(2, "0");
    const weekdays = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
    $("screenDate").textContent = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
    $("screenWeek").textContent = weekdays[now.getDay()];
    $("screenTime").textContent = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  }

  function animateNumber(element, target) {
    const value = Number(target) || 0;
    if (numberTargets.get(element) === value) return;
    numberTargets.set(element, value);
    const from = Number(element.dataset.value || 0);
    element.dataset.value = String(value);
    if (from === value) {
      element.textContent = String(value);
      return;
    }
    if (document.hidden) {
      element.textContent = String(value);
      return;
    }
    const start = performance.now();
    const duration = 900;
    function step(now) {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = String(Math.round(from + (value - from) * eased));
      if (progress < 1) {
        window.requestAnimationFrame(step);
      } else {
        element.textContent = String(value);
      }
    }
    window.requestAnimationFrame(step);
    window.setTimeout(() => {
      if (numberTargets.get(element) === value) {
        element.textContent = String(value);
      }
    }, duration + 80);
  }

  function fmtBps(value) {
    const number = Number(value);
    if (!Number.isFinite(number) || number <= 0) return "0 bps";
    if (number >= 1e9) return `${(number / 1e9).toFixed(2)} Gbps`;
    if (number >= 1e6) return `${(number / 1e6).toFixed(1)} Mbps`;
    if (number >= 1e3) return `${(number / 1e3).toFixed(1)} Kbps`;
    return `${Math.round(number)} bps`;
  }

  function fmtBytes(value) {
    const number = Number(value);
    if (!Number.isFinite(number) || number <= 0) return "--";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let size = number;
    let index = 0;
    while (size >= 1024 && index < units.length - 1) {
      size /= 1024;
      index += 1;
    }
    return `${size.toFixed(index >= 3 ? 1 : 0)} ${units[index]}`;
  }

  function formatClock(clock) {
    const stamp = Number(clock);
    if (!Number.isFinite(stamp) || stamp <= 0) return "--";
    const date = new Date(stamp * 1000);
    const pad = (value) => String(value).padStart(2, "0");
    return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function formatDuration(clock) {
    const stamp = Number(clock);
    if (!Number.isFinite(stamp) || stamp <= 0) return "--";
    const minutes = Math.floor(Math.max(0, Date.now() / 1000 - stamp) / 60);
    if (minutes < 1) return "不足 1 分钟";
    const days = Math.floor(minutes / 1440);
    const hours = Math.floor((minutes % 1440) / 60);
    const rest = minutes % 60;
    if (days > 0) return `${days}天${hours ? `${hours}小时` : ""}`;
    if (hours > 0) return `${hours}小时${rest ? `${rest}分` : ""}`;
    return `${rest}分钟`;
  }

  function showError(message) {
    const error = $("screenError");
    error.textContent = message;
    error.hidden = !message;
  }

  function setConnState(state, text) {
    const pill = $("zabbixState");
    pill.className = `conn-pill ${state || ""}`.trim();
    pill.innerHTML = `<i></i>${esc(text)}`;
  }

  function getChart(key, elementId) {
    if (!charts[key] && window.echarts) {
      charts[key] = window.echarts.init($(elementId));
    }
    return charts[key];
  }

  function renderSummary(data) {
    const summary = data.summary || {};
    animateNumber($("kpiTotal"), summary.total || 0);
    animateNumber($("kpiOnline"), summary.online || 0);
    animateNumber($("kpiOffline"), summary.offline || 0);
    animateNumber($("kpiAlarm"), summary.alarmCount || 0);
  }

  function renderTerminal(data) {
    const terminals = data.terminals || {};
    const total = Number(terminals.inventoryCount) || 0;
    const online = Number(terminals.online) || 0;
    const registered = Number(terminals.registered) || 0;
    const unregistered = Number(terminals.unregistered) || 0;
    const offline = Math.max(total - online, 0);

    $("terminalMeta").textContent = `累计终端 ${total} 台`;
    $("terminalCollect").textContent = terminals.lastCollection
      ? `最近采集 ${String(terminals.lastCollection).slice(5, 16)}`
      : "最近采集 --";
    animateNumber($("terminalCenterValue"), total);

    const chart = getChart("terminal", "terminalChart");
    if (!chart) return;

    const pieData = [
      { name: "已登记", value: registered },
      { name: "未登记", value: unregistered },
      { name: "离线", value: offline },
    ];

    chart.setOption(
      {
        color: ["#31abe3", "#eca444", "#56b557"],
        tooltip: {
          trigger: "item",
          backgroundColor: "rgba(2,12,32,.88)",
          borderColor: "rgba(147,235,248,.6)",
          textStyle: { color: "#FFF" },
          formatter: (params) => `${params.marker}${params.name}：${params.value} 个 (${params.percent}%)`,
        },
        legend: {
          bottom: 0,
          left: "center",
          icon: "circle",
          itemWidth: 8,
          itemHeight: 8,
          itemGap: 13,
          textStyle: { color: "rgba(190,220,255,.82)", fontSize: 11 },
          formatter: (name) => {
            const item = pieData.find((entry) => entry.name === name);
            return `${name} ${item ? item.value : 0}`;
          },
        },
        series: [
          {
            name: "终端总览",
            type: "pie",
            radius: ["47%", "68%"],
            center: ["50%", "44%"],
            avoidLabelOverlap: true,
            itemStyle: {
              borderRadius: 4,
              borderColor: "rgba(2,8,24,.9)",
              borderWidth: 2,
            },
            label: { show: false },
            labelLine: { show: false },
            emphasis: {
              scale: true,
              scaleSize: 4,
              label: {
                show: true,
                formatter: "{b}\n{c}",
                color: "#e8f7ff",
                fontSize: 12,
                lineHeight: 18,
              },
            },
            data: pieData,
          },
        ],
      },
      true,
    );
  }

  function renderAlerts(data) {
    const alerts = data.alerts || {};
    const items = (alerts.items || []).slice(0, MAX_ALERTS);
    const total = (alerts.items || []).length;

    $("alertMeta").textContent = alerts.error
      ? `读取失败：${alerts.error}`
      : `未恢复告警 ${total} 条`;
    $("alertUpdated").textContent = alerts.updated_at
      ? `更新 ${String(alerts.updated_at).slice(11, 19)}`
      : "更新 --";

    const container = $("alertScroll");
    if (!items.length) {
      container.innerHTML = `<div class="empty-state" style="position:static;height:100%">${
        alerts.error ? "告警读取失败" : "当前没有未恢复告警"
      }</div>`;
      clearAlertScroll();
      return;
    }

    container.innerHTML = items
      .map((item, index) => {
        const severity = Math.max(0, Math.min(5, Number(item.severity) || 0));
        const hosts = (item.hosts || []).filter(Boolean).join("、") || "未关联主机";
        return `
          <article class="alert-item sev-${severity}">
            <span class="alert-rank">${String(index + 1).padStart(2, "0")}</span>
            <div class="alert-main">
              <div class="alert-line1">
                <span class="alert-sev">${esc(SEVERITY_NAMES[severity])}</span>
                <span class="alert-host" title="${esc(hosts)}">${esc(hosts)}</span>
                <span class="alert-duration">${esc(formatDuration(item.clock))}</span>
              </div>
              <div class="alert-name" title="${esc(item.name || "未命名告警")}">${esc(item.name || "未命名告警")}</div>
            </div>
          </article>`;
      })
      .join("");

    setupAlertScroll();
  }

  function clearAlertScroll() {
    if (alertScrollTimer) {
      window.clearInterval(alertScrollTimer);
      alertScrollTimer = null;
    }
    $("alertViewport").scrollTop = 0;
  }

  function setupAlertScroll() {
    clearAlertScroll();
    const viewport = $("alertViewport");
    const content = $("alertScroll");
    content.querySelectorAll(".alert-clone").forEach((node) => node.remove());

    window.requestAnimationFrame(() => {
      const primaryHeight = content.scrollHeight;
      if (primaryHeight <= viewport.clientHeight + 4) return;

      const clone = document.createElement("div");
      clone.className = "alert-clone";
      clone.setAttribute("aria-hidden", "true");
      clone.innerHTML = content.innerHTML;
      content.appendChild(clone);
      viewport.scrollTop = 0;

      alertScrollTimer = window.setInterval(() => {
        if (document.hidden || alertPaused) return;
        if (viewport.scrollTop >= primaryHeight) viewport.scrollTop = 0;
        else viewport.scrollTop += 0.55;
      }, 40);
    });
  }

  function renderDisk(data) {
    const all = data.disk || [];
    const items = all.slice(0, 8);
    const captured = all.filter((item) => item.usage != null).length;
    $("diskCount").textContent = data.diskError ? "读取失败" : `${captured} 台已采集`;

    if (!items.length) {
      $("diskList").innerHTML = `<div class="empty-state" style="position:static;height:100%">${
        data.diskError || "暂无磁盘数据"
      }</div>`;
      return;
    }

    $("diskList").innerHTML = items
      .map((item, index) => {
        const usage = item.usage;
        const level = usage == null ? "" : usage >= 85 ? "level-danger" : usage >= 70 ? "level-warn" : "";
        const percent = usage == null ? 0 : Math.max(0, Math.min(100, usage));
        const detail = [
          item.ip || "IP 未知",
          item.mount ? `分区 ${item.mount}` : "",
          item.usedBytes || item.totalBytes
            ? `已用 ${fmtBytes(item.usedBytes)} / ${fmtBytes(item.totalBytes)}`
            : "",
        ]
          .filter(Boolean)
          .join(" · ");
        return `
          <div class="memory-row disk-row ${level}" title="${esc(item.name)} · ${esc(detail)}">
            <span class="memory-rank">${String(index + 1).padStart(2, "0")}</span>
            <span class="memory-name">${esc(item.name)}</span>
            <span class="disk-mount">${esc(item.mount || "--")}</span>
            <span class="memory-bar"><i style="width:${percent}%"></i></span>
            <span class="memory-value ${usage == null ? "missing" : ""}">${
              usage == null ? "--" : `${usage.toFixed(1)}%`
            }</span>
          </div>`;
      })
      .join("");
  }

  function renderTraffic(data) {
    const traffic = data.traffic || {};
    const interfaces = traffic.interfaces || [];
    const trend = traffic.trend || {};
    const seriesMeta = trend.series || [];
    const empty = $("trafficEmpty");
    const top = trend.top || seriesMeta.length;

    if (!traffic.matched) {
      $("trafficMeta").textContent = traffic.error || "核心交换机未匹配";
    } else if (traffic.fixed) {
      $("trafficMeta").textContent = `${traffic.name} · ${traffic.selectedCount || interfaces.length} 个监控接口 · 近 24 小时趋势`;
    } else {
      $("trafficMeta").textContent = `${traffic.name} · ${traffic.activeCount || interfaces.length} 个活跃接口 · 近 24 小时 TOP${top} 合计流量`;
    }
    $("trafficTotal").textContent = `入 ${fmtBps(traffic.totalInBps)} / 出 ${fmtBps(traffic.totalOutBps)}`;

    const chart = getChart("traffic", "trafficChart");
    if (!chart) return;

    if (!seriesMeta.length) {
      chart.clear();
      empty.hidden = false;
      empty.textContent = trend.error || traffic.error || "暂无核心接口趋势数据";
      return;
    }
    empty.hidden = true;

    const labels = trend.labels || [];
    const colors = ["#00eaff", "#07f7a8", "#fc9010", "#b06bff", "#ff5c7c", "#5aa9ff", "#e3b337", "#51d6c4"];
    const series = seriesMeta.map((item, index) => {
      const color = colors[index % colors.length];
      return {
        name: item.label || item.port,
        type: "line",
        smooth: true,
        symbol: "none",
        connectNulls: false,
        data: item.totalBps,
        lineStyle: { width: 1.9, color },
        itemStyle: { color },
        emphasis: { focus: "series" },
      };
    });

    chart.setOption(
      {
        animationDuration: 800,
        color: colors,
        grid: { left: 6, right: 18, top: 34, bottom: 2, containLabel: true },
        legend: {
          top: 0,
          left: "center",
          icon: "roundRect",
          itemWidth: 14,
          itemHeight: 3,
          itemGap: 14,
          textStyle: { color: "rgba(180,212,250,.82)", fontSize: 10 },
          formatter: (name) => (name.length > 16 ? `${name.slice(0, 16)}…` : name),
        },
        tooltip: {
          trigger: "axis",
          backgroundColor: "rgba(2,12,32,.92)",
          borderColor: "rgba(147,235,248,.55)",
          textStyle: { color: "#FFF", fontSize: 11 },
          formatter(params) {
            if (!params.length) return "";
            const index = params[0].dataIndex;
            const lines = [`<b>${esc(labels[index] || "")}</b>`];
            params.forEach((item) => {
              const meta = seriesMeta[item.seriesIndex];
              if (!meta) return;
              const inbound = meta.inBps ? meta.inBps[index] : null;
              const outbound = meta.outBps ? meta.outBps[index] : null;
              lines.push(
                `${item.marker}${esc(meta.label || meta.port)}：${item.value == null ? "--" : `${item.value} Mbps`}`,
                `<span style="color:rgba(170,205,240,.7)">　入 ${inbound == null ? "--" : `${inbound} Mbps`} / 出 ${
                  outbound == null ? "--" : `${outbound} Mbps`
                }</span>`,
              );
            });
            return lines.join("<br/>");
          },
        },
        xAxis: {
          type: "category",
          boundaryGap: false,
          data: labels,
          axisLine: { lineStyle: { color: "rgba(31,99,163,.35)" } },
          axisTick: { show: false },
          axisLabel: {
            color: "rgba(126,183,253,.82)",
            fontSize: 9,
            interval: 3,
            margin: 7,
          },
        },
        yAxis: {
          type: "value",
          name: "Mbps",
          nameTextStyle: { color: "rgba(126,183,253,.6)", fontSize: 9, padding: [0, 0, 0, -20] },
          splitLine: { lineStyle: { color: "rgba(31,99,163,.16)" } },
          axisLine: { show: false },
          axisTick: { show: false },
          axisLabel: {
            color: "rgba(126,183,253,.82)",
            fontSize: 9,
            formatter: (value) => (value >= 1000 ? `${(value / 1000).toFixed(1)}G` : value),
          },
        },
        series,
      },
      true,
    );
  }

  function renderMemory(data) {
    const items = (data.memory || []).slice(0, 8);
    const captured = (data.memory || []).filter((item) => item.usage != null).length;
    $("memoryCount").textContent = data.memoryError ? "读取失败" : `${captured} 台已采集`;

    if (!items.length) {
      $("memoryList").innerHTML = `<div class="empty-state" style="position:static;height:100%">${
        data.memoryError || "暂无内存数据"
      }</div>`;
      return;
    }

    $("memoryList").innerHTML = items
      .map((item, index) => {
        const usage = item.usage;
        const level = usage == null ? "" : usage >= 80 ? "level-danger" : usage >= 65 ? "level-warn" : "";
        const percent = usage == null ? 0 : Math.max(0, Math.min(100, usage));
        const detail = [
          item.ip || "IP 未知",
          item.usedBytes || item.totalBytes
            ? `已用 ${fmtBytes(item.usedBytes)} / ${fmtBytes(item.totalBytes)}`
            : "",
        ]
          .filter(Boolean)
          .join(" · ");
        return `
          <div class="memory-row ${level}" title="${esc(item.name)} · ${esc(detail)}">
            <span class="memory-rank">${String(index + 1).padStart(2, "0")}</span>
            <span class="memory-name">${esc(item.name)}</span>
            <span class="memory-bar"><i style="width:${percent}%"></i></span>
            <span class="memory-value ${usage == null ? "missing" : ""}">${
              usage == null ? "--" : `${usage.toFixed(1)}%`
            }</span>
          </div>`;
      })
      .join("");
  }

  function renderThreat(data) {
    const threat = data.threat || {};
    const items = threat.items || [];
    const counts = threat.severity || [];
    const today = Number(threat.today) || 0;
    const total = Number(threat.total) || 0;
    const received = Number(threat.received) || 0;
    const port = threat.port || 548;
    const retentionDays = threat.retentionDays || 7;

    if (threat.error) {
      $("threatMeta").textContent = "接收服务异常";
      $("threatUpdated").textContent = "连接异常";
    } else {
      $("threatMeta").textContent = `今日 ${today} 条 · 近 ${retentionDays} 天 ${total} 条`;
      $("threatUpdated").textContent = threat.lastReceived
        ? `最近 ${threat.lastReceived.slice(11)}`
        : "等待接收";
    }

    $("threatCounts").innerHTML = (counts.length ? counts : [])
      .map((item) => {
        const value = Number(item.value) || 0;
        return `<span class="threat-count sev-${item.level}${value ? "" : " zero"}"><b>${value}</b>${esc(
          item.name,
        )}</span>`;
      })
      .join("");

    if (!items.length) {
      let hint = "暂未接收天眼告警";
      if (threat.error) {
        hint = threat.error;
      } else if (received > 0) {
        hint = `已接收 ${received} 条日志，暂未识别出告警`;
      } else if (!threat.enabled) {
        hint = `UDP ${port} 监听未启动`;
      }
      $("threatList").innerHTML = `<div class="empty-state threat-empty">${esc(hint)}</div>`;
      return;
    }

    $("threatList").innerHTML = items
      .map((item) => {
        const level = Math.max(0, Math.min(5, Number(item.severity) || 0));
        const name = item.name || "天眼告警";
        const path = [item.src, item.dst].filter(Boolean).join(" → ");
        const time = (item.time || item.received_at || "").slice(11, 19) || "--";
        const detail = [path, time].filter(Boolean).join(" · ");
        return `
          <article class="threat-item sev-${level}" title="${esc(item.raw || "")}">
            <span class="threat-badge">${esc(item.severityName || "未分类")}</span>
            <span class="threat-main">
              <span class="threat-name">${esc(name)}</span>
              <span class="threat-path">${esc(detail || item.received_at || "")}</span>
            </span>
          </article>`;
      })
      .join("");
  }

  function svgElement(tag, attributes) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attributes || {}).forEach(([key, value]) => element.setAttribute(key, value));
    return element;
  }

  function renderTopology(data) {
    const topology = data.topology || {};
    const switches = topology.switches || [];
    const lineNodes = topology.lines || [];
    const nodes = switches.concat(lineNodes);
    const links = topology.links || [];
    const svg = $("screenTopology");
    const linksLayer = $("screenLinksLayer");
    const nodesLayer = $("screenNodesLayer");
    const empty = $("topologyEmpty");

    if (!nodes.length) {
      linksLayer.replaceChildren();
      nodesLayer.replaceChildren();
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    if (topology.canvas && topology.canvas.width && topology.canvas.height) {
      svg.setAttribute("viewBox", `0 0 ${topology.canvas.width} ${topology.canvas.height}`);
    }

    const nodeWidth = (topology.layout && topology.layout.nodeWidth) || 98;
    const nodeHeight = (topology.layout && topology.layout.nodeHeight) || 40;
    const nodeMap = new Map(nodes.map((item) => [item.id, item]));
    const downIds = new Set();
    links.forEach((link) => {
      if (link.status === "down") {
        downIds.add(link.source);
      }
    });

    linksLayer.replaceChildren();
    nodesLayer.replaceChildren();

    links.forEach((link) => {
      const source = nodeMap.get(link.source);
      const target = nodeMap.get(link.target);
      if (!source || !target) return;

      const isDown = link.status === "down";
      const isUnknown = link.status === "unknown";
      const isLine = link.kind === "line";
      let pathData;
      if (Math.abs(source.x - target.x) < 1) {
        // 紧凑布局下，同一列的级联链路沿列右侧走线，避免纵向短线段难以辨认。
        const sourceWidth = source.width || nodeWidth;
        const targetWidth = target.width || nodeWidth;
        const sideX = Math.max(target.x + targetWidth / 2, source.x + sourceWidth / 2) + 12;
        pathData = `M ${target.x + targetWidth / 2} ${target.y} L ${sideX} ${target.y} L ${sideX} ${
          source.y
        } L ${source.x + sourceWidth / 2} ${source.y}`;
      } else {
        const left = source.x <= target.x ? source : target;
        const right = left === source ? target : source;
        const leftWidth = left.width || nodeWidth;
        const rightWidth = right.width || nodeWidth;
        const startX = left.x + leftWidth / 2;
        const startY = left.y;
        const endX = right.x - rightWidth / 2;
        const endY = right === target ? right.y + (Number(link.targetOffset) || 0) : right.y;
        const gap = Math.abs(endX - startX);
        const curve = isLine ? Math.max(8, gap * 0.35) : Math.max(26, gap * 0.46);
        pathData = `M ${startX} ${startY} C ${startX + curve} ${startY}, ${endX - curve} ${endY}, ${endX} ${endY}`;
      }

      const linkClass = [
        "link-path",
        isLine ? "line-link" : "",
        isDown ? "down" : "",
        isUnknown ? "unknown" : "",
      ]
        .filter(Boolean)
        .join(" ");
      linksLayer.appendChild(
        svgElement("path", {
          class: linkClass,
          d: pathData,
        }),
      );

      const packetClass = [
        "packet",
        isLine ? "line-packet" : "",
        isDown ? "down" : "",
        isUnknown ? "unknown" : "",
      ]
        .filter(Boolean)
        .join(" ");
      const packet = svgElement("circle", {
        r: isDown ? 3.2 : 2.5,
        class: packetClass,
      });
      packet.appendChild(
        svgElement("animateMotion", {
          dur: isDown ? "1.8s" : "3.6s",
          repeatCount: "indefinite",
          path: pathData,
        }),
      );
      linksLayer.appendChild(packet);
    });

    nodes.forEach((node) => {
      const isLine = node.kind === "line";
      const isUnknown = node.status === "unknown";
      const isDown = downIds.has(node.id) || node.online === false;
      const unmatched = !isLine && node.zabbix && node.zabbix.matched === false;
      const width = node.width || nodeWidth;
      const height = node.height || nodeHeight;
      const classNames = ["node"];
      if (isDown) classNames.push("down");
      if (isUnknown) classNames.push("unknown");
      if (unmatched) classNames.push("unmatched");
      if (isLine) classNames.push("line-node");
      const group = svgElement("g", {
        class: classNames.join(" "),
        transform: `translate(${node.x - width / 2} ${node.y - height / 2})`,
      });

      const title = svgElement("title");
      const statusText = isUnknown ? "无数据" : isDown ? "中断" : "正常";
      title.textContent = isLine
        ? `专线 ${node.name} · 目标 ${node.ip} · ${statusText}`
        : `${node.name} · ${node.ip}${
            unmatched ? " · 未匹配 Zabbix" : isDown ? " · 链路异常" : " · 正常"
          }`;
      group.appendChild(title);

      group.appendChild(
        svgElement("rect", {
          class: "node-body",
          x: 0,
          y: 0,
          width,
          height,
          rx: 6,
        }),
      );
      group.appendChild(
        svgElement("rect", {
          class: "node-top",
          x: 12,
          y: 0,
          width: width - 24,
          height: 1.4,
          fill: "none",
        }),
      );
      group.appendChild(svgElement("circle", { class: "node-dot", cx: 9, cy: 9, r: 2.6 }));

      const name = String(node.name || node.ip || "");
      const label = svgElement("text", {
        class: "node-label",
        x: width / 2,
        y: height * 0.375,
      });
      label.textContent = name;
      const estimated = [...name].reduce(
        (textWidth, char) => textWidth + (char.codePointAt(0) > 0x2e7f ? 11.2 : 6.4),
        0,
      );
      if (estimated > width - 12) {
        label.setAttribute("textLength", String(width - 12));
        label.setAttribute("lengthAdjust", "spacingAndGlyphs");
      }
      group.appendChild(label);

      const ip = svgElement("text", {
        class: "node-ip",
        x: width / 2,
        y: height * 0.725,
      });
      ip.textContent = node.ip || "";
      group.appendChild(ip);

      nodesLayer.appendChild(group);
    });

    const switchLinks = links.filter((link) => link.kind !== "line");
    const lineLinks = links.filter((link) => link.kind === "line");
    const switchDown = switchLinks.filter((link) => link.status === "down").length;
    const lineDown = lineLinks.filter((link) => link.status === "down").length;
    $("topologyMeta").textContent = `${switches.length} 台交换机 · ${lineNodes.length} 条专线（${lineDown} 断） · ${switchLinks.length} 条链路 · ${switchDown} 条断开`;
  }

  function render(data) {
    hasData = true;
    renderSummary(data);
    renderTerminal(data);
    renderAlerts(data);
    renderDisk(data);
    renderTraffic(data);
    renderMemory(data);
    renderThreat(data);
    renderTopology(data);

    const zabbix = data.zabbix || {};
    if (!zabbix.enabled) {
      setConnState("warn", "Zabbix 未启用");
    } else if (zabbix.error) {
      setConnState("error", "Zabbix 连接异常");
    } else {
      setConnState("", `Zabbix 已连接 · ${zabbix.matchedHosts || 0}/${zabbix.switchCount || 0}`);
    }

    $("footerUpdated").textContent = `最后更新 ${data.generated_at || "--"}`;
    const source = ["Zabbix", "交换机清单", "ARP/MAC 采集", "天眼告警"];
    if (data.cached_seconds) source.push(`缓存 ${data.cached_seconds}s`);
    $("footerSource").textContent = `数据来源：${source.join(" · ")}`;

    showError("");
    Object.values(charts).forEach((chart) => {
      try {
        chart.resize();
      } catch (error) {
        // ignore
      }
    });
  }

  async function loadData() {
    if (loading) return;
    loading = true;
    try {
      const response = await fetch("/api/screen", { cache: "no-store", credentials: "same-origin" });
      if (response.status === 401) {
        throw new Error("登录已过期，请先回到管理台登录后再刷新此页面");
      }
      if (!response.ok) {
        throw new Error(`数据请求失败 (${response.status})`);
      }
      const data = await response.json();
      if (data.error) throw new Error(data.error);
      render(data);
    } catch (error) {
      showError(error.message || String(error));
      setConnState("error", hasData ? "刷新失败" : "连接失败");
    } finally {
      loading = false;
      refreshLeft = REFRESH_SECONDS;
      updateRefreshState();
    }
  }

  function updateRefreshState() {
    $("refreshState").textContent = `下次刷新 ${refreshLeft}s`;
  }

  function tickRefresh() {
    refreshLeft -= 1;
    if (refreshLeft <= 0) {
      refreshLeft = REFRESH_SECONDS;
      loadData();
    }
    updateRefreshState();
  }

  function bindEvents() {
    window.addEventListener("resize", fitScreen);
    $("alertViewport").addEventListener("mouseenter", () => {
      alertPaused = true;
    });
    $("alertViewport").addEventListener("mouseleave", () => {
      alertPaused = false;
    });
    $("alertViewport").addEventListener("focusin", () => {
      alertPaused = true;
    });
    $("alertViewport").addEventListener("focusout", () => {
      alertPaused = false;
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        refreshLeft = REFRESH_SECONDS;
        loadData();
      }
    });
  }

  function init() {
    fitScreen();
    updateClock();
    window.setInterval(updateClock, 1000);
    window.setInterval(tickRefresh, 1000);
    bindEvents();
    if (!window.echarts) {
      showError("图表组件加载失败，请检查 vendor/echarts.min.js");
    }
    updateRefreshState();
    loadData();
  }

  init();
})();
