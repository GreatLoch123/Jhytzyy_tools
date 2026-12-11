(function () {
  window.NetOps = window.NetOps || {};

  async function api(path, options = {}) {
    const isForm = options.body instanceof FormData;
    const isRaw = options.raw === true;
    const method = String(options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };
    if (!isForm && !isRaw && options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && NetOps.csrfToken) {
      headers["X-CSRF-Token"] = NetOps.csrfToken;
    }
    const { raw, ...rest } = options;
    const response = await fetch(path, { ...rest, method, headers, credentials: "same-origin" });
    let data = null;
    try {
      data = await response.json();
    } catch (err) {
      data = null;
    }
    if (!response.ok) {
      if (response.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/setup") {
        window.dispatchEvent(new Event("netops:unauthorized"));
      }
      const message = (data && (data.error || data.message)) || `请求失败 (${response.status})`;
      throw new Error(message);
    }
    return data;
  }

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => {
      const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
      return map[char];
    });
  }

  function refreshIcons() {
    if (window.lucide && typeof lucide.createIcons === "function") {
      lucide.createIcons();
    }
  }

  function debounce(fn, delay = 300) {
    let timer = null;
    return (...args) => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => fn(...args), delay);
    };
  }

  function downloadCsv(filename, headers, rows) {
    const quote = (value) => {
      let text = String(value ?? "");
      if (/^[\u0000-\u0020]*[=+@-]/.test(text)) text = `'${text}`;
      return `"${text.replaceAll('"', '""')}"`;
    };
    const csv = [headers.map(quote).join(","), ...rows.map((row) => row.map(quote).join(","))].join("\r\n");
    const url = URL.createObjectURL(new Blob([`\uFEFF${csv}`], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  NetOps.api = api;
  NetOps.esc = esc;
  NetOps.refreshIcons = refreshIcons;
  NetOps.debounce = debounce;
  NetOps.downloadCsv = downloadCsv;
})();
