from __future__ import annotations

import hmac
import json
import mimetypes
import re
import threading
import urllib.parse
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .auth import (
    create_initial_admin,
    current_session,
    list_accounts as get_accounts,
    login as authenticate,
    logout as end_session,
    remove_account,
    save_account,
    session_cookie,
    setup_required,
)
from .collector import run_collection
from .config import BASE_DIR
from .db import (
    arp_history,
    build_locate_items,
    collect_status,
    delete_ip_user,
    delete_nav_link,
    delete_port_filter,
    delete_remote_target,
    delete_switch,
    create_switch,
    get_discovery_settings,
    get_topology_refresh_settings,
    import_port_filter_file,
    import_ip_user_csv_text,
    import_ip_user_file,
    import_ip_user_rows,
    import_nav_links_csv_text,
    import_nav_links_file,
    list_collection_runs,
    list_ip_users,
    list_nav_links,
    list_port_filters_grouped,
    list_remote_presets,
    list_remote_targets,
    list_switches,
    locate_stats,
    mac_history,
    seed_defaults,
    snapshot_stats,
    sync_auto_port_filters,
    reorder_switches,
    update_switch,
    update_discovery_settings,
    update_topology_refresh_settings,
    upsert_port_filter,
    upsert_ip_user,
    upsert_nav_link,
    upsert_remote_target,
    upsert_remote_preset,
    delete_remote_preset,
)
from .port_scan import scan_ports
from .screen import load_screen_data
from .topology import load_topology, load_zabbix_alerts, load_zabbix_diagnostics, test_zabbix_connection


class NetOpsHandler(SimpleHTTPRequestHandler):
    server_version = "NetOpsServer/0.2"

    def do_HEAD(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/"):
            if not self._authorize_api(path, "GET"):
                return
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, POST, PUT, DELETE")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self._is_allowed_asset(path):
            super().do_HEAD()
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path.startswith("/api/") and not self._authorize_api(path, "GET"):
            return

        if path == "/api/auth/status":
            session = current_session(self.headers.get("Cookie"))
            self.send_json(
                {
                    "setup_required": setup_required(),
                    "authenticated": bool(session),
                    "user": session["user"] if session else None,
                    "csrf_token": session["csrf_token"] if session else "",
                }
            )
        elif path == "/api/health":
            self.send_json({"ok": True})
        elif path == "/api/accounts":
            self.send_json({"items": get_accounts()})
        elif path == "/api/topology":
            self._guard(lambda: load_topology())
        elif path == "/api/screen":
            self._guard(lambda: load_screen_data(force=query.get("force", ["0"])[0] == "1"))
        elif path == "/api/zabbix/alerts":
            self._guard(lambda: load_zabbix_alerts())
        elif path == "/api/zabbix/test":
            self._guard(lambda: test_zabbix_connection())
        elif path == "/api/zabbix/diagnostics":
            self._guard(lambda: load_zabbix_diagnostics())
        elif path in {"/api/nav-links", "/api/nav-links/export"}:
            self.send_json({"items": list_nav_links()})
        elif path == "/api/ip-users":
            self.send_json({"items": list_ip_users(q=query.get("q", [""])[0], limit=int(query.get("limit", ["500"])[0]))})
        elif path == "/api/ip-users/export":
            self.send_json({"items": list_ip_users(limit=100000)})
        elif path == "/api/locate":
            self._guard(
                lambda: build_locate_items(
                    q=query.get("q", [""])[0],
                    filter_by=query.get("filter", ["all"])[0],
                    limit=int(query.get("limit", ["500"])[0]),
                    mode=query.get("mode", ["inventory"])[0],
                )
            )
        elif path == "/api/locate/stats":
            self.send_json(locate_stats())
        elif path == "/api/locate/export":
            self._guard(lambda: build_locate_items(limit=100000, mode=query.get("mode", ["inventory"])[0]))
        elif path == "/api/arp-history":
            self.send_json(
                {"items": arp_history(query.get("ip", [""])[0], limit=int(query.get("limit", ["200"])[0]))}
            )
        elif path == "/api/mac-history":
            self.send_json(
                {"items": mac_history(query.get("mac", [""])[0], limit=int(query.get("limit", ["200"])[0]))}
            )
        elif path == "/api/remote-targets":
            self.send_json({"items": list_remote_targets()})
        elif path == "/api/remote-presets":
            self.send_json({"items": list_remote_presets()})
        elif path == "/api/switches":
            self.send_json({"items": list_switches()})
        elif path == "/api/collect/status":
            self.send_json(collect_status())
        elif path == "/api/discovery-settings":
            self.send_json(get_discovery_settings())
        elif path == "/api/topology-settings":
            self.send_json(get_topology_refresh_settings())
        elif path == "/api/collect/runs":
            self.send_json(
                {"items": list_collection_runs(kind=query.get("kind", [""])[0], limit=1)}
            )
        elif path == "/api/snapshot/stats":
            self.send_json(snapshot_stats())
        elif path == "/api/port-filters":
            self.send_json({"groups": list_port_filters_grouped()})
        elif path == "/api/port-filters/export":
            self.send_json({"items": [item for group in list_port_filters_grouped() for item in group["port_filters"]]})
        else:
            if path.startswith("/api/"):
                self.send_json({"error": "接口不存在"}, HTTPStatus.NOT_FOUND)
            elif self._is_allowed_asset(path):
                super().do_GET()
            else:
                self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path.startswith("/api/") and not self._authorize_api(path, "POST"):
            return

        if path == "/api/auth/setup":
            try:
                data = self.read_json()
                account, token, csrf_token = create_initial_admin(data.get("username", ""), data.get("password", ""))
                self.send_json(
                    {"user": account, "csrf_token": csrf_token},
                    headers={"Set-Cookie": session_cookie(token)},
                )
            except ValueError as exc:
                self.send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        elif path == "/api/auth/login":
            try:
                data = self.read_json()
                account, token, csrf_token = authenticate(data.get("username", ""), data.get("password", ""))
                self.send_json(
                    {"user": account, "csrf_token": csrf_token},
                    headers={"Set-Cookie": session_cookie(token)},
                )
            except ValueError as exc:
                self.send_json({"error": str(exc)}, HTTPStatus.UNAUTHORIZED)
        elif path == "/api/auth/logout":
            end_session(self._auth_session.get("token_hash") if self._auth_session else None)
            self.send_json({"ok": True}, headers={"Set-Cookie": session_cookie(None)})
        elif path == "/api/accounts":
            actor = self._auth_session["user"]
            token_hash = self._auth_session["token_hash"]
            self._guard(lambda: save_account(self.read_json(), actor_id=actor["id"], actor_token_hash=token_hash))
        elif path == "/api/nav-links/import":
            self._guard(self._import_nav_links)
        elif path == "/api/nav-links":
            self._guard(lambda: upsert_nav_link(self.read_json()))
        elif path == "/api/ip-users":
            self._guard(lambda: upsert_ip_user(self.read_json()))
        elif path == "/api/ip-users/import":
            self._guard(self._import_ip_users)
        elif path == "/api/port-filters/import":
            self._guard(self._import_port_filters)
        elif path == "/api/remote-targets":
            self._guard(lambda: upsert_remote_target(self.read_json()))
        elif path == "/api/remote-presets":
            self._guard(lambda: upsert_remote_preset(self.read_json()))
        elif path == "/api/switches":
            self._guard(lambda: create_switch(self.read_json()))
        elif path == "/api/switches/reorder":
            self._guard(lambda: reorder_switches(self.read_json().get("ids")))
        elif path == "/api/port-test":
            self._guard(self._run_port_test)
        elif path == "/api/collect/now":
            kind = query.get("kind", ["all"])[0]
            if kind not in {"all", "arp", "mac"}:
                self.send_json({"error": "采集类型无效"}, HTTPStatus.BAD_REQUEST)
                return
            threading.Thread(target=run_collection, args=(kind,), daemon=True).start()
            self.send_json({"started": True, "kind": kind})
        elif path == "/api/discovery-settings":
            self._guard(lambda: update_discovery_settings(self.read_json()))
        elif path == "/api/topology-settings":
            self._guard(lambda: update_topology_refresh_settings(self.read_json()))
        elif path == "/api/port-filters":
            self._guard(lambda: upsert_port_filter(self.read_json()))
        elif path == "/api/port-filters/sync-auto":
            self._guard(lambda: sync_auto_port_filters())
        else:
            self.send_json({"error": "接口不存在"}, HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/") and not self._authorize_api(path, "PUT"):
            return
        match = re.fullmatch(r"/api/accounts/(\d+)", path)
        if match:
            actor = self._auth_session["user"]
            token_hash = self._auth_session["token_hash"]
            self._guard(
                lambda: save_account(
                    self.read_json(), int(match.group(1)), actor_id=actor["id"], actor_token_hash=token_hash
                )
            )
            return
        match = re.fullmatch(r"/api/nav-links/(\d+)", path)
        if match:
            self._guard(lambda: upsert_nav_link(self.read_json(), int(match.group(1))))
            return
        match = re.fullmatch(r"/api/ip-users/(\d+)", path)
        if match:
            self._guard(lambda: upsert_ip_user(self.read_json(), int(match.group(1))))
            return
        match = re.fullmatch(r"/api/remote-targets/(\d+)", path)
        if match:
            self._guard(lambda: upsert_remote_target(self.read_json(), int(match.group(1))))
            return
        match = re.fullmatch(r"/api/remote-presets/(\d+)", path)
        if match:
            self._guard(lambda: upsert_remote_preset(self.read_json(), int(match.group(1))))
            return
        match = re.fullmatch(r"/api/switches/(\d+)", path)
        if match:
            self._guard(lambda: update_switch(int(match.group(1)), self.read_json()))
            return
        match = re.fullmatch(r"/api/port-filters/(\d+)", path)
        if match:
            self._guard(lambda: upsert_port_filter(self.read_json(), int(match.group(1))))
            return
        self.send_json({"error": "接口不存在"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/") and not self._authorize_api(path, "DELETE"):
            return
        match = re.fullmatch(r"/api/accounts/(\d+)", path)
        if match:
            actor_id = self._auth_session["user"]["id"]
            self._guard(lambda: {"deleted": remove_account(int(match.group(1)), actor_id)})
            return
        match = re.fullmatch(r"/api/nav-links/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_nav_link(int(match.group(1)))})
            return
        match = re.fullmatch(r"/api/ip-users/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_ip_user(int(match.group(1)))})
            return
        match = re.fullmatch(r"/api/remote-targets/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_remote_target(int(match.group(1)))})
            return
        match = re.fullmatch(r"/api/remote-presets/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_remote_preset(int(match.group(1)))})
            return
        match = re.fullmatch(r"/api/port-filters/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_port_filter(int(match.group(1)))})
            return
        match = re.fullmatch(r"/api/switches/(\d+)", path)
        if match:
            self._guard(lambda: {"deleted": delete_switch(int(match.group(1)))})
            return
        self.send_json({"error": "接口不存在"}, HTTPStatus.NOT_FOUND)

    def _import_ip_users(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if content_type.startswith("application/json"):
            data = json.loads(raw.decode("utf-8") or "{}")
            if data.get("rows"):
                return import_ip_user_rows(data["rows"])
            if data.get("csv"):
                return import_ip_user_csv_text(data["csv"])
            raise ValueError("JSON 导入需要 rows 或 csv 字段")
        filename = (
            self.headers.get("X-Filename")
            or self.headers.get("X-File-Name")
            or self.headers.get("Content-Disposition", "")
        )
        if filename.startswith("attachment;") or "filename=" in filename:
            match = re.search(r'filename="?([^";]+)"?', filename)
            filename = match.group(1) if match else "upload.csv"
        return import_ip_user_file(filename or "upload.csv", raw)

    def _import_nav_links(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if content_type.startswith("application/json"):
            data = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(data, dict) or not data.get("csv"):
                raise ValueError("JSON 导入需要 csv 字段")
            return import_nav_links_csv_text(str(data["csv"]))
        filename = self.headers.get("X-Filename") or "nav-links.csv"
        return import_nav_links_file(filename, raw)

    def _import_port_filters(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        filename = self.headers.get("X-Filename") or self.headers.get("X-File-Name") or "upload.csv"
        return import_port_filter_file(filename, raw)

    def _run_port_test(self) -> dict[str, Any]:
        data = self.read_json()
        return scan_ports(
            host=str(data.get("host", "")),
            ports=data.get("ports") or [],
            target=str(data.get("target", "")),
        )

    def _authorize_api(self, path: str, method: str) -> bool:
        public_paths = {"/api/health", "/api/auth/status", "/api/auth/login", "/api/auth/setup"}
        self._auth_session = None
        if path in public_paths:
            return True

        session = current_session(self.headers.get("Cookie"))
        if session is None:
            self.send_json({"error": "请先登录"}, HTTPStatus.UNAUTHORIZED)
            return False
        self._auth_session = session
        user = session["user"]

        if path == "/api/accounts" or path.startswith("/api/accounts/"):
            if not user["is_admin"]:
                self.send_json({"error": "仅管理员可以管理账号"}, HTTPStatus.FORBIDDEN)
                return False
        if path == "/api/topology-settings" and method != "GET" and not user["is_admin"]:
            self.send_json({"error": "仅管理员可以修改拓扑与 Zabbix 刷新设置"}, HTTPStatus.FORBIDDEN)
            return False

        module = self._module_for_api(path)
        if module and module not in user["permissions"]:
            self.send_json({"error": "当前账号没有此模块的访问权限"}, HTTPStatus.FORBIDDEN)
            return False

        if method != "GET":
            supplied = self.headers.get("X-CSRF-Token", "")
            if not supplied or not hmac.compare_digest(supplied, session["csrf_token"]):
                self.send_json({"error": "请求校验失败，请刷新页面后重试"}, HTTPStatus.FORBIDDEN)
                return False
        return True

    @staticmethod
    def _module_for_api(path: str) -> str | None:
        if path.startswith("/api/topology") or path.startswith("/api/zabbix/") or path.startswith("/api/screen"):
            return "topology"
        if path.startswith("/api/nav-links"):
            return "navs"
        if (
            path.startswith("/api/locate")
            or path.startswith("/api/ip-users")
            or path in {"/api/arp-history", "/api/mac-history"}
        ):
            return "locate"
        if path.startswith("/api/remote-") or path == "/api/port-test":
            return "remote"
        if (
            path.startswith("/api/switches")
            or path.startswith("/api/discovery-settings")
            or path.startswith("/api/collect/") and path != "/api/collect/status"
            or path.startswith("/api/snapshot/")
            or path.startswith("/api/port-filters")
        ):
            return "settings"
        return None

    @staticmethod
    def _is_allowed_asset(path: str) -> bool:
        path = urllib.parse.unquote(path)
        if path in {
            "",
            "/",
            "/index.html",
            "/styles.css",
            "/screen.html",
            "/screen.css",
            "/lucide.min.js",
        }:
            return True
        if re.fullmatch(r"/js/[A-Za-z0-9_.-]+\.js", path):
            return True
        if re.fullmatch(r"/vendor/[A-Za-z0-9_.-]+\.js", path):
            return True
        return bool(re.fullmatch(r"/assets/screen/[A-Za-z0-9_./-]+\.(png|jpg|svg|woff2?|ttf)", path))

    def _guard(self, action: Callable[[], Any]) -> None:
        try:
            payload = action()
            if isinstance(payload, tuple):
                status, body = payload
            else:
                status, body = HTTPStatus.OK, payload
            self.send_json(body, status)
        except ValueError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except FileNotFoundError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except Exception as exc:  # noqa: BLE001
            self.send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) or b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON 解析失败: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    def send_json(
        self,
        payload: Any,
        status: HTTPStatus = HTTPStatus.OK,
        headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        super().end_headers()

    def translate_path(self, path: str) -> str:
        parsed = urllib.parse.urlparse(path)
        clean_path = parsed.path.lstrip("/")
        if not clean_path:
            clean_path = "index.html"
        target = (BASE_DIR / clean_path).resolve()
        if target.is_dir():
            target = target / "index.html"
        if BASE_DIR.resolve() not in target.parents and target != BASE_DIR.resolve():
            return str(BASE_DIR / "index.html")
        return str(target)

    def guess_type(self, path: str) -> str:
        if path.endswith(".js"):
            return "application/javascript"
        if path.endswith(".json"):
            return "application/json"
        if path.endswith(".svg"):
            return "image/svg+xml"
        return mimetypes.guess_type(path)[0] or "application/octet-stream"


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    seed_defaults()
    return ThreadingHTTPServer((host, port), NetOpsHandler)
