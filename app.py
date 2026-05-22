#!/usr/bin/env python3
import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http import HTTPStatus
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo


BASE_DIR = Path(os.environ.get("ACCOUNT_MONITOR_BASE", "/opt/account-monitor"))
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"
DB_PATH = DATA_DIR / "account-monitor.db"
CREDENTIALS_PATH = BASE_DIR / "credentials.json"
PLAINTEXT_CREDENTIALS_PATH = BASE_DIR / "panel-credentials.txt"
APP_PATH = Path(__file__).resolve()
APP_VERSION = "1.1.0"
DEFAULT_UPDATE_MANIFEST_URL = "https://raw.githubusercontent.com/SongJaaaaaa/sub2api-account-monitor/main/version.json"

DEFAULT_SUB2API_URL = "http://127.0.0.1:8080"
DEFAULT_POLL_SECONDS = 300
DEFAULT_COOLDOWN_SECONDS = 300
DEFAULT_REMOTE_THRESHOLD_USD = 1.0
DEFAULT_LOCAL_BUDGET_USD = 10.0

TRIGGER_THRESHOLD = "remote_threshold"
TRIGGER_TWO_INCREASES = "two_increases"
TRIGGER_MONITOR_ONLY = "monitor_only"

STATE_WATCHING = "watching"
STATE_SUSPECT = "suspect"
STATE_ACTIVE = "active"
STATE_COOLDOWN = "cooldown"
STATE_UNAVAILABLE = "unavailable"

EVENT_OPERATION_TYPES = ("config", "activated", "disabled", "reset_baseline", "manual_disable", "logs_cleared")


APP_TIMEZONE = os.environ.get("ACCOUNT_MONITOR_TZ", "Asia/Shanghai")


def local_ts():
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    except Exception:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())


def utc_ts():
    try:
        return datetime.now(ZoneInfo(APP_TIMEZONE)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return local_ts()


def parse_ts(value):
    if not value:
        return 0
    try:
        dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
        return int(dt.replace(tzinfo=ZoneInfo(APP_TIMEZONE)).timestamp())
    except ValueError:
        return 0


def format_ts(timestamp):
    try:
        return datetime.fromtimestamp(timestamp, ZoneInfo(APP_TIMEZONE)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))


def ensure_dirs():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(BASE_DIR, 0o700)
    except OSError:
        pass


def connect_db():
    ensure_dirs()
    con = sqlite3.connect(DB_PATH, timeout=60)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 60000")
    con.execute("PRAGMA journal_mode = WAL")
    return con


def init_db():
    with connect_db() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_snapshots (
              account_id INTEGER PRIMARY KEY,
              name TEXT NOT NULL DEFAULT '',
              platform TEXT NOT NULL DEFAULT '',
              account_type TEXT NOT NULL DEFAULT '',
              status TEXT NOT NULL DEFAULT '',
              schedulable INTEGER NOT NULL DEFAULT 0,
              snapshot_json TEXT NOT NULL DEFAULT '{}',
              updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitor_configs (
              account_id INTEGER PRIMARY KEY,
              enabled INTEGER NOT NULL DEFAULT 0,
              trigger_mode TEXT NOT NULL DEFAULT 'monitor_only',
              remote_threshold_usd REAL NOT NULL DEFAULT 1.0,
              local_budget_usd REAL NOT NULL DEFAULT 10.0,
              poll_interval_sec INTEGER NOT NULL DEFAULT 300,
              cooldown_sec INTEGER NOT NULL DEFAULT 300,
              state TEXT NOT NULL DEFAULT 'watching',
              remote_baseline_usd REAL,
              remote_last_usd REAL,
              remote_delta_usd REAL NOT NULL DEFAULT 0,
              local_baseline_usd REAL,
              local_last_usd REAL,
              local_spent_usd REAL NOT NULL DEFAULT 0,
              suspect_count INTEGER NOT NULL DEFAULT 0,
              last_remote_check_at TEXT,
              last_local_check_at TEXT,
              last_transition_at TEXT,
              error TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              FOREIGN KEY(account_id) REFERENCES account_snapshots(account_id)
            );

            CREATE TABLE IF NOT EXISTS events (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              account_id INTEGER,
              level TEXT NOT NULL,
              event_type TEXT NOT NULL,
              message TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitor_checks (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              account_id INTEGER NOT NULL,
              check_kind TEXT NOT NULL,
              result TEXT NOT NULL,
              state TEXT NOT NULL,
              remote_baseline_usd REAL,
              remote_last_usd REAL,
              remote_delta_usd REAL,
              local_baseline_usd REAL,
              local_last_usd REAL,
              local_spent_usd REAL,
              message TEXT NOT NULL DEFAULT '',
              error TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL,
              FOREIGN KEY(account_id) REFERENCES account_snapshots(account_id)
            );
            """
        )
        defaults = {
            "sub2api_url": DEFAULT_SUB2API_URL,
            "admin_email": "",
            "admin_password": "",
            "admin_api_key": "",
            "default_poll_sec": str(DEFAULT_POLL_SECONDS),
            "default_cooldown_sec": str(DEFAULT_COOLDOWN_SECONDS),
            "default_remote_threshold_usd": str(DEFAULT_REMOTE_THRESHOLD_USD),
            "default_local_budget_usd": str(DEFAULT_LOCAL_BUDGET_USD),
            "update_manifest_url": DEFAULT_UPDATE_MANIFEST_URL,
        }
        for key, value in defaults.items():
            con.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        ensure_column(con, "monitor_configs", "local_last_usd", "REAL")
        ensure_column(con, "monitor_checks", "local_last_usd", "REAL")
        ensure_column(con, "monitor_checks", "remote_total_usd", "REAL")


def ensure_column(con, table, column, definition):
    rows = con.execute(f"PRAGMA table_info({table})").fetchall()
    if column not in {row["name"] for row in rows}:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def get_settings():
    with connect_db() as con:
        rows = con.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def save_settings(values):
    with connect_db() as con:
        for key, value in values.items():
            con.execute(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, "" if value is None else str(value)),
            )


def public_settings():
    settings = get_settings()
    return {
        "sub2api_url": settings.get("sub2api_url", DEFAULT_SUB2API_URL),
        "admin_email": settings.get("admin_email", ""),
        "admin_password": "",
        "admin_api_key": "",
        "has_admin_password": bool(settings.get("admin_password")),
        "has_admin_api_key": bool(settings.get("admin_api_key")),
        "update_manifest_url": settings.get("update_manifest_url", DEFAULT_UPDATE_MANIFEST_URL),
        "app_version": APP_VERSION,
    }


def pbkdf2_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260000)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
    }


def verify_password(password, stored):
    salt = base64.b64decode(stored["salt"])
    expected = base64.b64decode(stored["hash"])
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260000)
    return hmac.compare_digest(actual, expected)


def ensure_credentials():
    ensure_dirs()
    if CREDENTIALS_PATH.exists():
        return json.loads(CREDENTIALS_PATH.read_text(encoding="utf-8"))

    username = "admin"
    password = secrets.token_urlsafe(18)
    record = {
        "username": username,
        "password": pbkdf2_hash(password),
        "session_secret": secrets.token_urlsafe(48),
        "created_at": utc_ts(),
    }
    CREDENTIALS_PATH.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    PLAINTEXT_CREDENTIALS_PATH.write_text(
        f"username={username}\npassword={password}\ncreated_at={record['created_at']}\n",
        encoding="utf-8",
    )
    for path in (CREDENTIALS_PATH, PLAINTEXT_CREDENTIALS_PATH):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return record


def get_credentials():
    return ensure_credentials()


def b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def sign_session(username, max_age=86400):
    secret = get_credentials()["session_secret"].encode("utf-8")
    exp = int(time.time()) + max_age
    payload = f"{username}:{exp}:{secrets.token_urlsafe(12)}"
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).digest()
    return f"{b64url(payload.encode('utf-8'))}.{b64url(sig)}"


def verify_session(token):
    if not token or "." not in token:
        return None
    payload_b64, sig_b64 = token.split(".", 1)
    try:
        payload = base64.urlsafe_b64decode(payload_b64 + "===")
        sig = base64.urlsafe_b64decode(sig_b64 + "===")
    except Exception:
        return None
    secret = get_credentials()["session_secret"].encode("utf-8")
    expected = hmac.new(secret, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        username, exp_text, _nonce = payload.decode("utf-8").split(":", 2)
        if int(exp_text) < int(time.time()):
            return None
    except Exception:
        return None
    return username


def h(value):
    return html.escape("" if value is None else str(value), quote=True)


def as_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def as_int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def boolish(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def version_parts(version):
    parts = []
    for part in re.findall(r"\d+", str(version or "")):
        parts.append(int(part))
    return tuple(parts or [0])


def is_newer_version(candidate, current=APP_VERSION):
    return version_parts(candidate) > version_parts(current)


def fetch_json_url(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": f"account-monitor/{APP_VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    return json.loads(raw)


def update_status():
    settings = get_settings()
    manifest_url = settings.get("update_manifest_url", DEFAULT_UPDATE_MANIFEST_URL)
    result = {
        "current_version": APP_VERSION,
        "manifest_url": manifest_url,
        "latest_version": "",
        "has_update": False,
        "notes": "",
        "app_url": "",
    }
    if not manifest_url:
        return result
    manifest = fetch_json_url(manifest_url)
    latest = str(manifest.get("version") or "")
    result.update(
        {
            "latest_version": latest,
            "has_update": is_newer_version(latest),
            "notes": manifest.get("notes") or "",
            "app_url": manifest.get("app_url") or "",
        }
    )
    return result


def restart_service_later():
    def worker():
        time.sleep(1)
        try:
            subprocess.Popen(["systemctl", "restart", "account-monitor"])
        except Exception:
            os._exit(0)

    threading.Thread(target=worker, daemon=True).start()


def apply_update_from_manifest():
    status = update_status()
    if not status["has_update"]:
        return {"notice": f"当前已是最新版本 {APP_VERSION}", "update": status}
    app_url = status.get("app_url")
    if not app_url:
        raise RuntimeError("更新清单缺少 app_url")
    req = urllib.request.Request(app_url, headers={"User-Agent": f"account-monitor/{APP_VERSION}"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        new_code = resp.read()
    if b"APP_VERSION" not in new_code or b"def main" not in new_code:
        raise RuntimeError("下载的更新文件看起来不是账号监控器 app.py")
    backup = APP_PATH.with_name(f"{APP_PATH.name}.before-update-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}")
    shutil.copy2(APP_PATH, backup)
    tmp_path = APP_PATH.with_suffix(".py.update.tmp")
    tmp_path.write_bytes(new_code)
    os.replace(tmp_path, APP_PATH)
    restart_service_later()
    return {"notice": f"已更新到 {status['latest_version']}，服务正在重启", "update": status}


def log_event(account_id, level, event_type, message, con=None):
    sql = "INSERT INTO events (account_id, level, event_type, message, created_at) VALUES (?, ?, ?, ?, ?)"
    args = (account_id, level, event_type, message, utc_ts())
    if con is not None:
        con.execute(sql, args)
        return
    with connect_db() as own_con:
        own_con.execute(sql, args)


def log_monitor_check(account_id, check_kind, result, state, values=None, message="", error="", con=None):
    values = values or {}
    sql = """
    INSERT INTO monitor_checks (
      account_id, check_kind, result, state, remote_baseline_usd, remote_last_usd,
      remote_delta_usd, remote_total_usd, local_baseline_usd, local_last_usd, local_spent_usd,
      message, error, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    args = (
        account_id,
        check_kind,
        result,
        state or "",
        values.get("remote_baseline_usd"),
        values.get("remote_last_usd"),
        values.get("remote_delta_usd"),
        values.get("remote_total_usd"),
        values.get("local_baseline_usd"),
        values.get("local_last_usd"),
        values.get("local_spent_usd"),
        message or "",
        error or "",
        utc_ts(),
    )
    if con is not None:
        con.execute(sql, args)
        return
    with connect_db() as own_con:
        own_con.execute(sql, args)


def cfg_check_values(cfg, **overrides):
    values = {
        "remote_baseline_usd": cfg["remote_baseline_usd"] if cfg and "remote_baseline_usd" in cfg.keys() else None,
        "remote_last_usd": cfg["remote_last_usd"] if cfg and "remote_last_usd" in cfg.keys() else None,
        "remote_delta_usd": cfg["remote_delta_usd"] if cfg and "remote_delta_usd" in cfg.keys() else None,
        "remote_total_usd": None,
        "local_baseline_usd": cfg["local_baseline_usd"] if cfg and "local_baseline_usd" in cfg.keys() else None,
        "local_last_usd": cfg["local_last_usd"] if cfg and "local_last_usd" in cfg.keys() else None,
        "local_spent_usd": cfg["local_spent_usd"] if cfg and "local_spent_usd" in cfg.keys() else None,
    }
    values.update(overrides)
    return values


def zh_message(message):
    msg = str(message or "")
    if not msg:
        return ""
    trigger_labels = {
        TRIGGER_THRESHOLD: "远程增量阈值",
        TRIGGER_TWO_INCREASES: "二次确认增加",
        TRIGGER_MONITOR_ONLY: "只监控",
    }
    replacements = [
        ("monitor enabled", "监控已开启"),
        ("monitor disabled", "监控已关闭"),
        ("monitor saved", "监控配置已保存"),
        ("enabled=1", "开启=是"),
        ("enabled=0", "开启=否"),
        ("enabled=True", "开启=是"),
        ("enabled=False", "开启=否"),
        ("mode=remote_threshold", "模式=远程增量阈值"),
        ("mode=two_increases", "模式=二次确认增加"),
        ("mode=monitor_only", "模式=只监控"),
        ("remote_threshold=", "远程阈值="),
        ("local_budget=", "本地额度="),
        ("cooldown=", "冷却时间="),
        ("poll=", "监控间隔="),
        ("remote baseline set", "已记录远程用量基线"),
        ("active budget checked", "已检查本地额度"),
        ("remote usage cost is not available", "无法读取远程用量"),
        ("remote usage unavailable", "远程用量暂不可用"),
        ("cooldown finished", "冷却结束，已恢复监控"),
        ("baseline set", "已记录远程用量基线"),
        ("remote checked", "已完成远程用量检测"),
        ("poll failed", "后台轮询检测失败"),
        ("remote baseline reset", "已重置远程用量基线"),
        ("disabled by panel", "已在面板中手动禁用账号"),
        ("local budget reached", "本地额度已达到"),
        ("disabled after local budget", "本地额度用完后已禁用"),
        ("remote unavailable", "远程用量暂不可用"),
        ("activated", "已触发启用"),
        ("watching", "监控中"),
        ("cooldown", "冷却中"),
        ("not enabled", "未开启监控"),
    ]
    for old, new in replacements:
        msg = msg.replace(old, new)
    match = re.search(r"remote delta \$([0-9.]+) triggered mode ([a-z_]+)", msg)
    if match:
        mode = trigger_labels.get(match.group(2), match.group(2))
        msg = f"远程用量增量 ${match.group(1)} 已触发规则：{mode}"
    return msg


class Sub2APIClient:
    def __init__(self, settings):
        self.base = (settings.get("sub2api_url") or DEFAULT_SUB2API_URL).rstrip("/")
        self.email = settings.get("admin_email") or ""
        self.password = settings.get("admin_password") or ""
        self.admin_api_key = settings.get("admin_api_key") or ""
        self.token = None
        self.cookiejar = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookiejar))

    def api_url(self, path):
        prefix = "" if self.base.endswith("/api/v1") else "/api/v1"
        return self.base + prefix + path

    def request(self, method, path, payload=None, params=None, auth=True, timeout=30):
        url = self.api_url(path)
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if auth:
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            elif self.admin_api_key:
                headers["Authorization"] = f"Bearer {self.admin_api_key}"
                headers["X-Admin-API-Key"] = self.admin_api_key
                headers["X-API-Key"] = self.admin_api_key
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise RuntimeError(f"{method} {path} failed: HTTP {exc.code} {detail[:300]}")
        if not raw:
            return None
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return raw
        if isinstance(body, dict) and "code" in body:
            if body.get("code") == 0:
                return body.get("data")
            raise RuntimeError(body.get("message") or body.get("error") or json.dumps(body, ensure_ascii=False))
        return body

    def login(self):
        if self.token or self.admin_api_key:
            return
        if not self.email or not self.password:
            raise RuntimeError("Sub2API admin email/password or Admin API Key is not configured")
        attempts = [
            {"email": self.email, "password": self.password},
            {"username": self.email, "password": self.password},
        ]
        last_error = None
        for payload in attempts:
            try:
                data = self.request("POST", "/auth/login", payload, auth=False)
                if isinstance(data, dict):
                    token = data.get("access_token") or data.get("token") or data.get("jwt")
                    if token:
                        self.token = token
                        return
                return
            except Exception as exc:
                last_error = exc
        raise RuntimeError(f"Sub2API login failed: {last_error}")

    def authed(self):
        self.login()
        return self

    def list_accounts(self):
        self.login()
        accounts = []
        page = 1
        while page <= 20:
            data = self.request("GET", "/admin/accounts", params={"page": page, "page_size": 200})
            items, total = normalize_page(data)
            accounts.extend(items)
            if not items or len(accounts) >= total > 0:
                break
            page += 1
        return accounts

    def get_usage(self, account_id):
        self.login()
        return self.request(
            "GET",
            f"/admin/accounts/{account_id}/usage",
            params={"source": "active", "force": "true", "timezone": APP_TIMEZONE},
            timeout=45,
        )

    def get_local_cost(self, account_id):
        self.login()
        for path, params in (
            (f"/admin/accounts/{account_id}/stats", {"days": 30}),
            (f"/admin/accounts/{account_id}/today-stats", None),
        ):
            try:
                data = self.request("GET", path, params=params)
                cost = extract_local_cost(data)
                if cost is not None:
                    return cost
            except Exception:
                continue
        return None

    def set_status(self, account_id, status):
        self.login()
        return self.request("PUT", f"/admin/accounts/{account_id}", {"status": status})

    def set_schedulable(self, account_id, schedulable):
        self.login()
        return self.request(
            "POST",
            f"/admin/accounts/{account_id}/schedulable",
            {"schedulable": bool(schedulable)},
        )


def normalize_page(data):
    if isinstance(data, list):
        return data, len(data)
    if not isinstance(data, dict):
        return [], 0
    for key in ("items", "accounts", "data", "records", "list"):
        value = data.get(key)
        if isinstance(value, list):
            return value, as_int(data.get("total"), len(value))
    return [], 0


def extract_nested_number(data, paths):
    if not isinstance(data, dict):
        return None
    for path in paths:
        cur = data
        ok = True
        for part in path:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and isinstance(cur, (int, float)):
            return float(cur)
    return None


def extract_remote_total(data, remote_cost=None):
    paths = [
        ("seven_day", "window_stats", "total"),
        ("seven_day", "window_stats", "limit"),
        ("seven_day", "window_stats", "quota"),
        ("seven_day", "window_stats", "budget"),
        ("seven_day", "window_stats", "total_cost"),
        ("seven_day", "window_stats", "limit_cost"),
        ("seven_day", "total"),
        ("seven_day", "limit"),
        ("seven_day", "quota"),
        ("seven_day", "budget"),
        ("total_usd",),
        ("quota_usd",),
        ("limit_usd",),
        ("budget_usd",),
    ]
    total = extract_nested_number(data, paths)
    if total is not None:
        return total
    if not isinstance(data, dict) or remote_cost in (None, 0):
        return None
    utilization = extract_nested_number(data, [("seven_day", "utilization"), ("utilization",)])
    if utilization is None or utilization <= 0:
        return None
    return float(remote_cost) * 100 / utilization


def extract_remote_cost(data):
    paths = [
        ("seven_day", "window_stats", "cost"),
        ("seven_day_sonnet", "window_stats", "cost"),
        ("five_hour", "window_stats", "cost"),
        ("gemini_shared_daily", "window_stats", "cost"),
        ("gemini_pro_daily", "window_stats", "cost"),
        ("gemini_flash_daily", "window_stats", "cost"),
        ("cost",),
        ("total_cost",),
        ("used_usd",),
    ]
    return extract_nested_number(data, paths)


def extract_local_cost(data):
    paths = [
        ("summary", "total_cost"),
        ("summary", "today", "cost"),
        ("total_cost",),
        ("cost",),
        ("account_cost",),
        ("actual_cost",),
        ("today_cost",),
    ]
    return extract_nested_number(data, paths)


def account_name(account):
    return account.get("name") or account.get("email") or account.get("id") or "account"


def sync_accounts():
    client = Sub2APIClient(get_settings()).authed()
    accounts = client.list_accounts()
    now = utc_ts()
    active_ids = []
    with connect_db() as con:
        for account in accounts:
            account_id = int(account.get("id"))
            active_ids.append(account_id)
            con.execute(
                """
                INSERT INTO account_snapshots (
                  account_id, name, platform, account_type, status, schedulable, snapshot_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                  name = excluded.name,
                  platform = excluded.platform,
                  account_type = excluded.account_type,
                  status = excluded.status,
                  schedulable = excluded.schedulable,
                  snapshot_json = excluded.snapshot_json,
                  updated_at = excluded.updated_at
                """,
                (
                    account_id,
                    str(account_name(account)),
                    str(account.get("platform") or ""),
                    str(account.get("type") or ""),
                    str(account.get("status") or ""),
                    1 if account.get("schedulable") else 0,
                    json.dumps(account, ensure_ascii=False),
                    now,
                ),
            )
        removed = 0
        if active_ids:
            placeholders = ",".join("?" for _ in active_ids)
            stale_rows = con.execute(
                f"SELECT account_id FROM account_snapshots WHERE account_id NOT IN ({placeholders})",
                active_ids,
            ).fetchall()
            removed = len(stale_rows)
            if stale_rows:
                con.execute(
                    f"DELETE FROM monitor_configs WHERE account_id NOT IN ({placeholders})",
                    active_ids,
                )
                con.execute(
                    f"DELETE FROM monitor_checks WHERE account_id NOT IN ({placeholders})",
                    active_ids,
                )
                con.execute(
                    f"DELETE FROM account_snapshots WHERE account_id NOT IN ({placeholders})",
                    active_ids,
                )
        else:
            removed = con.execute("SELECT COUNT(*) FROM account_snapshots").fetchone()[0]
            con.execute("DELETE FROM monitor_configs")
            con.execute("DELETE FROM monitor_checks")
            con.execute("DELETE FROM account_snapshots")
    return {"synced": len(accounts), "removed": removed}


def sync_accounts_notice(result):
    if isinstance(result, int):
        return f"已同步 {result} 个账号"
    synced = int(result.get("synced", 0))
    removed = int(result.get("removed", 0))
    if removed:
        return f"已同步 {synced} 个账号，已移除 {removed} 个本地旧账号"
    return f"已同步 {synced} 个账号"


def ensure_monitor_config(account_id, form):
    now = utc_ts()
    enabled = 1 if boolish(form.get("enabled")) else 0
    trigger_mode = form.get("trigger_mode") or TRIGGER_MONITOR_ONLY
    if trigger_mode not in (TRIGGER_THRESHOLD, TRIGGER_TWO_INCREASES, TRIGGER_MONITOR_ONLY):
        trigger_mode = TRIGGER_MONITOR_ONLY
    poll = max(60, as_int(form.get("poll_interval_sec"), DEFAULT_POLL_SECONDS))
    cooldown = max(60, as_int(form.get("cooldown_sec"), DEFAULT_COOLDOWN_SECONDS))
    threshold = max(0.0, as_float(form.get("remote_threshold_usd"), DEFAULT_REMOTE_THRESHOLD_USD))
    budget = max(0.0, as_float(form.get("local_budget_usd"), DEFAULT_LOCAL_BUDGET_USD))
    with connect_db() as con:
        exists = con.execute(
            "SELECT enabled FROM monitor_configs WHERE account_id = ?",
            (account_id,),
        ).fetchone()
        previous_enabled = int(exists["enabled"] or 0) if exists else None
        if exists:
            con.execute(
                """
                UPDATE monitor_configs
                SET enabled = ?, trigger_mode = ?, remote_threshold_usd = ?, local_budget_usd = ?,
                    poll_interval_sec = ?, cooldown_sec = ?, updated_at = ?
                WHERE account_id = ?
                """,
                (enabled, trigger_mode, threshold, budget, poll, cooldown, now, account_id),
            )
        else:
            con.execute(
                """
                INSERT INTO monitor_configs (
                  account_id, enabled, trigger_mode, remote_threshold_usd, local_budget_usd,
                  poll_interval_sec, cooldown_sec, state, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (account_id, enabled, trigger_mode, threshold, budget, poll, cooldown, STATE_WATCHING, now, now),
            )
    if previous_enabled is None:
        action = "enabled" if enabled else "saved"
    elif previous_enabled != enabled:
        action = "enabled" if enabled else "disabled"
    else:
        action = "saved"
    log_event(
        account_id,
        "info",
        "config",
        f"monitor {action}: enabled={enabled}, mode={trigger_mode}, remote_threshold=${threshold:.4f}, local_budget=${budget:.4f}",
    )


def set_account_disabled(client, account_id):
    try:
        client.set_schedulable(account_id, False)
    finally:
        client.set_status(account_id, "inactive")


def set_account_enabled(client, account_id):
    client.set_status(account_id, "active")
    client.set_schedulable(account_id, True)


def activate_account(client, con, cfg, reason):
    account_id = cfg["account_id"]
    local_cost = client.get_local_cost(account_id)
    if local_cost is None:
        raise RuntimeError("could not read local Sub2API account cost")
    set_account_enabled(client, account_id)
    now = utc_ts()
    con.execute(
        """
        UPDATE monitor_configs
        SET state = ?, local_baseline_usd = ?, local_last_usd = ?, local_spent_usd = 0,
            suspect_count = 0, last_local_check_at = ?, last_transition_at = ?,
            error = '', updated_at = ?
        WHERE account_id = ?
        """,
        (STATE_ACTIVE, local_cost, local_cost, now, now, now, account_id),
    )
    log_event(account_id, "info", "activated", reason, con=con)


def disable_for_budget(client, con, cfg, spent, local_cost=None):
    account_id = cfg["account_id"]
    set_account_disabled(client, account_id)
    now = utc_ts()
    values = cfg_check_values(cfg, local_last_usd=local_cost, local_spent_usd=spent)
    con.execute(
        """
        UPDATE monitor_configs
        SET state = ?, local_last_usd = ?, local_spent_usd = ?, last_transition_at = ?,
            last_local_check_at = ?, error = '', updated_at = ?
        WHERE account_id = ?
        """,
        (STATE_COOLDOWN, local_cost, spent, now, now, now, account_id),
    )
    log_monitor_check(
        account_id,
        "local",
        "disabled",
        STATE_COOLDOWN,
        values,
        f"local budget reached: ${spent:.4f}",
        con=con,
    )
    log_event(account_id, "info", "disabled", f"local budget reached: ${spent:.4f}", con=con)


def monitor_one(account_id, force=False):
    client = Sub2APIClient(get_settings()).authed()
    with connect_db() as con:
        cfg = con.execute("SELECT * FROM monitor_configs WHERE account_id = ?", (account_id,)).fetchone()
        if not cfg or not cfg["enabled"]:
            return "not enabled"
        now = utc_ts()
        state = cfg["state"] or STATE_WATCHING

        if state == STATE_ACTIVE:
            local_cost = client.get_local_cost(account_id)
            if local_cost is None:
                raise RuntimeError("could not read local Sub2API account cost")
            baseline = cfg["local_baseline_usd"]
            if baseline is None:
                baseline = local_cost
            spent = max(0.0, float(local_cost) - float(baseline))
            if spent >= float(cfg["local_budget_usd"]) > 0:
                disable_for_budget(client, con, cfg, spent, local_cost)
                return "disabled after local budget"
            con.execute(
                """
                UPDATE monitor_configs
                SET local_baseline_usd = ?, local_last_usd = ?, local_spent_usd = ?,
                    last_local_check_at = ?, error = '', updated_at = ?
                WHERE account_id = ?
                """,
                (baseline, local_cost, spent, now, now, account_id),
            )
            log_monitor_check(
                account_id,
                "local",
                "ok",
                STATE_ACTIVE,
                cfg_check_values(
                    cfg,
                    local_baseline_usd=baseline,
                    local_last_usd=local_cost,
                    local_spent_usd=spent,
                ),
                "active budget checked",
                con=con,
            )
            return "active budget checked"

        if state == STATE_COOLDOWN:
            last = parse_ts(cfg["last_transition_at"])
            if not force and int(time.time()) - last < int(cfg["cooldown_sec"]):
                return "cooldown"
            usage = client.get_usage(account_id)
            remote_cost = extract_remote_cost(usage)
            remote_total = extract_remote_total(usage, remote_cost)
            if remote_cost is None:
                con.execute(
                    """
                    UPDATE monitor_configs
                    SET state = ?, error = ?, last_remote_check_at = ?, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (STATE_UNAVAILABLE, "remote usage cost is not available", now, now, account_id),
                )
                log_monitor_check(
                    account_id,
                    "remote",
                    "unavailable",
                    STATE_UNAVAILABLE,
                    cfg_check_values(cfg),
                    "remote usage unavailable",
                    "remote usage cost is not available",
                    con=con,
                )
                return "remote unavailable"
            con.execute(
                """
                UPDATE monitor_configs
                SET state = ?, remote_baseline_usd = ?, remote_last_usd = ?,
                    remote_delta_usd = 0, suspect_count = 0, last_remote_check_at = ?,
                    last_transition_at = ?, error = '', updated_at = ?
                WHERE account_id = ?
                """,
                (STATE_WATCHING, remote_cost, remote_cost, now, now, now, account_id),
            )
            log_event(account_id, "info", "watching", f"cooldown finished, baseline=${remote_cost:.4f}", con=con)
            log_monitor_check(
                account_id,
                "remote",
                "ok",
                STATE_WATCHING,
                cfg_check_values(
                    cfg,
                    remote_baseline_usd=remote_cost,
                    remote_last_usd=remote_cost,
                    remote_delta_usd=0,
                    remote_total_usd=remote_total,
                ),
                "cooldown finished",
                con=con,
            )
            return "watching"

        usage = client.get_usage(account_id)
        remote_cost = extract_remote_cost(usage)
        remote_total = extract_remote_total(usage, remote_cost)
        if remote_cost is None:
            con.execute(
                """
                UPDATE monitor_configs
                SET state = ?, error = ?, last_remote_check_at = ?, updated_at = ?
                WHERE account_id = ?
                """,
                (STATE_UNAVAILABLE, "remote usage cost is not available", now, now, account_id),
            )
            log_monitor_check(
                account_id,
                "remote",
                "unavailable",
                STATE_UNAVAILABLE,
                cfg_check_values(cfg),
                "remote usage unavailable",
                "remote usage cost is not available",
                con=con,
            )
            return "remote unavailable"

        baseline = cfg["remote_baseline_usd"]
        if baseline is None or state == STATE_UNAVAILABLE:
            set_account_disabled(client, account_id)
            con.execute(
                """
                UPDATE monitor_configs
                SET state = ?, remote_baseline_usd = ?, remote_last_usd = ?,
                    remote_delta_usd = 0, suspect_count = 0, last_remote_check_at = ?,
                    last_transition_at = ?, error = '', updated_at = ?
                WHERE account_id = ?
                """,
                (STATE_WATCHING, remote_cost, remote_cost, now, now, now, account_id),
            )
            log_event(account_id, "info", "baseline", f"remote baseline set: ${remote_cost:.4f}", con=con)
            log_monitor_check(
                account_id,
                "remote",
                "ok",
                STATE_WATCHING,
                cfg_check_values(
                    cfg,
                    remote_baseline_usd=remote_cost,
                    remote_last_usd=remote_cost,
                    remote_delta_usd=0,
                    remote_total_usd=remote_total,
                ),
                "baseline set",
                con=con,
            )
            return "baseline set"

        delta = max(0.0, float(remote_cost) - float(baseline))
        previous = cfg["remote_last_usd"]
        increased = previous is not None and remote_cost > float(previous)
        suspect_count = int(cfg["suspect_count"] or 0)
        trigger_mode = cfg["trigger_mode"]
        next_state = STATE_WATCHING
        if trigger_mode == TRIGGER_TWO_INCREASES:
            suspect_count = suspect_count + 1 if increased else 0
            next_state = STATE_SUSPECT if suspect_count == 1 else STATE_WATCHING
            should_activate = suspect_count >= 2
        elif trigger_mode == TRIGGER_THRESHOLD:
            should_activate = delta >= float(cfg["remote_threshold_usd"]) > 0
        else:
            should_activate = False

        con.execute(
            """
            UPDATE monitor_configs
            SET state = ?, remote_last_usd = ?, remote_delta_usd = ?, suspect_count = ?,
                last_remote_check_at = ?, error = '', updated_at = ?
            WHERE account_id = ?
            """,
            (next_state, remote_cost, delta, suspect_count, now, now, account_id),
        )
        if should_activate:
            fresh = con.execute("SELECT * FROM monitor_configs WHERE account_id = ?", (account_id,)).fetchone()
            reason = f"remote delta ${delta:.4f} triggered mode {trigger_mode}"
            log_monitor_check(
                account_id,
                "remote",
                "activated",
                STATE_ACTIVE,
                cfg_check_values(
                    cfg,
                    remote_last_usd=remote_cost,
                    remote_delta_usd=delta,
                    remote_total_usd=remote_total,
                ),
                reason,
                con=con,
            )
            activate_account(client, con, fresh, reason)
            return "activated"
        log_monitor_check(
            account_id,
            "remote",
            "ok",
            next_state,
            cfg_check_values(
                cfg,
                remote_last_usd=remote_cost,
                remote_delta_usd=delta,
                remote_total_usd=remote_total,
            ),
            "remote checked",
            con=con,
        )
        return "remote checked"


def due_configs():
    with connect_db() as con:
        rows = con.execute(
            "SELECT * FROM monitor_configs WHERE enabled = 1 ORDER BY account_id"
        ).fetchall()
    now = int(time.time())
    due = []
    for row in rows:
        state = row["state"] or STATE_WATCHING
        if state == STATE_ACTIVE:
            last = parse_ts(row["last_local_check_at"])
            interval = min(60, int(row["poll_interval_sec"] or DEFAULT_POLL_SECONDS))
        elif state == STATE_COOLDOWN:
            last = parse_ts(row["last_transition_at"])
            interval = int(row["cooldown_sec"] or DEFAULT_COOLDOWN_SECONDS)
        else:
            last = parse_ts(row["last_remote_check_at"])
            interval = int(row["poll_interval_sec"] or DEFAULT_POLL_SECONDS)
        if now - last >= interval:
            due.append(row["account_id"])
    return due


def next_check_info(cfg):
    if not cfg or not cfg.get("enabled"):
        return {
            "last_check_source": "",
            "next_check_source": "",
            "next_check_at": "",
            "next_check_in_sec": None,
            "check_endpoint": "",
        }
    state = cfg.get("state") or STATE_WATCHING
    if state == STATE_ACTIVE:
        last_ts = cfg.get("last_local_check_at")
        interval = min(60, as_int(cfg.get("poll_interval_sec"), DEFAULT_POLL_SECONDS))
        source = "local"
        endpoint = "读取本地用量统计接口"
    elif state == STATE_COOLDOWN:
        last_ts = cfg.get("last_transition_at")
        interval = as_int(cfg.get("cooldown_sec"), DEFAULT_COOLDOWN_SECONDS)
        source = "remote"
        endpoint = "冷却结束后读取远程用量接口"
    else:
        last_ts = cfg.get("last_remote_check_at")
        interval = as_int(cfg.get("poll_interval_sec"), DEFAULT_POLL_SECONDS)
        source = "remote"
        endpoint = "读取远程用量接口"
    last = parse_ts(last_ts)
    due_at = last + max(0, interval)
    now = int(time.time())
    next_at = format_ts(due_at) if due_at > 0 else "即将检测"
    if last <= 0:
        next_at = "即将检测"
        in_sec = 0
    else:
        in_sec = max(0, due_at - now)
    last_source = "local" if cfg.get("last_local_check_at") and (
        not cfg.get("last_remote_check_at") or parse_ts(cfg.get("last_local_check_at")) >= parse_ts(cfg.get("last_remote_check_at"))
    ) else "remote" if cfg.get("last_remote_check_at") else ""
    return {
        "last_check_source": last_source,
        "next_check_source": source,
        "next_check_at": next_at,
        "next_check_in_sec": in_sec,
        "check_endpoint": endpoint,
    }


def monitor_loop(stop_event):
    while not stop_event.is_set():
        try:
            for account_id in due_configs():
                try:
                    monitor_one(account_id)
                except Exception as exc:
                    now = utc_ts()
                    with connect_db() as con:
                        con.execute(
                            """
                            UPDATE monitor_configs
                            SET error = ?, updated_at = ?
                            WHERE account_id = ?
                            """,
                            (str(exc)[:500], now, account_id),
                        )
                        cfg = con.execute(
                            "SELECT * FROM monitor_configs WHERE account_id = ?",
                            (account_id,),
                        ).fetchone()
                        log_monitor_check(
                            account_id,
                            "remote",
                            "error",
                            cfg["state"] if cfg else "",
                            cfg_check_values(cfg) if cfg else {},
                            "poll failed",
                            str(exc)[:500],
                            con=con,
                        )
        except Exception as exc:
            print(f"monitor loop error: {exc}", flush=True)
        stop_event.wait(15)


def layout(title, body, username=None, notice=""):
    nav = ""
    if username:
        nav = """
        <form class="logout" method="post" action="/logout">
          <button type="submit">退出</button>
        </form>
        """
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{h(title)}</title>
  <style>
    :root {{
      --bg:#f6f7f9; --panel:#fff; --line:#d9dee7; --text:#18202b;
      --muted:#667085; --brand:#1f6feb; --ok:#188038; --bad:#c5221f;
      --warn:#b26a00; --soft:#eef4ff;
    }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font:14px/1.45 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:var(--bg); color:var(--text); }}
    header {{ display:flex; align-items:center; justify-content:space-between; padding:16px 24px; background:#111827; color:white; }}
    header h1 {{ margin:0; font-size:18px; }}
    main {{ max-width:1280px; margin:24px auto; padding:0 16px 40px; }}
    .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
    .panel {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; margin-bottom:16px; }}
    .summary {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:16px; }}
    .stat {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px; }}
    .stat b {{ display:block; font-size:24px; line-height:1.1; margin-bottom:4px; }}
    h2 {{ margin:0 0 12px; font-size:16px; }}
    label {{ display:block; font-weight:600; margin:10px 0 6px; }}
    input, select {{ width:100%; border:1px solid var(--line); border-radius:6px; padding:8px 9px; font:inherit; background:white; }}
    button, .button {{ border:1px solid var(--brand); background:var(--brand); color:white; border-radius:6px; padding:8px 12px; font-weight:600; cursor:pointer; text-decoration:none; display:inline-block; }}
    button.secondary {{ background:white; color:var(--brand); }}
    button.danger {{ border-color:var(--bad); background:var(--bad); }}
    table {{ width:100%; border-collapse:collapse; }}
    th, td {{ text-align:left; padding:9px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
    th {{ color:var(--muted); font-size:12px; text-transform:uppercase; }}
    code {{ background:#eef2f7; padding:2px 5px; border-radius:4px; word-break:break-all; }}
    .muted {{ color:var(--muted); }}
    .ok {{ color:var(--ok); font-weight:700; }}
    .bad {{ color:var(--bad); font-weight:700; }}
    .warn {{ color:var(--warn); font-weight:700; }}
    .notice {{ border:1px solid #b7d1ff; background:#edf4ff; padding:12px 14px; border-radius:8px; margin-bottom:16px; font-weight:600; }}
    .actions {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
    .logout {{ margin:0; }}
    .login {{ max-width:420px; margin:60px auto; }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:14px; }}
    .card {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; }}
    .card-head {{ display:flex; justify-content:space-between; gap:12px; align-items:flex-start; margin-bottom:12px; }}
    .card-title {{ min-width:0; }}
    .card-title strong {{ display:block; font-size:16px; overflow-wrap:anywhere; }}
    .pill {{ display:inline-flex; align-items:center; border:1px solid var(--line); border-radius:999px; padding:3px 8px; font-size:12px; font-weight:700; white-space:nowrap; }}
    .pill.ok {{ border-color:#b7dfc0; background:#eef9f0; }}
    .pill.bad {{ border-color:#f0b7b5; background:#fff0f0; }}
    .pill.warn {{ border-color:#ffd89a; background:#fff7e8; }}
    .switch {{ display:flex; align-items:center; justify-content:space-between; gap:12px; border:1px solid var(--line); border-radius:8px; padding:10px 12px; background:#f9fafb; }}
    .switch input {{ width:auto; transform:scale(1.25); }}
    .metrics {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin:12px 0; }}
    .metric {{ border:1px solid var(--line); border-radius:8px; padding:10px; background:#fbfcff; }}
    .metric span {{ display:block; color:var(--muted); font-size:12px; margin-bottom:4px; }}
    .metric b {{ font-size:15px; }}
    .form-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; }}
    .form-grid .wide {{ grid-column:1 / -1; }}
    .card .actions {{ margin-top:12px; }}
    .account-list {{ display:flex; flex-direction:column; gap:10px; }}
    .account-row {{ display:grid; grid-template-columns:minmax(220px,1.5fr) repeat(4,minmax(120px,1fr)) auto; gap:12px; align-items:center; border:1px solid var(--line); border-radius:8px; padding:12px; background:#fff; }}
    .account-main strong {{ display:block; font-size:15px; overflow-wrap:anywhere; }}
    .cell-label {{ display:block; color:var(--muted); font-size:12px; margin-bottom:3px; }}
    .link-button {{ border:1px solid var(--line); background:white; color:var(--text); }}
    .modal-toggle {{ position:absolute; opacity:0; pointer-events:none; }}
    .modal {{ display:none; position:fixed; inset:0; z-index:30; }}
    .modal-backdrop {{ position:absolute; inset:0; background:rgba(17,24,39,.48); }}
    .modal-box {{ position:relative; margin:4vh auto; max-width:820px; max-height:92vh; overflow:auto; background:white; border-radius:8px; border:1px solid var(--line); padding:18px; box-shadow:0 24px 60px rgba(15,23,42,.22); }}
    .modal-toggle:checked + .modal {{ display:block; }}
    .modal-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; margin-bottom:12px; }}
    .modal-close {{ border:1px solid var(--line); border-radius:6px; padding:6px 10px; cursor:pointer; background:white; color:var(--muted); }}
    .event-list {{ display:flex; flex-direction:column; gap:10px; }}
    .event-item {{ display:grid; grid-template-columns:150px 1fr; gap:12px; border:1px solid var(--line); border-radius:8px; padding:12px; background:#fff; }}
    .event-title {{ font-weight:700; margin-bottom:4px; }}
    .pager {{ display:flex; justify-content:space-between; align-items:center; gap:12px; margin-top:12px; }}
    .pager .button.disabled {{ color:var(--muted); border-color:var(--line); background:#f3f4f6; pointer-events:none; }}
    @media (max-width:900px) {{ .grid,.summary {{ grid-template-columns:1fr; }} table {{ font-size:12px; }} }}
    @media (max-width:900px) {{ .account-row {{ grid-template-columns:1fr 1fr; }} .account-main {{ grid-column:1 / -1; }} .event-item {{ grid-template-columns:1fr; }} }}
    @media (max-width:520px) {{ .cards {{ grid-template-columns:1fr; }} .metrics,.form-grid {{ grid-template-columns:1fr; }} }}
  </style>
</head>
<body>
  <header><h1>Sub2API 账号监控器</h1>{nav}</header>
  <main>
    {f'<div class="notice">{h(notice)}</div>' if notice else ''}
    {body}
  </main>
</body>
</html>"""


def render_login(error=""):
    body = f"""
    <div class="panel login">
      <h2>登录</h2>
      {f'<p class="bad">{h(error)}</p>' if error else ''}
      <form method="post" action="/login">
        <label>用户名</label>
        <input name="username" autocomplete="username" required>
        <label>密码</label>
        <input name="password" type="password" autocomplete="current-password" required>
        <p><button type="submit">登录</button></p>
      </form>
    </div>
    """
    return layout("登录", body)


def render_spa():
    return """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sub2API 账号监控器</title>
  <script src="https://unpkg.com/vue@3/dist/vue.global.prod.js"></script>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/echarts@5/dist/echarts.min.js"></script>
</head>
<body class="bg-slate-50 text-slate-900">
  <div id="app" v-cloak>
    <header class="border-b border-slate-200 bg-white">
      <div class="mx-auto flex max-w-7xl items-center justify-between px-5 py-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight">Sub2API 账号监控器</h1>
          <p class="mt-1 text-sm text-slate-500">远程用量触发、本地额度控制、自动启停调度</p>
        </div>
        <form method="post" action="/logout">
          <button class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">退出</button>
        </form>
      </div>
    </header>

    <main class="mx-auto grid max-w-7xl gap-5 px-5 py-6 lg:grid-cols-[220px_1fr]">
      <aside class="rounded-lg border border-slate-200 bg-slate-950 p-3 text-white shadow-sm">
        <nav class="grid gap-1">
          <button v-for="item in navItems" :key="item.key" @click="setTab(item.key)" :class="navClass(item.key)">{{ item.label }}</button>
        </nav>
      </aside>
      <div class="min-w-0">
      <div v-if="notice" class="mb-4 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm font-medium text-blue-800">{{ notice }}</div>

      <section v-show="activeTab === 'overview'" class="mb-5 grid gap-3 md:grid-cols-4">
        <div v-for="item in summaryCards" :key="item.label" class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <div class="text-2xl font-semibold">{{ item.value }}</div>
          <div class="mt-1 text-sm text-slate-500">{{ item.label }}</div>
        </div>
      </section>

      <section v-show="activeTab === 'overview'" class="mb-5 grid gap-5 xl:grid-cols-2">
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 class="mb-3 text-base font-semibold">账号状态分布</h2>
          <div ref="stateChart" class="h-72"></div>
        </div>
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 class="mb-3 text-base font-semibold">本地额度使用</h2>
          <div ref="budgetChart" class="h-72"></div>
        </div>
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm xl:col-span-2">
          <h2 class="mb-3 text-base font-semibold">检测趋势</h2>
          <div ref="trendChart" class="h-80"></div>
        </div>
      </section>

      <section v-show="activeTab === 'settings'" class="mb-5 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
        <div class="mb-3 flex items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-semibold">Sub2API 连接配置</h2>
            <p class="mt-1 text-sm text-slate-500">监控器通过这里连接本机 Sub2API 后台，用来读取账号、启用/禁用调度和读取用量。</p>
          </div>
          <button @click="syncAccounts" :title="tips.sync" class="rounded-md bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700" :disabled="loading">{{ loading ? '同步中...' : '同步账号列表' }}</button>
        </div>
        <div class="grid gap-3 md:grid-cols-2">
          <label class="block text-sm font-medium text-slate-700">
            <span class="inline-flex items-center gap-1">Sub2API 地址 <span :title="tips.sub2apiUrl" class="inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full bg-slate-200 text-[11px] font-bold text-slate-600">?</span></span>
            <input v-model="settings.sub2api_url" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
          </label>
          <label class="block text-sm font-medium text-slate-700">
            <span class="inline-flex items-center gap-1">Admin API Key <span :title="tips.adminApiKey" class="inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full bg-slate-200 text-[11px] font-bold text-slate-600">?</span></span>
            <input v-model="settings.admin_api_key" type="password" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
          </label>
          <label class="block text-sm font-medium text-slate-700">
            <span class="inline-flex items-center gap-1">管理员邮箱 <span :title="tips.adminEmail" class="inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full bg-slate-200 text-[11px] font-bold text-slate-600">?</span></span>
            <input v-model="settings.admin_email" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
          </label>
          <label class="block text-sm font-medium text-slate-700">
            <span class="inline-flex items-center gap-1">管理员密码 <span :title="tips.adminPassword" class="inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full bg-slate-200 text-[11px] font-bold text-slate-600">?</span></span>
            <input v-model="settings.admin_password" type="password" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
          </label>
        </div>
        <div class="mt-3 rounded-md border border-blue-100 bg-blue-50 px-3 py-2 text-sm text-blue-900">
          当前这台服务器推荐填写：Sub2API 地址 <b>http://127.0.0.1:8080</b>，认证方式优先填 <b>Admin API Key</b>；没有 Key 时再填管理员邮箱和密码。密码框留空会保留服务器已保存的旧密码。
        </div>
        <button @click="saveSettings" class="mt-3 rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">保存配置</button>
      </section>

      <section v-show="activeTab === 'accounts'" class="mb-5 rounded-lg border border-slate-200 bg-white shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
          <div>
          <h2 class="text-base font-semibold">账号监控</h2>
          <p class="mt-1 text-sm text-slate-500">点击“详情/配置”设置触发模式、远程阈值、本地额度和冷却时间。</p>
          </div>
          <button @click="setTab('checks')" class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-50">监控记录</button>
        </div>
        <div class="overflow-x-auto">
          <table class="min-w-full divide-y divide-slate-200 text-sm">
            <thead class="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
              <tr>
                <th class="px-4 py-3">账号</th>
                <th class="px-4 py-3">状态</th>
                <th class="px-4 py-3">监控</th>
                <th class="px-4 py-3">远程增量</th>
                <th class="px-4 py-3">本地额度</th>
                <th class="px-4 py-3">最近检测</th>
                <th class="px-4 py-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 bg-white">
              <tr v-if="accounts.length === 0">
                <td colspan="7" class="px-4 py-10 text-center text-slate-500">还没有账号，请先同步账号列表。</td>
              </tr>
              <tr v-for="account in accounts" :key="account.account_id" :class="accountRowClass(account)">
                <td class="px-4 py-3">
                  <div class="font-medium text-slate-900">{{ account.name }}</div>
                  <div v-if="account.error" class="mt-1 text-xs font-medium text-red-700">{{ account.error }}</div>
                </td>
                <td class="px-4 py-3"><span :class="badgeClass(account.state, account.error)">{{ stateLabel(account.state) }}</span></td>
                <td class="px-4 py-3">
                  <div :class="account.enabled ? 'font-medium text-emerald-700' : 'text-slate-500'">{{ account.enabled ? '已开启' : '未开启' }}</div>
                  <div class="text-xs text-slate-500">{{ triggerLabel(account.trigger_mode) }}</div>
                </td>
                <td class="px-4 py-3 font-medium">{{ money(account.remote_delta_usd) }}</td>
                <td class="px-4 py-3">{{ money(account.local_spent_usd) }} / {{ money(account.local_budget_usd) }}</td>
                <td class="px-4 py-3 text-slate-500">{{ account.last_remote_check_at || '还没有检测' }}</td>
                <td class="px-4 py-3 text-right">
                  <div class="flex justify-end gap-2">
                    <button @click="openAccount(account)" class="rounded-md border border-slate-300 px-3 py-1.5 text-sm font-medium hover:bg-slate-50">详情/配置</button>
                    <button @click="viewAccountChecks(account)" class="rounded-md border border-slate-300 px-3 py-1.5 text-sm font-medium hover:bg-slate-50">查看记录</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-show="activeTab === 'checks'" class="mb-5 rounded-lg border border-slate-200 bg-white shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
          <div>
            <h2 class="text-base font-semibold">监控记录</h2>
            <p class="mt-1 text-sm text-slate-500">每次远程检测、本地额度检查和异常都会记录在这里。</p>
          </div>
          <div class="text-sm text-slate-500">第 {{ checksPage }} / {{ checksPages }} 页 · 共 {{ checksTotal }} 条</div>
        </div>
        <div class="grid gap-3 border-b border-slate-200 bg-slate-50 px-4 py-4 md:grid-cols-4">
          <label class="block text-sm font-medium text-slate-700">账号
            <select v-model="checkFilters.account_id" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
              <option value="">全部账号</option>
              <option v-for="account in accounts" :key="account.account_id" :value="String(account.account_id)">{{ account.name }}</option>
            </select>
          </label>
          <label class="block text-sm font-medium text-slate-700">类型
            <select v-model="checkFilters.kind" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
              <option value="">全部</option>
              <option value="remote">远程检测</option>
              <option value="local">本地额度</option>
            </select>
          </label>
          <label class="block text-sm font-medium text-slate-700">结果
            <select v-model="checkFilters.result" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
              <option value="">全部</option>
              <option value="ok">正常</option>
              <option value="activated">触发启用</option>
              <option value="disabled">额度关闭</option>
              <option value="unavailable">不可用</option>
              <option value="error">异常</option>
            </select>
          </label>
          <button @click="applyCheckFilters" class="self-end rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800">筛选</button>
        </div>
        <div class="overflow-x-auto">
          <table class="min-w-full divide-y divide-slate-200 text-sm">
            <thead class="bg-white text-left text-xs font-semibold text-slate-500">
              <tr>
                <th class="px-4 py-3">时间</th>
                <th class="px-4 py-3">账号</th>
                <th class="px-4 py-3">类型</th>
                <th class="px-4 py-3">结果</th>
                <th class="px-4 py-3">远程</th>
                <th class="px-4 py-3">本地</th>
                <th class="px-4 py-3">说明</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 bg-white">
              <tr v-if="checks.length === 0">
                <td colspan="7" class="px-4 py-10 text-center text-slate-500">暂无监控记录。</td>
              </tr>
              <tr v-for="check in checks" :key="check.id" :class="checkRowClass(check)">
                <td class="whitespace-nowrap px-4 py-3 font-medium text-slate-700">{{ check.created_at }}</td>
                <td class="px-4 py-3">{{ check.account_name || '账号 #' + check.account_id }}</td>
                <td class="px-4 py-3">{{ checkKindLabel(check.check_kind) }}</td>
                <td class="px-4 py-3"><span :class="checkBadgeClass(check)">{{ checkResultLabel(check.result) }}</span></td>
                <td class="whitespace-nowrap px-4 py-3">{{ money(check.remote_baseline_usd) }} → {{ money(check.remote_last_usd) }}<br><span class="text-xs text-slate-500">增量 {{ money(check.remote_delta_usd) }}</span></td>
                <td class="whitespace-nowrap px-4 py-3">基线 {{ money(check.local_baseline_usd) }}<br><span class="text-xs text-slate-500">已用 {{ money(check.local_spent_usd) }}</span></td>
                <td class="min-w-[240px] px-4 py-3">{{ check.error || check.message || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="flex items-center justify-between border-t border-slate-200 px-4 py-3">
          <button @click="loadChecks(checksPage - 1)" :disabled="checksPage <= 1" class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40">上一页</button>
          <span class="text-sm text-slate-500">当前 {{ checks.length }} 条</span>
          <button @click="loadChecks(checksPage + 1)" :disabled="checksPage >= checksPages" class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40">下一页</button>
        </div>
      </section>

      <section v-show="activeTab === 'events'" class="rounded-lg border border-slate-200 bg-white shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
          <div>
            <h2 class="text-base font-semibold">操作日志</h2>
            <p class="mt-1 text-sm text-slate-500">只记录配置、手动操作和 Sub2API 启停；检测流水已移到监控记录页。</p>
          </div>
          <div class="flex items-center gap-3">
            <div class="text-sm text-slate-500">第 {{ eventPage }} / {{ eventPages }} 页 · 共 {{ eventTotal }} 条</div>
            <button @click="clearEvents" class="rounded-md bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-700">清除全部日志</button>
          </div>
        </div>
        <div class="border-b border-slate-200 bg-slate-50 px-4 py-4">
          <div class="grid gap-3 md:grid-cols-5">
            <label class="block text-sm font-medium text-slate-700">账号
              <select v-model="eventFilters.account_id" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
                <option value="">全部账号</option>
                <option v-for="account in accounts" :key="account.account_id" :value="String(account.account_id)">#{{ account.account_id }} · {{ account.name }}</option>
              </select>
            </label>
            <label class="block text-sm font-medium text-slate-700">事件类型
              <select v-model="eventFilters.kind" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
                <option value="">全部事件</option>
                <option value="enabled">什么时候开启</option>
                <option value="disabled">什么时候关闭</option>
                <option value="config">配置修改</option>
              </select>
            </label>
            <label class="block text-sm font-medium text-slate-700">开始时间
              <input v-model="eventFilters.start_at" type="datetime-local" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
            </label>
            <label class="block text-sm font-medium text-slate-700">结束时间
              <input v-model="eventFilters.end_at" type="datetime-local" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
            </label>
            <label class="block text-sm font-medium text-slate-700">每页
              <select v-model="eventFilters.page_size" class="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm">
                <option value="10">10 条</option>
                <option value="20">20 条</option>
                <option value="50">50 条</option>
              </select>
            </label>
          </div>
          <div class="mt-3 grid gap-3 md:grid-cols-[auto_auto]">
            <button @click="applyEventFilters" class="self-end rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800">筛选</button>
            <button @click="resetEventFilters" class="self-end rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">重置</button>
          </div>
        </div>
        <div class="overflow-x-auto">
          <table class="min-w-full divide-y divide-slate-200 text-sm">
            <thead class="bg-white text-left text-xs font-semibold text-slate-500">
              <tr>
                <th class="px-4 py-3">时间</th>
                <th class="px-4 py-3">账号</th>
                <th class="px-4 py-3">动作</th>
                <th class="px-4 py-3">说明</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 bg-white">
              <tr v-if="events.length === 0">
                <td colspan="4" class="px-4 py-10 text-center text-slate-500">暂无操作日志。</td>
              </tr>
              <tr v-for="event in events" :key="event.id" class="hover:bg-slate-50">
                <td class="whitespace-nowrap px-4 py-3 font-medium text-slate-700">{{ event.created_at }}</td>
                <td class="px-4 py-3">
                  <div class="font-medium text-slate-900">{{ event.account_name || '账号 #' + (event.account_id || '-') }}</div>
                  <div class="text-xs text-slate-500">#{{ event.account_id || '-' }} · {{ event.level }}</div>
                </td>
                <td class="px-4 py-3"><span :class="eventBadgeClass(event)">{{ event.title }}</span></td>
                <td class="min-w-[320px] px-4 py-3">
                  <div class="text-slate-700">{{ event.detail }}</div>
                  <div v-if="event.raw" class="mt-1 max-w-xl truncate text-xs text-slate-400" :title="event.raw">原始信息：{{ event.raw }}</div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="flex items-center justify-between border-t border-slate-200 px-4 py-3">
          <button @click="loadEvents(eventPage - 1)" :disabled="eventPage <= 1" class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40">上一页</button>
          <span class="text-sm text-slate-500">当前 {{ events.length }} 条</span>
          <button @click="loadEvents(eventPage + 1)" :disabled="eventPage >= eventPages" class="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40">下一页</button>
        </div>
      </section>
      </div>
    </main>

    <div v-if="selected" class="fixed inset-0 z-40 flex items-center justify-center bg-slate-900/50 p-4">
      <div class="max-h-[92vh] w-full max-w-3xl overflow-auto rounded-lg bg-white shadow-xl">
        <div class="flex items-start justify-between border-b border-slate-200 px-5 py-4">
          <div>
            <h2 class="text-lg font-semibold">{{ selected.name }}</h2>
            <p class="text-sm text-slate-500">#{{ selected.account_id }} · {{ selected.platform || 'unknown' }} · Sub2API {{ selected.status || '-' }}</p>
          </div>
          <button @click="selected=null" class="rounded-md border border-slate-300 px-3 py-1.5 text-sm">关闭</button>
        </div>
        <div class="space-y-4 px-5 py-4">
          <div class="grid gap-3 md:grid-cols-4">
            <div class="rounded-lg border border-slate-200 p-3"><div class="text-xs text-slate-500">监控状态</div><div class="font-semibold">{{ stateLabel(selected.state) }}</div></div>
            <div class="rounded-lg border border-slate-200 p-3"><div class="text-xs text-slate-500">远程基线</div><div class="font-semibold">{{ money(selected.remote_baseline_usd) }}</div></div>
            <div class="rounded-lg border border-slate-200 p-3"><div class="text-xs text-slate-500">远程当前</div><div class="font-semibold">{{ money(selected.remote_last_usd) }}</div></div>
            <div class="rounded-lg border border-slate-200 p-3"><div class="text-xs text-slate-500">本地已用</div><div class="font-semibold">{{ money(selected.local_spent_usd) }}</div></div>
          </div>

          <label class="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
            <span><b>开启监控</b><br><small class="text-slate-500">保存后会立即检测一次</small></span>
            <input v-model="selected.enabled" type="checkbox" class="h-5 w-5">
          </label>

          <div class="grid gap-3 md:grid-cols-2">
            <label class="block text-sm font-medium text-slate-700 md:col-span-2">触发模式
              <select v-model="selected.trigger_mode" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2">
                <option value="remote_threshold">远程增量阈值</option>
                <option value="two_increases">二次确认增加</option>
                <option value="monitor_only">只监控，不自动启用</option>
              </select>
            </label>
            <label class="block text-sm font-medium text-slate-700">远程阈值 USD
              <input v-model="selected.remote_threshold_usd" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2">
            </label>
            <label class="block text-sm font-medium text-slate-700">本地额度 USD
              <input v-model="selected.local_budget_usd" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2">
            </label>
            <label class="block text-sm font-medium text-slate-700">监控间隔 秒
              <input v-model="selected.poll_interval_sec" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2">
            </label>
            <label class="block text-sm font-medium text-slate-700">关闭冷却 秒
              <input v-model="selected.cooldown_sec" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2">
            </label>
          </div>
          <div v-if="selected.error" class="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">{{ selected.error }}</div>
          <div class="flex flex-wrap gap-2">
            <button @click="saveAccount" class="rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white">保存并立即检测</button>
            <button @click="checkAccount" class="rounded-md border border-slate-300 px-4 py-2 text-sm font-medium">检测</button>
            <button @click="resetBaseline" class="rounded-md border border-slate-300 px-4 py-2 text-sm font-medium">重置基线</button>
            <button @click="disableAccount" class="rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white">禁用</button>
          </div>
          <div class="rounded-lg border border-slate-200">
            <div class="border-b border-slate-200 px-4 py-3 font-semibold">该账号最近监控记录</div>
            <div class="overflow-x-auto">
              <table class="min-w-full divide-y divide-slate-200 text-sm">
                <thead class="bg-slate-50 text-left text-xs font-semibold text-slate-500">
                  <tr><th class="px-4 py-3">时间</th><th class="px-4 py-3">类型</th><th class="px-4 py-3">结果</th><th class="px-4 py-3">远程增量</th><th class="px-4 py-3">本地已用</th><th class="px-4 py-3">说明</th></tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  <tr v-if="selectedChecks.length === 0"><td colspan="6" class="px-4 py-6 text-center text-slate-500">暂无记录。</td></tr>
                  <tr v-for="check in selectedChecks" :key="check.id" :class="checkRowClass(check)">
                    <td class="px-4 py-3">{{ check.created_at }}</td>
                    <td class="px-4 py-3">{{ checkKindLabel(check.check_kind) }}</td>
                    <td class="px-4 py-3"><span :class="checkBadgeClass(check)">{{ checkResultLabel(check.result) }}</span></td>
                    <td class="px-4 py-3">{{ money(check.remote_delta_usd) }}</td>
                    <td class="px-4 py-3">{{ money(check.local_spent_usd) }}</td>
                    <td class="px-4 py-3">{{ check.error || check.message || '-' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <style>[v-cloak]{display:none}</style>
  <script>
  const { createApp } = Vue;
  createApp({
    data() {
      return {
        loading: false,
        notice: '',
        activeTab: 'overview',
        chartObserver: null,
        chartResizeTimer: null,
        autoRefreshTimers: {},
        settings: {},
        accounts: [],
        chartsData: {},
        charts: {},
        chartObserver: null,
        chartResizeTimer: null,
        events: [],
        eventPage: 1,
        eventPages: 1,
        eventTotal: 0,
        checks: [],
        checksPage: 1,
        checksPages: 1,
        checksTotal: 0,
        selectedChecks: [],
        navItems: [
          { key: 'overview', label: '总览' },
          { key: 'accounts', label: '账号监控' },
          { key: 'checks', label: '监控记录' },
          { key: 'events', label: '操作日志' },
          { key: 'settings', label: '设置' },
        ],
        tips: {
          sub2apiUrl: '填 Sub2API 后台 API 地址。当前监控器和 Sub2API 在同一台服务器，推荐 http://127.0.0.1:8080；只有跨服务器管理时才填公网域名。',
          adminApiKey: 'Sub2API 管理员 API Key。填了 Key 就优先用 Key 登录，通常比邮箱密码更稳定；如果没有 Key，可以留空。',
          adminEmail: 'Sub2API 管理员邮箱，例如 Song@qq.com。没有 Admin API Key 时，监控器会用邮箱和密码登录后台。',
          adminPassword: 'Sub2API 管理员密码。为了安全，面板不会回显已保存的密码；留空保存时会继续使用服务器上已保存的旧密码。',
          sync: '立即从 Sub2API 的 admin/accounts 读取当前账号列表。同步后会更新账号信息，并移除本地已经不存在的旧账号。',
        },
        eventFilters: {
          account_id: '',
          kind: '',
          start_at: '',
          end_at: '',
          page_size: '10',
        },
        checkFilters: {
          account_id: '',
          kind: '',
          result: '',
          page_size: '20',
        },
        selected: null,
      };
    },
    computed: {
      summaryCards() {
        const total = this.accounts.length;
        const enabled = this.accounts.filter(a => a.enabled).length;
        const active = this.accounts.filter(a => a.state === 'active').length;
        const unavailable = this.accounts.filter(a => a.state === 'unavailable').length;
        return [
          { label: '已同步账号', value: total },
          { label: '已开启监控', value: enabled },
          { label: '正在调度', value: active },
          { label: '异常账号', value: this.accounts.filter(a => a.error).length || unavailable },
        ];
      }
    },
    mounted() {
      this.refresh();
      window.addEventListener('resize', this.resizeCharts);
    },
    methods: {
      async api(path, opts = {}) {
        const res = await fetch(path, {
          headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
          ...opts,
        });
        const data = await res.json();
        if (!res.ok || data.ok === false) throw new Error(data.error || '请求失败');
        return data;
      },
      async refresh() {
        const data = await this.api('/api/dashboard');
        this.settings = data.settings;
        this.accounts = data.accounts;
        this.chartsData = data.charts || {};
        await this.loadEvents(this.eventPage);
        await this.loadChecks(this.checksPage);
        this.syncSelectedFromAccounts();
        this.$nextTick(this.renderCharts);
      },
      setTab(tab) {
        this.activeTab = tab;
        this.$nextTick(this.renderCharts);
      },
      navClass(tab) {
        return 'rounded-md px-3 py-2 text-left text-sm font-medium ' + (this.activeTab === tab ? 'bg-white text-slate-950' : 'text-slate-300 hover:bg-slate-900 hover:text-white');
      },
      async loadEvents(page = 1) {
        const params = new URLSearchParams({ page: String(page) });
        for (const [key, value] of Object.entries(this.eventFilters)) {
          if (value !== null && value !== undefined && String(value).trim() !== '') {
            params.set(key, value);
          }
        }
        const data = await this.api('/api/events?' + params.toString());
        this.events = data.events;
        this.eventPage = data.page;
        this.eventPages = data.pages;
        this.eventTotal = data.total;
      },
      async loadChecks(page = 1) {
        const params = new URLSearchParams({ page: String(page), page_size: this.checkFilters.page_size || '20' });
        for (const [key, value] of Object.entries(this.checkFilters)) {
          if (value !== null && value !== undefined && String(value).trim() !== '' && key !== 'page_size') {
            params.set(key, value);
          }
        }
        const data = await this.api('/api/monitor-checks?' + params.toString());
        this.checks = data.checks;
        this.checksPage = data.page;
        this.checksPages = data.pages;
        this.checksTotal = data.total;
      },
      async loadSelectedChecks() {
        if (!this.selected) return;
        const data = await this.api('/api/account/checks?account_id=' + this.selected.account_id + '&page=1&page_size=10');
        this.selectedChecks = data.checks || [];
      },
      async applyCheckFilters() {
        await this.loadChecks(1);
      },
      async applyEventFilters() {
        await this.loadEvents(1);
      },
      async resetEventFilters() {
        this.eventFilters = {
          account_id: '',
          kind: '',
          start_at: '',
          end_at: '',
          page_size: '10',
        };
        await this.loadEvents(1);
      },
      async clearEvents() {
        if (!confirm('确认清除全部操作日志？监控记录和图表历史会保留。')) return;
        await this.action('/api/events/clear', {});
        await this.loadEvents(1);
      },
      async saveSettings() {
        await this.action('/api/settings', this.settings, '配置已保存');
      },
      async syncAccounts() {
        await this.action('/api/sync-accounts', this.settings);
      },
      openAccount(account) {
        this.selected = JSON.parse(JSON.stringify(account));
        this.loadSelectedChecks();
      },
      viewAccountChecks(account) {
        this.checkFilters.account_id = String(account.account_id);
        this.setTab('checks');
        this.loadChecks(1);
      },
      syncSelectedFromAccounts() {
        if (!this.selected) return;
        const found = this.accounts.find(a => a.account_id === this.selected.account_id);
        if (found) this.selected = { ...this.selected, ...JSON.parse(JSON.stringify(found)) };
      },
      async saveAccount() {
        await this.accountAction('/api/account/save');
      },
      async checkAccount() {
        await this.accountAction('/api/account/check', false);
      },
      async resetBaseline() {
        await this.accountAction('/api/account/reset-baseline');
      },
      async disableAccount() {
        await this.accountAction('/api/account/disable');
      },
      async accountAction(path, closeAfter = true) {
        await this.action(path, this.selected);
        if (closeAfter) {
          this.selected = null;
        } else {
          await this.loadSelectedChecks();
        }
      },
      async action(path, payload, fallback) {
        try {
          this.loading = true;
          const data = await this.api(path, { method: 'POST', body: JSON.stringify(payload || {}) });
          this.notice = data.notice || fallback || '操作完成';
          await this.refresh();
        } catch (err) {
          this.notice = err.message;
        } finally {
          this.loading = false;
        }
      },
      money(value) {
        if (value === null || value === undefined || value === '') return '-';
        const num = Number(value);
        return Number.isFinite(num) ? '$' + num.toFixed(4) : '-';
      },
      displayText(value) {
        if (!value) return '';
        let text = String(value);
        const replacements = [
          ['active budget checked', '已检查本地额度'],
          ['remote usage cost is not available', '无法读取远程用量'],
          ['remote usage unavailable', '远程用量暂不可用'],
          ['cooldown finished', '冷却结束，已恢复监控'],
          ['baseline set', '已记录远程用量基线'],
          ['remote checked', '已完成远程用量检测'],
          ['poll failed', '后台轮询检测失败'],
          ['remote baseline reset', '已重置远程用量基线'],
          ['disabled by panel', '已在面板中手动禁用账号'],
          ['local budget reached', '本地额度已达到'],
          ['could not read local Sub2API account cost', '无法读取该账号在 Sub2API 内的本地消耗'],
          ['Sub2API admin email/password or Admin API Key is not configured', '未配置 Sub2API 管理员邮箱/密码或 Admin API Key'],
          ['Sub2API login failed', 'Sub2API 登录失败'],
          ['failed: HTTP', '请求失败：HTTP'],
          ['disabled after local budget', '本地额度用完后已禁用'],
          ['remote unavailable', '远程用量暂不可用'],
          ['not enabled', '未开启监控'],
        ];
        for (const [from, to] of replacements) text = text.split(from).join(to);
        text = text.replace(/remote delta \\$([0-9.]+) triggered mode ([a-z_]+)/g, (_, amount, mode) => {
          return '远程用量增量 $' + amount + ' 已触发规则：' + this.triggerLabel(mode);
        });
        return text;
      },
      stateLabel(state) {
        return {
          watching: '监控中',
          suspect: '已发现一次增长',
          active: '已启用调度',
          cooldown: '冷却中',
          unavailable: '不可监控',
        }[state] || '未配置';
      },
      triggerLabel(mode) {
        return {
          remote_threshold: '远程增量阈值',
          two_increases: '二次确认增加',
          monitor_only: '只监控',
        }[mode] || mode || '只监控';
      },
      checkKindLabel(kind) {
        return { remote: '远程检测', local: '本地额度' }[kind] || kind || '-';
      },
      checkResultLabel(result) {
        return { ok: '正常', activated: '触发启用', disabled: '额度关闭', unavailable: '不可用', error: '异常' }[result] || result || '-';
      },
      accountRowClass(account) {
        return account.error ? 'bg-red-50 hover:bg-red-50' : 'hover:bg-slate-50';
      },
      badgeClass(state, error) {
        const base = 'inline-flex rounded-full px-2 py-1 text-xs font-semibold ';
        if (error) return base + 'bg-red-100 text-red-700 ring-1 ring-red-200';
        if (state === 'active') return base + 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200';
        if (state === 'unavailable') return base + 'bg-red-50 text-red-700 ring-1 ring-red-200';
        if (state === 'suspect' || state === 'cooldown') return base + 'bg-amber-50 text-amber-700 ring-1 ring-amber-200';
        return base + 'bg-slate-100 text-slate-700 ring-1 ring-slate-200';
      },
      checkRowClass(check) {
        return (check.error || check.result === 'error' || check.result === 'unavailable') ? 'bg-red-50 text-red-900' : 'hover:bg-slate-50';
      },
      checkBadgeClass(check) {
        const base = 'inline-flex rounded-full px-2 py-1 text-xs font-semibold ';
        if (check.error || check.result === 'error' || check.result === 'unavailable') return base + 'bg-red-100 text-red-700 ring-1 ring-red-200';
        if (check.result === 'activated') return base + 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200';
        if (check.result === 'disabled') return base + 'bg-amber-50 text-amber-700 ring-1 ring-amber-200';
        return base + 'bg-slate-100 text-slate-700 ring-1 ring-slate-200';
      },
      eventBadgeClass(event) {
        const base = 'inline-flex max-w-[180px] rounded-full px-2 py-1 text-xs font-semibold ';
        if (event.level === 'error' || event.event_type === 'poll_failed') return base + 'bg-red-50 text-red-700 ring-1 ring-red-200';
        if (event.event_type === 'activated') return base + 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200';
        if (event.event_type === 'disabled' || event.event_type === 'manual_disable') return base + 'bg-amber-50 text-amber-700 ring-1 ring-amber-200';
        if (event.event_type === 'baseline' || event.event_type === 'watching') return base + 'bg-blue-50 text-blue-700 ring-1 ring-blue-200';
        return base + 'bg-slate-100 text-slate-700 ring-1 ring-slate-200';
      },
      renderCharts() {
        if (this.activeTab !== 'overview' || !window.echarts) return;
        this.renderStateChart();
        this.renderBudgetChart();
        this.renderTrendChart();
        this.resizeChartsLater();
      },
      chart(ref) {
        const el = this.$refs[ref];
        if (!el) return null;
        if (!this.charts[ref]) {
          this.charts[ref] = echarts.init(el);
        }
        return this.charts[ref];
      },
      renderStateChart() {
        const chart = this.chart('stateChart');
        if (!chart) return;
        const data = (this.chartsData.state_counts || []).map(item => ({ name: item.label, value: item.count }));
        chart.setOption({ tooltip: { trigger: 'item' }, series: [{ type: 'pie', radius: ['45%', '70%'], data: data.length ? data : [{ name: '暂无数据', value: 1 }], label: { formatter: '{b}: {c}' } }] });
      },
      renderBudgetChart() {
        const chart = this.chart('budgetChart');
        if (!chart) return;
        const rows = this.chartsData.budget_usage || [];
        chart.setOption({ tooltip: { trigger: 'axis' }, grid: { left: 80, right: 24, top: 20, bottom: 30 }, xAxis: { type: 'value' }, yAxis: { type: 'category', data: rows.map(item => item.name).reverse(), axisLabel: { width: 72, overflow: 'truncate' } }, series: [{ type: 'bar', data: rows.map(item => Number(item.spent || 0)).reverse(), itemStyle: { color: '#2563eb' } }] });
      },
      renderTrendChart() {
        const chart = this.chart('trendChart');
        if (!chart) return;
        const rows = this.chartsData.check_trend || [];
        chart.setOption({ tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 45, right: 24, top: 45, bottom: 30 }, xAxis: { type: 'category', data: rows.map(item => item.date) }, yAxis: { type: 'value' }, series: [{ name: '远程检测', type: 'line', smooth: true, data: rows.map(item => item.remote_checks) }, { name: '本地额度', type: 'line', smooth: true, data: rows.map(item => item.local_checks) }, { name: '异常', type: 'line', smooth: true, data: rows.map(item => item.errors) }] });
      },
      resizeCharts() {
        Object.values(this.charts).forEach(chart => chart && chart.resize());
      },
      resizeChartsLater() {
        if (this.chartResizeTimer) clearTimeout(this.chartResizeTimer);
        this.chartResizeTimer = setTimeout(() => {
          this.resizeCharts();
        }, 80);
      },
      observeChartBoxes() {
        if (!window.ResizeObserver) return;
        if (this.chartObserver) this.chartObserver.disconnect();
        this.chartObserver = new ResizeObserver(() => this.resizeChartsLater());
        for (const ref of ['stateChart', 'budgetChart', 'trendChart']) {
          const el = this.$refs[ref];
          if (el) this.chartObserver.observe(el);
        }
      },
    }
  }).mount('#app');
  </script>
</body>
</html>"""


def render_spa():
    return """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sub2API 账号监控器</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/element-plus@2/dist/index.css">
  <script src="https://unpkg.com/vue@3/dist/vue.global.prod.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/element-plus@2/dist/index.full.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/echarts@5/dist/echarts.min.js"></script>
</head>
<body>
  <div id="app" v-cloak>
    <el-container class="app-shell">
      <el-aside class="app-sidebar" width="236px">
        <div class="brand">
          <div class="brand-mark">S2</div>
          <div>
            <div class="brand-title">账号监控器</div>
            <div class="brand-subtitle">Sub2API 监控面板</div>
          </div>
        </div>
        <el-menu :default-active="activeTab" class="side-menu" @select="setTab">
          <el-menu-item v-for="item in navItems" :key="item.key" :index="item.key">
            <span>{{ item.label }}</span>
          </el-menu-item>
        </el-menu>
      </el-aside>

      <el-container>
        <el-header class="app-header" height="72px">
          <div>
            <div class="page-title">{{ activeTitle }}</div>
            <div class="page-subtitle">{{ activeSubtitle }}</div>
          </div>
          <div class="header-actions">
            <el-tooltip :content="versionTooltip" placement="bottom">
              <el-button link type="primary" :loading="updating" @click="checkAndApplyUpdate">版本 {{ settings.app_version || '-' }}</el-button>
            </el-tooltip>
            <el-button :loading="loading" @click="refresh">刷新</el-button>
            <form method="post" action="/logout">
              <el-button native-type="submit" type="info" plain>退出</el-button>
            </form>
          </div>
        </el-header>

        <el-main class="app-main">
          <el-alert v-if="notice" class="notice-alert" :title="notice" type="info" show-icon closable @close="notice=''"></el-alert>

          <section v-show="activeTab === 'overview'" class="page-stack">
            <div class="metric-grid">
              <div v-for="item in summaryCards" :key="item.label" class="metric-card">
                <div class="metric-label">{{ item.label }}</div>
                <div class="metric-value">{{ item.value }}</div>
                <div class="metric-hint">{{ item.hint }}</div>
              </div>
            </div>

            <div class="chart-grid">
              <el-card shadow="never">
                <template #header><div class="card-title">账号状态分布</div></template>
                <div ref="stateChart" class="chart-box"></div>
              </el-card>
              <el-card shadow="never">
                <template #header><div class="card-title">本地额度使用</div></template>
                <div ref="budgetChart" class="chart-box"></div>
              </el-card>
              <el-card class="wide-card" shadow="never">
                <template #header><div class="card-title">检测趋势</div></template>
                <div ref="trendChart" class="chart-box chart-wide"></div>
              </el-card>
              <el-card shadow="never">
                <template #header><div class="card-title">异常账号</div></template>
                <el-table :data="chartsData.error_accounts || []" size="small" empty-text="暂无异常">
                  <el-table-column prop="name" label="账号" min-width="160"></el-table-column>
                  <el-table-column prop="errors" label="异常次数" width="100"></el-table-column>
                  <el-table-column label="操作" width="110">
                    <template #default="{ row }">
                      <el-button link type="primary" @click="viewAccountChecks(row)">记录</el-button>
                    </template>
                  </el-table-column>
                </el-table>
              </el-card>
            </div>
          </section>

          <section v-show="activeTab === 'accounts'" class="page-stack">
            <el-card shadow="never">
              <template #header>
                <div class="section-head">
                  <div>
                    <div class="card-title">账号监控</div>
                    <div class="card-subtitle">点击修改配置触发模式、阈值和本地额度。</div>
                  </div>
                  <div class="section-actions">
                    <el-tooltip :content="autoRefreshTip('accounts')" placement="top">
                      <div class="auto-refresh-control">
                        <el-switch v-model="autoRefresh.accounts.enabled" active-text="定时刷新" inactive-text="定时刷新" @change="updateAutoRefresh('accounts')"></el-switch>
                        <el-input-number v-model="autoRefresh.accounts.seconds" :min="5" :step="5" controls-position="right" size="small" @change="updateAutoRefresh('accounts')"></el-input-number>
                        <span>秒</span>
                      </div>
                    </el-tooltip>
                    <el-button type="primary" plain @click="setTab('checks')">监控记录</el-button>
                    <el-button type="primary" :loading="loading" @click="syncAccounts">同步账号</el-button>
                  </div>
                </div>
              </template>
              <el-table :data="accounts" :row-class-name="accountRowClass" row-key="account_id" empty-text="还没有账号，请先同步账号列表">
                <el-table-column label="账号" min-width="220">
                  <template #default="{ row }">
                    <div class="account-name">{{ row.name }}</div>
                    <div v-if="row.error" class="account-error">{{ displayText(row.error) }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="状态" width="140">
                  <template #default="{ row }">
                    <el-tag :type="stateTagType(row.state, row.error)" effect="light">{{ stateLabel(row.state) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="监控" width="150">
                  <template #default="{ row }">
                    <el-tag :type="row.enabled ? 'success' : 'info'" effect="plain">{{ row.enabled ? '已开启' : '未开启' }}</el-tag>
                    <div class="table-note">{{ triggerLabel(row.trigger_mode) }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="远程增量" width="130">
                  <template #default="{ row }"><strong>{{ money(row.remote_delta_usd) }}</strong></template>
                </el-table-column>
                <el-table-column label="本地额度" min-width="190">
                  <template #default="{ row }">
                    <div class="budget-line">
                      <span>{{ money(row.local_spent_usd) }}</span>
                      <span>{{ money(row.local_budget_usd) }}</span>
                    </div>
                    <el-progress :percentage="budgetPercent(row)" :status="budgetStatus(row)" :show-text="false"></el-progress>
                  </template>
                </el-table-column>
                <el-table-column label="最近检测" min-width="185">
                  <template #default="{ row }">
                    <div>{{ row.last_remote_check_at || row.last_local_check_at || '还没有检测' }}</div>
                    <div class="table-note">来源 {{ checkSourceLabel(row.last_check_source) }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="下次检测" min-width="190">
                  <template #default="{ row }">
                    <div>{{ row.enabled ? row.next_check_at : '未开启' }}</div>
                    <div class="table-note">{{ row.enabled ? checkSourceLabel(row.next_check_source) + ' · ' + checkInLabel(row.next_check_in_sec) : '开启监控后才会轮询' }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="操作" width="190" fixed="right">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="openAccount(row)">修改</el-button>
                    <el-button link type="primary" @click="viewAccountChecks(row)">记录</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </el-card>
          </section>

          <section v-show="activeTab === 'checks'" class="page-stack">
            <el-card shadow="never">
              <template #header>
                <div class="section-head">
                  <div>
                    <div class="card-title">监控记录</div>
                    <div class="card-subtitle">远程检测、本地额度检查和异常流水。</div>
                  </div>
                  <div class="section-actions">
                    <el-tooltip :content="autoRefreshTip('checks')" placement="top">
                      <div class="auto-refresh-control">
                        <el-switch v-model="autoRefresh.checks.enabled" active-text="定时刷新" inactive-text="定时刷新" @change="updateAutoRefresh('checks')"></el-switch>
                        <el-input-number v-model="autoRefresh.checks.seconds" :min="5" :step="5" controls-position="right" size="small" @change="updateAutoRefresh('checks')"></el-input-number>
                        <span>秒</span>
                      </div>
                    </el-tooltip>
                    <el-button @click="loadChecks(1)">刷新记录</el-button>
                    <el-popconfirm title="确认清空全部监控记录？" confirm-button-text="清空" cancel-button-text="取消" @confirm="clearChecks">
                      <template #reference>
                        <el-button type="danger" plain>清空记录</el-button>
                      </template>
                    </el-popconfirm>
                  </div>
                </div>
              </template>
              <el-form class="filter-bar" inline>
                <el-form-item label="账号">
                  <el-select v-model="checkFilters.account_id" clearable filterable placeholder="全部账号" style="width: 220px">
                    <el-option v-for="account in accounts" :key="account.account_id" :label="account.name" :value="String(account.account_id)"></el-option>
                  </el-select>
                </el-form-item>
                <el-form-item label="类型">
                  <el-select v-model="checkFilters.kind" clearable placeholder="全部" style="width: 150px">
                    <el-option label="远程检测" value="remote"></el-option>
                    <el-option label="本地额度" value="local"></el-option>
                  </el-select>
                </el-form-item>
                <el-form-item label="结果">
                  <el-select v-model="checkFilters.result" clearable placeholder="全部" style="width: 150px">
                    <el-option label="正常" value="ok"></el-option>
                    <el-option label="触发启用" value="activated"></el-option>
                    <el-option label="额度关闭" value="disabled"></el-option>
                    <el-option label="不可用" value="unavailable"></el-option>
                    <el-option label="异常" value="error"></el-option>
                  </el-select>
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" @click="applyCheckFilters">筛选</el-button>
                  <el-button @click="resetCheckFilters">重置</el-button>
                </el-form-item>
              </el-form>
              <el-table :data="checks" :row-class-name="checkRowClass" row-key="id" empty-text="暂无监控记录">
                <el-table-column prop="created_at" label="时间" min-width="165"></el-table-column>
                <el-table-column label="账号" min-width="180">
                  <template #default="{ row }">{{ row.account_name || '账号 #' + row.account_id }}</template>
                </el-table-column>
                <el-table-column label="类型" width="110">
                  <template #default="{ row }">{{ checkKindLabel(row.check_kind) }}</template>
                </el-table-column>
                <el-table-column label="结果" width="120">
                  <template #default="{ row }">
                    <el-tag :type="checkTagType(row)" effect="light">{{ checkResultLabel(row.result) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="远程用量" min-width="190">
                  <template #default="{ row }">
                    <div>{{ money(row.remote_baseline_usd) }} -> {{ money(row.remote_last_usd) }}</div>
                    <div class="table-note">增量 {{ money(row.remote_delta_usd) }} · 总额度 {{ money(row.remote_total_usd) }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="本地额度" min-width="170">
                  <template #default="{ row }">
                    <div>{{ money(row.local_baseline_usd) }} -> {{ money(row.local_last_usd) }}</div>
                    <div class="table-note">已用 {{ money(row.local_spent_usd) }}</div>
                  </template>
                </el-table-column>
                <el-table-column label="说明" min-width="260">
                  <template #default="{ row }">{{ displayText(row.error || row.message) || '-' }}</template>
                </el-table-column>
                <el-table-column label="操作" width="100" fixed="right">
                  <template #default="{ row }">
                    <el-popconfirm title="确认删除这条监控记录？" confirm-button-text="删除" cancel-button-text="取消" @confirm="deleteCheck(row)">
                      <template #reference>
                        <el-button link type="danger">删除</el-button>
                      </template>
                    </el-popconfirm>
                  </template>
                </el-table-column>
              </el-table>
              <div class="pager-row">
                <el-pagination
                  background
                  layout="total, sizes, prev, pager, next, jumper"
                  :page-sizes="[10, 20, 50, 100]"
                  :current-page="checksPage"
                  :page-size="checkPageSize"
                  :total="checksTotal"
                  @current-change="loadChecks"
                  @size-change="changeCheckPageSize">
                </el-pagination>
              </div>
            </el-card>
          </section>

          <section v-show="activeTab === 'events'" class="page-stack">
            <el-card shadow="never">
              <template #header>
                <div class="section-head">
                  <div>
                    <div class="card-title">操作日志</div>
                    <div class="card-subtitle">配置保存、手动操作、Sub2API 启用和关闭。</div>
                  </div>
                  <div class="section-actions">
                    <el-tooltip :content="autoRefreshTip('events')" placement="top">
                      <div class="auto-refresh-control">
                        <el-switch v-model="autoRefresh.events.enabled" active-text="定时刷新" inactive-text="定时刷新" @change="updateAutoRefresh('events')"></el-switch>
                        <el-input-number v-model="autoRefresh.events.seconds" :min="5" :step="5" controls-position="right" size="small" @change="updateAutoRefresh('events')"></el-input-number>
                        <span>秒</span>
                      </div>
                    </el-tooltip>
                    <el-popconfirm title="确认清除全部操作日志？监控记录会保留。" confirm-button-text="清除" cancel-button-text="取消" @confirm="clearEvents">
                      <template #reference>
                        <el-button type="danger" plain>清除全部日志</el-button>
                      </template>
                    </el-popconfirm>
                  </div>
                </div>
              </template>
              <el-form class="filter-bar" inline>
                <el-form-item label="账号">
                  <el-select v-model="eventFilters.account_id" clearable filterable placeholder="全部账号" style="width: 220px">
                    <el-option v-for="account in accounts" :key="account.account_id" :label="account.name" :value="String(account.account_id)"></el-option>
                  </el-select>
                </el-form-item>
                <el-form-item label="动作">
                  <el-select v-model="eventFilters.kind" clearable placeholder="全部动作" style="width: 170px">
                    <el-option label="开启记录" value="enabled"></el-option>
                    <el-option label="关闭记录" value="disabled"></el-option>
                    <el-option label="配置修改" value="config"></el-option>
                    <el-option label="用量相关" value="usage"></el-option>
                  </el-select>
                </el-form-item>
                <el-form-item label="开始">
                  <el-input v-model="eventFilters.start_at" type="datetime-local" style="width: 205px"></el-input>
                </el-form-item>
                <el-form-item label="结束">
                  <el-input v-model="eventFilters.end_at" type="datetime-local" style="width: 205px"></el-input>
                </el-form-item>
                <el-form-item label="用量">
                  <div class="amount-filter">
                    <el-input v-model="eventFilters.amount_min" placeholder="下限" style="width: 88px"></el-input>
                    <span>至</span>
                    <el-input v-model="eventFilters.amount_max" placeholder="上限" style="width: 88px"></el-input>
                  </div>
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" @click="applyEventFilters">筛选</el-button>
                  <el-button @click="resetEventFilters">重置</el-button>
                </el-form-item>
              </el-form>
              <el-table :data="events" row-key="id" empty-text="暂无操作日志">
                <el-table-column prop="created_at" label="时间" min-width="165"></el-table-column>
                <el-table-column label="账号" min-width="190">
                  <template #default="{ row }">{{ row.account_name || (row.account_id ? '账号 #' + row.account_id : '-') }}</template>
                </el-table-column>
                <el-table-column label="动作" width="150">
                  <template #default="{ row }">
                    <el-tag :type="eventTagType(row)" effect="light">{{ row.title }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="说明" min-width="360">
                  <template #default="{ row }">
                    <div>{{ row.detail }}</div>
                    <div v-if="row.raw" class="table-note raw-note" :title="displayText(row.raw)">补充信息：{{ displayText(row.raw) }}</div>
                  </template>
                </el-table-column>
              </el-table>
              <div class="pager-row">
                <el-pagination
                  background
                  layout="total, sizes, prev, pager, next, jumper"
                  :page-sizes="[10, 20, 50]"
                  :current-page="eventPage"
                  :page-size="eventPageSize"
                  :total="eventTotal"
                  @current-change="loadEvents"
                  @size-change="changeEventPageSize">
                </el-pagination>
              </div>
            </el-card>
          </section>

          <section v-show="activeTab === 'settings'" class="page-stack">
            <el-card shadow="never">
              <template #header>
                <div class="section-head">
                  <div>
                    <div class="card-title">Sub2API 连接配置</div>
                    <div class="card-subtitle">当前服务器推荐使用本机地址。</div>
                  </div>
                  <el-button type="primary" :loading="loading" @click="syncAccounts">保存并同步</el-button>
                </div>
              </template>
              <el-form label-position="top" class="settings-form">
                <el-form-item>
                  <template #label>
                    <span>Sub2API 地址</span>
                    <el-tooltip :content="tips.sub2apiUrl" placement="top">
                      <span class="help-dot">?</span>
                    </el-tooltip>
                  </template>
                  <el-input v-model="settings.sub2api_url" placeholder="http://127.0.0.1:8080"></el-input>
                </el-form-item>
                <el-form-item>
                  <template #label>
                    <span>管理员 API Key</span>
                    <el-tooltip :content="tips.adminApiKey" placement="top">
                      <span class="help-dot">?</span>
                    </el-tooltip>
                  </template>
                  <el-input v-model="settings.admin_api_key" type="password" show-password autocomplete="new-password"></el-input>
                </el-form-item>
                <el-form-item>
                  <template #label>
                    <span>管理员邮箱</span>
                    <el-tooltip :content="tips.adminEmail" placement="top">
                      <span class="help-dot">?</span>
                    </el-tooltip>
                  </template>
                  <el-input v-model="settings.admin_email"></el-input>
                </el-form-item>
                <el-form-item>
                  <template #label>
                    <span>管理员密码</span>
                    <el-tooltip :content="tips.adminPassword" placement="top">
                      <span class="help-dot">?</span>
                    </el-tooltip>
                  </template>
                  <el-input v-model="settings.admin_password" type="password" show-password autocomplete="new-password"></el-input>
                </el-form-item>
                <el-form-item class="full-row">
                  <template #label>
                    <span>更新清单地址</span>
                    <el-tooltip :content="tips.updateManifestUrl" placement="top">
                      <span class="help-dot">?</span>
                    </el-tooltip>
                  </template>
                  <el-input v-model="settings.update_manifest_url" placeholder="https://raw.githubusercontent.com/.../version.json"></el-input>
                </el-form-item>
              </el-form>
              <div class="settings-tip">
                推荐填写 <strong>http://127.0.0.1:8080</strong>。有管理员 API Key 时优先使用 Key；密码框留空会保留服务器已保存的旧密码。
              </div>
              <div class="form-actions">
                <el-button type="primary" :loading="loading" @click="saveSettings">保存配置</el-button>
                <el-button :loading="loading" @click="syncAccounts">同步账号列表</el-button>
              </div>
            </el-card>
          </section>
        </el-main>
      </el-container>
    </el-container>

    <el-dialog v-model="accountDialog" width="980px" :close-on-click-modal="false" class="account-dialog" @closed="closeAccount">
      <template #header>
        <div v-if="selected" class="dialog-title">
          <span>{{ selected.name }}</span>
          <el-tag :type="stateTagType(selected.state, selected.error)" effect="light">{{ stateLabel(selected.state) }}</el-tag>
        </div>
      </template>
      <div v-if="selected" class="dialog-body">
        <div class="detail-metrics">
          <div>
            <span>远程基线</span>
            <strong>{{ money(selected.remote_baseline_usd) }}</strong>
          </div>
          <div>
            <span>远程当前</span>
            <strong>{{ money(selected.remote_last_usd) }}</strong>
          </div>
          <div>
            <span>远程增量</span>
            <strong>{{ money(selected.remote_delta_usd) }}</strong>
          </div>
          <div>
            <span>本地已用</span>
            <strong>{{ money(selected.local_spent_usd) }}</strong>
          </div>
        </div>

        <div class="schedule-strip">
          <div>
            <span>最近检测来源</span>
            <strong>{{ checkSourceLabel(selected.last_check_source) }}</strong>
          </div>
          <div>
            <span>下次检测</span>
            <strong>{{ selected.enabled ? selected.next_check_at : '未开启' }}</strong>
            <small>{{ selected.enabled ? checkSourceLabel(selected.next_check_source) + ' · ' + checkInLabel(selected.next_check_in_sec) : '开启监控后才会轮询' }}</small>
          </div>
          <div>
            <span>调用方式</span>
            <strong>{{ selected.enabled ? checkSourceLabel(selected.next_check_source) : '-' }}</strong>
            <small>{{ selected.enabled ? selected.check_endpoint : '未启用监控，不会调用远程或本地接口' }}</small>
          </div>
        </div>

        <el-alert v-if="selected.error" :title="displayText(selected.error)" type="error" show-icon></el-alert>

        <el-form label-position="top" class="account-form compact-account-form">
          <div class="form-panel monitor-switch-panel">
            <div class="field-label">开启监控</div>
            <el-switch v-model="selected.enabled" active-text="开启" inactive-text="关闭"></el-switch>
            <div class="field-help">保存后会立即检测一次，未开启时不会参与后台轮询。</div>
          </div>
          <el-form-item class="form-panel trigger-panel" label="触发模式">
            <el-select v-model="selected.trigger_mode" style="width: 100%">
              <el-option label="远程增量阈值" value="remote_threshold"></el-option>
              <el-option label="二次确认增加" value="two_increases"></el-option>
              <el-option label="只监控，不自动启用" value="monitor_only"></el-option>
            </el-select>
          </el-form-item>
          <div class="form-panel numeric-panel">
            <el-form-item label="远程阈值（美元）">
              <el-input-number v-model="selected.remote_threshold_usd" :min="0" :precision="4" :step="0.1" controls-position="right"></el-input-number>
            </el-form-item>
            <el-form-item label="本地额度（美元）">
              <el-input-number v-model="selected.local_budget_usd" :min="0" :precision="4" :step="1" controls-position="right"></el-input-number>
            </el-form-item>
            <el-form-item label="监控间隔 秒">
              <el-input-number v-model="selected.poll_interval_sec" :min="60" :step="60" controls-position="right"></el-input-number>
            </el-form-item>
            <el-form-item label="关闭冷却 秒">
              <el-input-number v-model="selected.cooldown_sec" :min="60" :step="60" controls-position="right"></el-input-number>
            </el-form-item>
          </div>
        </el-form>

        <div class="dialog-actions">
          <el-button type="primary" :loading="saving" @click="saveAccount">保存并检测</el-button>
          <el-button :loading="checking" @click="checkAccount">检测</el-button>
          <el-button @click="resetBaseline">重置基线</el-button>
          <el-popconfirm title="确认禁用该账号并进入冷却？" confirm-button-text="禁用" cancel-button-text="取消" @confirm="disableAccount">
            <template #reference>
              <el-button type="danger" plain>禁用</el-button>
            </template>
          </el-popconfirm>
        </div>

      </div>
    </el-dialog>
  </div>

  <style>
    [v-cloak] { display: none; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: #f5f7fb;
      color: #182033;
      font-family: Inter, "PingFang SC", "Microsoft YaHei", Arial, sans-serif;
      letter-spacing: 0;
    }
    .app-shell { min-height: 100vh; background: #f5f7fb; }
    .app-sidebar {
      background: #111827;
      border-right: 1px solid #0f172a;
      color: #fff;
      padding: 18px 14px;
    }
    .brand {
      align-items: center;
      display: flex;
      gap: 12px;
      margin-bottom: 20px;
      padding: 0 4px 16px;
      border-bottom: 1px solid rgba(255,255,255,.1);
    }
    .brand-mark {
      align-items: center;
      background: #2563eb;
      border-radius: 8px;
      display: flex;
      font-weight: 800;
      height: 38px;
      justify-content: center;
      width: 38px;
    }
    .brand-title { font-size: 16px; font-weight: 700; line-height: 1.2; }
    .brand-subtitle { color: #9ca3af; font-size: 12px; margin-top: 3px; }
    .side-menu {
      background: transparent;
      border-right: 0;
    }
    .side-menu .el-menu-item {
      border-radius: 8px;
      color: #cbd5e1;
      height: 42px;
      line-height: 42px;
      margin: 4px 0;
    }
    .side-menu .el-menu-item:hover { background: rgba(255,255,255,.08); color: #fff; }
    .side-menu .el-menu-item.is-active { background: #fff; color: #111827; font-weight: 700; }
    .app-header {
      align-items: center;
      background: rgba(255,255,255,.92);
      border-bottom: 1px solid #e5e7eb;
      display: flex;
      justify-content: space-between;
      padding: 0 28px;
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .page-title { color: #111827; font-size: 20px; font-weight: 750; line-height: 1.2; }
    .page-subtitle { color: #667085; font-size: 13px; margin-top: 5px; }
    .header-actions { align-items: center; display: flex; gap: 10px; }
    .app-main { padding: 24px 28px 36px; }
    .notice-alert { margin-bottom: 16px; }
    .page-stack { display: grid; gap: 18px; }
    .metric-grid {
      display: grid;
      gap: 14px;
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
    .metric-card {
      background: #fff;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      box-shadow: 0 10px 24px rgba(15, 23, 42, .04);
      padding: 18px;
    }
    .metric-label { color: #667085; font-size: 13px; }
    .metric-value { color: #111827; font-size: 30px; font-weight: 800; margin-top: 8px; }
    .metric-hint { color: #98a2b3; font-size: 12px; margin-top: 6px; }
    .chart-grid {
      display: grid;
      gap: 18px;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    }
    .wide-card { grid-column: span 1; }
    .chart-grid .el-card__body { min-width: 0; }
    .chart-box { height: 300px; min-height: 300px; min-width: 0; width: 100%; }
    .chart-wide { height: 340px; }
    .el-card {
      border-color: #e5e7eb;
      border-radius: 8px;
      box-shadow: 0 10px 24px rgba(15, 23, 42, .04);
    }
    .el-card__header { padding: 16px 18px; }
    .el-card__body { padding: 18px; }
    .card-title { color: #111827; font-size: 16px; font-weight: 750; }
    .card-subtitle { color: #667085; font-size: 13px; margin-top: 4px; }
    .section-head {
      align-items: center;
      display: flex;
      gap: 14px;
      justify-content: space-between;
    }
    .section-actions { align-items: center; display: flex; gap: 10px; }
    .auto-refresh-control {
      align-items: center;
      background: #f8fafc;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      color: #475467;
      display: inline-flex;
      gap: 8px;
      min-height: 32px;
      padding: 4px 8px;
      white-space: nowrap;
    }
    .auto-refresh-control .el-input-number {
      width: 86px;
    }
    .auto-refresh-control span {
      font-size: 12px;
    }
    .account-name { color: #111827; font-weight: 700; }
    .account-error { color: #c2410c; font-size: 12px; margin-top: 5px; }
    .table-note { color: #667085; font-size: 12px; margin-top: 4px; }
    .raw-note {
      max-width: 520px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .budget-line {
      color: #344054;
      display: flex;
      font-size: 12px;
      justify-content: space-between;
      margin-bottom: 6px;
    }
    .danger-row td.el-table__cell { background: #fff1f2 !important; }
    .warning-row td.el-table__cell { background: #fffbeb !important; }
    .filter-bar {
      background: #f8fafc;
      border: 1px solid #edf2f7;
      border-radius: 8px;
      margin-bottom: 16px;
      padding: 14px 14px 0;
    }
    .amount-filter { align-items: center; display: flex; gap: 8px; }
    .pager-row {
      display: flex;
      justify-content: flex-end;
      padding-top: 16px;
    }
    .settings-form {
      display: grid;
      gap: 0 18px;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      max-width: 920px;
    }
    .settings-form .full-row {
      grid-column: 1 / -1;
    }
    .help-dot {
      align-items: center;
      background: #e5e7eb;
      border-radius: 50%;
      color: #475467;
      cursor: help;
      display: inline-flex;
      font-size: 11px;
      font-weight: 800;
      height: 16px;
      justify-content: center;
      margin-left: 6px;
      width: 16px;
    }
    .settings-tip {
      background: #eff6ff;
      border: 1px solid #bfdbfe;
      border-radius: 8px;
      color: #1e3a8a;
      font-size: 13px;
      margin-top: 4px;
      max-width: 920px;
      padding: 12px 14px;
    }
    .form-actions { display: flex; gap: 10px; margin-top: 16px; }
    .account-dialog .el-dialog { border-radius: 8px; }
    .dialog-title { align-items: center; display: flex; gap: 10px; font-size: 18px; font-weight: 750; }
    .dialog-body { display: grid; gap: 16px; }
    .detail-metrics {
      display: grid;
      gap: 12px;
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
    .detail-metrics > div {
      background: #f8fafc;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      padding: 12px;
    }
    .detail-metrics span { color: #667085; display: block; font-size: 12px; margin-bottom: 6px; }
    .detail-metrics strong { color: #111827; font-size: 18px; }
    .schedule-strip {
      background: #f8fafc;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      display: grid;
      gap: 12px;
      grid-template-columns: 160px 240px minmax(0, 1fr);
      padding: 12px;
    }
    .schedule-strip > div {
      min-width: 0;
    }
    .schedule-strip span {
      color: #667085;
      display: block;
      font-size: 12px;
      margin-bottom: 5px;
    }
    .schedule-strip strong {
      color: #111827;
      display: block;
      font-size: 14px;
      overflow-wrap: anywhere;
    }
    .schedule-strip small {
      color: #667085;
      display: block;
      font-size: 12px;
      line-height: 1.5;
      margin-top: 4px;
      overflow-wrap: anywhere;
    }
    .account-form {
      display: grid;
      gap: 0 14px;
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
    .account-form .el-form-item:nth-child(2) { grid-column: span 2; }
    .compact-account-form {
      background: #f8fafc;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      gap: 12px;
      grid-template-columns: 220px minmax(260px, 1fr);
      padding: 14px;
    }
    .compact-account-form .el-form-item { margin-bottom: 0; }
    .compact-account-form .el-input-number { width: 100%; }
    .compact-account-form .el-input-number .el-input__inner { text-align: left; }
    .form-panel {
      background: #fff;
      border: 1px solid #edf2f7;
      border-radius: 8px;
      padding: 12px;
    }
    .monitor-switch-panel {
      display: flex;
      flex-direction: column;
      gap: 10px;
      min-height: 108px;
    }
    .trigger-panel {
      min-height: 108px;
    }
    .numeric-panel {
      display: grid;
      gap: 12px;
      grid-column: 1 / -1;
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
    .field-label {
      color: #344054;
      font-size: 13px;
      font-weight: 650;
    }
    .field-help {
      color: #98a2b3;
      font-size: 12px;
      line-height: 1.5;
    }
    .dialog-actions { display: flex; flex-wrap: wrap; gap: 10px; }
    .subsection-title { color: #111827; font-size: 15px; font-weight: 750; margin-top: 4px; }
    @media (max-width: 1120px) {
      .metric-grid, .chart-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .settings-form, .account-form { grid-template-columns: 1fr; }
      .account-form .el-form-item:nth-child(2) { grid-column: auto; }
      .compact-account-form, .numeric-panel { grid-template-columns: 1fr; }
      .numeric-panel { grid-column: auto; }
    }
    @media (max-width: 760px) {
      .app-shell { display: block; }
      .app-sidebar { width: 100% !important; }
      .app-header { padding: 14px 16px; height: auto !important; position: static; }
      .header-actions, .section-head { align-items: flex-start; flex-direction: column; }
      .app-main { padding: 16px; }
      .metric-grid, .chart-grid, .detail-metrics, .schedule-strip { grid-template-columns: 1fr; }
    }
  </style>

  <script>
  const { createApp } = Vue;
  const app = createApp({
    data() {
      return {
        loading: false,
        saving: false,
        checking: false,
        updating: false,
        notice: '',
        activeTab: 'overview',
        chartObserver: null,
        chartResizeTimer: null,
        settings: {},
        accounts: [],
        chartsData: {},
        charts: {},
        events: [],
        eventPage: 1,
        eventTotal: 0,
        eventPageSize: 10,
        checks: [],
        checksPage: 1,
        checksTotal: 0,
        checkPageSize: 20,
        autoRefresh: {
          accounts: { enabled: false, seconds: 30 },
          checks: { enabled: false, seconds: 30 },
          events: { enabled: false, seconds: 30 },
        },
        selectedChecks: [],
        accountDialog: false,
        selected: null,
        navItems: [
          { key: 'overview', label: '总览', subtitle: '账号状态、额度和异常趋势' },
          { key: 'accounts', label: '账号监控', subtitle: '配置账号规则并查看当前状态' },
          { key: 'checks', label: '监控记录', subtitle: '查看每次远程检测和本地额度检查' },
          { key: 'events', label: '操作日志', subtitle: '查看配置、启用和关闭记录' },
          { key: 'settings', label: '设置', subtitle: '配置本机 Sub2API 连接信息' },
        ],
        tips: {
          sub2apiUrl: '填 Sub2API 后台 API 地址。本机部署推荐 http://127.0.0.1:8080；只有跨服务器管理时才填公网域名。',
          adminApiKey: 'Sub2API 管理员 API Key。填写后会优先用 Key 认证；没有 Key 时可以留空。',
          adminEmail: 'Sub2API 管理员邮箱，例如 Song@qq.com。没有管理员 API Key 时，监控器会用邮箱和密码登录后台。',
          adminPassword: 'Sub2API 管理员密码。面板不会回显已保存的密码；留空保存会继续使用服务器上已保存的旧密码。',
          updateManifestUrl: '版本更新清单 JSON 地址。默认使用 GitHub raw，清单里包含 version、app_url 和 notes。',
        },
        eventFilters: {
          account_id: '',
          kind: '',
          start_at: '',
          end_at: '',
          amount_min: '',
          amount_max: '',
        },
        checkFilters: {
          account_id: '',
          kind: '',
          result: '',
        },
      };
    },
    computed: {
      activeTitle() {
        const item = this.navItems.find(item => item.key === this.activeTab);
        return item ? item.label : '总览';
      },
      activeSubtitle() {
        const item = this.navItems.find(item => item.key === this.activeTab);
        return item ? item.subtitle : '';
      },
      summaryCards() {
        const total = this.accounts.length;
        const enabled = this.accounts.filter(a => a.enabled).length;
        const active = this.accounts.filter(a => a.state === 'active').length;
        const errors = this.accounts.filter(a => a.error || a.state === 'unavailable').length;
        return [
          { label: '已同步账号', value: total, hint: '来自后台账号列表' },
          { label: '已开启监控', value: enabled, hint: '后台轮询中的账号' },
          { label: '正在调度', value: active, hint: 'Sub2API 当前可调度' },
          { label: '异常账号', value: errors, hint: '检测不可用或有错误' },
        ];
      },
      versionTooltip() {
        return '点击检测更新。当前版本：' + (this.settings.app_version || '-');
      },
    },
    mounted() {
      this.refresh();
      window.addEventListener('resize', this.resizeCharts);
      this.$nextTick(this.observeChartBoxes);
    },
    beforeUnmount() {
      window.removeEventListener('resize', this.resizeCharts);
      if (this.chartObserver) this.chartObserver.disconnect();
      if (this.chartResizeTimer) clearTimeout(this.chartResizeTimer);
      this.clearAutoRefreshTimers();
    },
    methods: {
      async api(path, opts = {}) {
        const res = await fetch(path, {
          headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
          ...opts,
        });
        const data = await res.json();
        if (!res.ok || data.ok === false) throw new Error(data.error || '请求失败');
        return data;
      },
      toast(type, message) {
        if (window.ElementPlus && ElementPlus.ElMessage) {
          ElementPlus.ElMessage({ type, message, duration: type === 'error' ? 5000 : 2600 });
        }
      },
      async refresh() {
        try {
          this.loading = true;
          const data = await this.api('/api/dashboard');
          this.settings = data.settings;
          this.accounts = data.accounts;
          this.chartsData = data.charts || {};
          await this.loadEvents(this.eventPage);
          await this.loadChecks(this.checksPage);
          this.syncSelectedFromAccounts();
          this.$nextTick(() => {
            this.renderCharts();
            this.resizeChartsLater();
          });
        } catch (err) {
          this.notice = err.message;
          this.toast('error', err.message);
        } finally {
          this.loading = false;
        }
      },
      async refreshDashboard() {
        const data = await this.api('/api/dashboard');
        this.settings = data.settings;
        this.accounts = data.accounts;
        this.chartsData = data.charts || {};
        this.syncSelectedFromAccounts();
        this.$nextTick(() => {
          this.renderCharts();
          this.resizeChartsLater();
        });
      },
      setTab(tab) {
        this.activeTab = tab;
        if (tab === 'checks') this.loadChecks(this.checksPage);
        if (tab === 'events') this.loadEvents(this.eventPage);
        this.$nextTick(() => {
          this.renderCharts();
          this.resizeChartsLater();
        });
      },
      async loadEvents(page = 1) {
        const params = new URLSearchParams({ page: String(page), page_size: String(this.eventPageSize) });
        for (const [key, value] of Object.entries(this.eventFilters)) {
          if (value !== null && value !== undefined && String(value).trim() !== '') {
            params.set(key, value);
          }
        }
        const data = await this.api('/api/events?' + params.toString());
        this.events = data.events;
        this.eventPage = data.page;
        this.eventTotal = data.total;
      },
      async loadChecks(page = 1) {
        const params = new URLSearchParams({ page: String(page), page_size: String(this.checkPageSize) });
        for (const [key, value] of Object.entries(this.checkFilters)) {
          if (value !== null && value !== undefined && String(value).trim() !== '') {
            params.set(key, value);
          }
        }
        const data = await this.api('/api/monitor-checks?' + params.toString());
        this.checks = data.checks;
        this.checksPage = data.page;
        this.checksTotal = data.total;
      },
      async loadSelectedChecks() {
        if (!this.selected) return;
        const data = await this.api('/api/account/checks?account_id=' + this.selected.account_id + '&page=1&page_size=10');
        this.selectedChecks = data.checks || [];
      },
      async applyCheckFilters() {
        await this.loadChecks(1);
      },
      async resetCheckFilters() {
        this.checkFilters = { account_id: '', kind: '', result: '' };
        await this.loadChecks(1);
      },
      async applyEventFilters() {
        await this.loadEvents(1);
      },
      async resetEventFilters() {
        this.eventFilters = {
          account_id: '',
          kind: '',
          start_at: '',
          end_at: '',
          amount_min: '',
          amount_max: '',
        };
        await this.loadEvents(1);
      },
      async changeEventPageSize(size) {
        this.eventPageSize = size;
        await this.loadEvents(1);
      },
      async changeCheckPageSize(size) {
        this.checkPageSize = size;
        await this.loadChecks(1);
      },
      autoRefreshLabel(key) {
        const cfg = this.autoRefresh[key];
        if (!cfg || !cfg.enabled) return '未开启';
        return Math.max(5, Number(cfg.seconds || 30)) + ' 秒';
      },
      autoRefreshTip(key) {
        return '当前定时刷新：' + this.autoRefreshLabel(key);
      },
      updateAutoRefresh(key) {
        const cfg = this.autoRefresh[key];
        if (!cfg) return;
        cfg.seconds = Math.max(5, Number(cfg.seconds || 30));
        this.stopAutoRefresh(key);
        if (cfg.enabled) {
          this.runAutoRefresh(key);
          this.autoRefreshTimers[key] = setInterval(() => this.runAutoRefresh(key), cfg.seconds * 1000);
        }
      },
      stopAutoRefresh(key) {
        if (this.autoRefreshTimers[key]) {
          clearInterval(this.autoRefreshTimers[key]);
          delete this.autoRefreshTimers[key];
        }
      },
      clearAutoRefreshTimers() {
        for (const key of Object.keys(this.autoRefreshTimers)) this.stopAutoRefresh(key);
      },
      async runAutoRefresh(key) {
        try {
          if (key === 'accounts') await this.refreshDashboard();
          if (key === 'checks') await this.loadChecks(this.checksPage);
          if (key === 'events') await this.loadEvents(this.eventPage);
        } catch (err) {
          this.toast('error', err.message || '定时刷新失败');
        }
      },
      async clearEvents() {
        await this.action('/api/events/clear', {});
        await this.loadEvents(1);
      },
      async deleteCheck(row) {
        const data = await this.action('/api/monitor-checks/delete', { id: row.id });
        if (!data) return;
        await this.loadChecks(this.checksPage);
      },
      async clearChecks() {
        const data = await this.action('/api/monitor-checks/clear', {});
        if (!data) return;
        await this.loadChecks(1);
      },
      async saveSettings() {
        await this.action('/api/settings', this.settings, '配置已保存');
      },
      async syncAccounts() {
        await this.action('/api/sync-accounts', this.settings);
      },
      async checkAndApplyUpdate() {
        try {
          this.updating = true;
          const info = await this.api('/api/update/check');
          if (!info.has_update) {
            const message = '当前已是最新版本 ' + (info.current_version || this.settings.app_version || '');
            this.notice = message;
            this.toast('success', message);
            return;
          }
          const latest = info.latest_version || '新版本';
          const notes = info.notes ? '\n\n更新说明：' + info.notes : '';
          if (!confirm('检测到 ' + latest + '，是否立即更新并重启服务？' + notes)) return;
          const data = await this.action('/api/update/apply', {}, '更新已开始');
          if (data && data.update && data.update.latest_version) {
            this.settings.app_version = data.update.latest_version;
          }
        } finally {
          this.updating = false;
        }
      },
      normalizeAccount(account) {
        const copy = JSON.parse(JSON.stringify(account));
        for (const key of ['remote_threshold_usd', 'local_budget_usd', 'poll_interval_sec', 'cooldown_sec']) {
          copy[key] = Number(copy[key] || 0);
        }
        copy.enabled = !!copy.enabled;
        return copy;
      },
      openAccount(account) {
        this.selected = this.normalizeAccount(account);
        this.accountDialog = true;
      },
      closeAccount() {
        this.accountDialog = false;
        this.selected = null;
        this.selectedChecks = [];
      },
      viewAccountChecks(account) {
        this.checkFilters.account_id = String(account.account_id);
        this.setTab('checks');
        this.loadChecks(1);
      },
      syncSelectedFromAccounts() {
        if (!this.selected) return;
        const found = this.accounts.find(a => a.account_id === this.selected.account_id);
        if (found) this.selected = this.normalizeAccount({ ...this.selected, ...found });
      },
      async saveAccount() {
        this.saving = true;
        try {
          await this.accountAction('/api/account/save', true);
        } finally {
          this.saving = false;
        }
      },
      async checkAccount() {
        this.checking = true;
        try {
          await this.accountAction('/api/account/check', false);
        } finally {
          this.checking = false;
        }
      },
      async resetBaseline() {
        await this.accountAction('/api/account/reset-baseline', false);
      },
      async disableAccount() {
        await this.accountAction('/api/account/disable', true);
      },
      async accountAction(path, closeAfter = true) {
        if (!this.selected) return;
        const data = await this.action(path, this.selected);
        if (!data) return;
        if (closeAfter) {
          this.accountDialog = false;
          this.selected = null;
        }
      },
      async action(path, payload, fallback) {
        try {
          this.loading = true;
          const data = await this.api(path, { method: 'POST', body: JSON.stringify(payload || {}) });
          const message = data.notice || fallback || '操作完成';
          this.notice = message;
          this.toast('success', message);
          await this.refresh();
          return data;
        } catch (err) {
          this.notice = err.message;
          this.toast('error', err.message);
          return null;
        } finally {
          this.loading = false;
        }
      },
      money(value) {
        if (value === null || value === undefined || value === '') return '-';
        const num = Number(value);
        return Number.isFinite(num) ? '$' + num.toFixed(4) : '-';
      },
      displayText(value) {
        if (!value) return '';
        let text = String(value);
        const replacements = [
          ['monitor enabled', '监控已开启'],
          ['monitor disabled', '监控已关闭'],
          ['monitor saved', '监控配置已保存'],
          ['enabled=1', '开启=是'],
          ['enabled=0', '开启=否'],
          ['enabled=True', '开启=是'],
          ['enabled=False', '开启=否'],
          ['mode=remote_threshold', '模式=远程增量阈值'],
          ['mode=two_increases', '模式=二次确认增加'],
          ['mode=monitor_only', '模式=只监控'],
          ['remote_threshold=', '远程阈值='],
          ['local_budget=', '本地额度='],
          ['cooldown=', '冷却时间='],
          ['poll=', '监控间隔='],
          ['remote baseline set', '已记录远程用量基线'],
          ['active budget checked', '已检查本地额度'],
          ['remote usage cost is not available', '无法读取远程用量'],
          ['remote usage unavailable', '远程用量暂不可用'],
          ['cooldown finished', '冷却结束，已恢复监控'],
          ['baseline set', '已记录远程用量基线'],
          ['remote checked', '已完成远程用量检测'],
          ['poll failed', '后台轮询检测失败'],
          ['remote baseline reset', '已重置远程用量基线'],
          ['disabled by panel', '已在面板中手动禁用账号'],
          ['local budget reached', '本地额度已达到'],
          ['could not read local Sub2API account cost', '无法读取该账号在 Sub2API 内的本地消耗'],
          ['Sub2API admin email/password or Admin API Key is not configured', '未配置 Sub2API 管理员邮箱/密码或 Admin API Key'],
          ['Sub2API login failed', 'Sub2API 登录失败'],
          ['failed: HTTP', '请求失败：HTTP'],
          ['disabled after local budget', '本地额度用完后已禁用'],
          ['remote unavailable', '远程用量暂不可用'],
          ['not enabled', '未开启监控'],
        ];
        for (const [from, to] of replacements) text = text.split(from).join(to);
        text = text.replace(/remote delta \\$([0-9.]+) triggered mode ([a-z_]+)/g, (_, amount, mode) => {
          return '远程用量增量 $' + amount + ' 已触发规则：' + this.triggerLabel(mode);
        });
        return text;
      },
      stateLabel(state) {
        return {
          watching: '监控中',
          suspect: '发现增长',
          active: '已启用调度',
          cooldown: '冷却中',
          unavailable: '不可监控',
        }[state] || '未配置';
      },
      triggerLabel(mode) {
        return {
          remote_threshold: '远程增量阈值',
          two_increases: '二次确认增加',
          monitor_only: '只监控',
        }[mode] || mode || '只监控';
      },
      checkKindLabel(kind) {
        return { remote: '远程检测', local: '本地额度' }[kind] || kind || '-';
      },
      checkResultLabel(result) {
        return { ok: '正常', activated: '触发启用', disabled: '额度关闭', unavailable: '不可用', error: '异常' }[result] || result || '-';
      },
      checkSourceLabel(source) {
        return { remote: '远程用量接口', local: '本地 Sub2API' }[source] || '暂无';
      },
      checkInLabel(seconds) {
        if (seconds === null || seconds === undefined || seconds === '') return '等待调度';
        const value = Number(seconds);
        if (!Number.isFinite(value)) return '等待调度';
        if (value <= 0) return '即将检测';
        if (value < 60) return value + ' 秒后';
        if (value < 3600) return Math.ceil(value / 60) + ' 分钟后';
        return Math.ceil(value / 3600) + ' 小时后';
      },
      stateTagType(state, error) {
        if (error || state === 'unavailable') return 'danger';
        if (state === 'active') return 'success';
        if (state === 'suspect' || state === 'cooldown') return 'warning';
        return 'info';
      },
      checkTagType(check) {
        if (check.error || check.result === 'error' || check.result === 'unavailable') return 'danger';
        if (check.result === 'activated') return 'success';
        if (check.result === 'disabled') return 'warning';
        return 'info';
      },
      eventTagType(event) {
        if (event.level === 'error') return 'danger';
        if (event.event_type === 'activated') return 'success';
        if (event.event_type === 'disabled' || event.event_type === 'manual_disable') return 'warning';
        if (event.event_type === 'config') return 'primary';
        return 'info';
      },
      accountRowClass({ row }) {
        return row.error ? 'danger-row' : '';
      },
      checkRowClass({ row }) {
        return (row.error || row.result === 'error' || row.result === 'unavailable') ? 'danger-row' : '';
      },
      budgetPercent(account) {
        const budget = Number(account.local_budget_usd || 0);
        const spent = Number(account.local_spent_usd || 0);
        if (!budget || budget <= 0) return 0;
        return Math.max(0, Math.min(100, Math.round((spent / budget) * 100)));
      },
      budgetStatus(account) {
        const percent = this.budgetPercent(account);
        if (percent >= 100) return 'exception';
        if (percent >= 80) return 'warning';
        return '';
      },
      renderCharts() {
        if (this.activeTab !== 'overview' || !window.echarts) return;
        this.$nextTick(() => {
          this.renderStateChart();
          this.renderBudgetChart();
          this.renderTrendChart();
          this.resizeChartsLater();
        });
      },
      chart(ref) {
        const el = this.$refs[ref];
        if (!el) return null;
        if (el.clientWidth <= 0 || el.clientHeight <= 0) return null;
        this.charts[ref] = this.charts[ref] || echarts.init(el);
        return this.charts[ref];
      },
      renderStateChart() {
        const chart = this.chart('stateChart');
        if (!chart) return;
        const data = (this.chartsData.state_counts || []).map(item => ({ name: item.label, value: item.count }));
        chart.setOption({
          color: ['#2563eb', '#16a34a', '#f59e0b', '#dc2626', '#64748b', '#8b5cf6'],
          tooltip: { trigger: 'item' },
          series: [{
            type: 'pie',
            radius: ['48%', '72%'],
            data: data.length ? data : [{ name: '暂无数据', value: 1 }],
            label: { formatter: '{b}: {c}' },
          }],
        });
      },
      renderBudgetChart() {
        const chart = this.chart('budgetChart');
        if (!chart) return;
        const rows = this.chartsData.budget_usage || [];
        const names = rows.map(item => item.name).reverse();
        chart.setOption({
          color: ['#2563eb', '#94a3b8'],
          tooltip: { trigger: 'axis' },
          legend: { top: 0 },
          grid: { left: 82, right: 24, top: 42, bottom: 28 },
          xAxis: { type: 'value' },
          yAxis: { type: 'category', data: names, axisLabel: { width: 78, overflow: 'truncate' } },
          series: [
            { name: '已用', type: 'bar', data: rows.map(item => Number(item.spent || 0)).reverse(), barMaxWidth: 18 },
            { name: '额度', type: 'bar', data: rows.map(item => Number(item.budget || 0)).reverse(), barMaxWidth: 18 },
          ],
        });
      },
      renderTrendChart() {
        const chart = this.chart('trendChart');
        if (!chart) return;
        const rows = this.chartsData.check_trend || [];
        chart.setOption({
          color: ['#2563eb', '#16a34a', '#dc2626'],
          tooltip: { trigger: 'axis' },
          legend: { top: 0 },
          grid: { left: 45, right: 24, top: 45, bottom: 30 },
          xAxis: { type: 'category', data: rows.map(item => item.date) },
          yAxis: { type: 'value', minInterval: 1 },
          series: [
            { name: '远程检测', type: 'line', smooth: true, data: rows.map(item => item.remote_checks) },
            { name: '本地额度', type: 'line', smooth: true, data: rows.map(item => item.local_checks) },
            { name: '异常', type: 'line', smooth: true, data: rows.map(item => item.errors) },
          ],
        });
      },
      resizeCharts() {
        if (this.activeTab !== 'overview') return;
        this.$nextTick(() => {
          Object.values(this.charts).forEach(chart => chart && chart.resize());
        });
      },
      resizeChartsLater() {
        if (this.chartResizeTimer) clearTimeout(this.chartResizeTimer);
        this.chartResizeTimer = setTimeout(() => {
          this.resizeCharts();
        }, 80);
      },
      observeChartBoxes() {
        if (!window.ResizeObserver) return;
        if (this.chartObserver) this.chartObserver.disconnect();
        this.chartObserver = new ResizeObserver(() => this.resizeChartsLater());
        for (const ref of ['stateChart', 'budgetChart', 'trendChart']) {
          const el = this.$refs[ref];
          if (el) this.chartObserver.observe(el);
        }
      },
    },
  });
  app.use(ElementPlus);
  app.mount('#app');
  </script>
</body>
</html>"""


def render_settings_panel(settings):
    return f"""
    <div class="panel">
      <h2>Sub2API 连接配置</h2>
      <form method="post" action="/settings">
        <div class="grid">
          <div>
            <label>Sub2API 地址</label>
            <input name="sub2api_url" value="{h(settings.get('sub2api_url', DEFAULT_SUB2API_URL))}" placeholder="http://127.0.0.1:8080">
          </div>
          <div>
            <label>Admin API Key</label>
            <input name="admin_api_key" type="password" value="{h(settings.get('admin_api_key', ''))}">
          </div>
          <div>
            <label>管理员邮箱</label>
            <input name="admin_email" value="{h(settings.get('admin_email', ''))}">
          </div>
          <div>
            <label>管理员密码</label>
            <input name="admin_password" type="password" value="{h(settings.get('admin_password', ''))}">
          </div>
        </div>
        <p class="actions">
          <button type="submit">保存配置</button>
          <button class="secondary" type="submit" formaction="/sync-accounts">同步账号列表</button>
        </p>
      </form>
    </div>
    """


def trigger_label(mode):
    return {
        TRIGGER_THRESHOLD: "远程增量阈值",
        TRIGGER_TWO_INCREASES: "二次确认增加",
        TRIGGER_MONITOR_ONLY: "只监控",
    }.get(mode, mode)


def state_label(state):
    return {
        STATE_WATCHING: "监控中",
        STATE_SUSPECT: "已发现一次增长",
        STATE_ACTIVE: "已启用调度",
        STATE_COOLDOWN: "冷却中",
        STATE_UNAVAILABLE: "不可监控",
        "-": "未配置",
    }.get(state or "-", state or "-")


def state_class(state):
    if state == STATE_ACTIVE:
        return "ok"
    if state in (STATE_UNAVAILABLE,):
        return "bad"
    if state in (STATE_SUSPECT, STATE_COOLDOWN):
        return "warn"
    return "muted"


def render_account_card(row):
    cfg = row["cfg"]
    enabled = int(cfg["enabled"] or 0) if cfg else 0
    state = cfg["state"] if cfg else "-"
    mode = cfg["trigger_mode"] if cfg else TRIGGER_MONITOR_ONLY
    remote_baseline = fmt_money(cfg["remote_baseline_usd"]) if cfg else "-"
    remote_last = fmt_money(cfg["remote_last_usd"]) if cfg else "-"
    remote_delta = fmt_money(cfg["remote_delta_usd"]) if cfg else "-"
    local_spent = fmt_money(cfg["local_spent_usd"]) if cfg else "$0.0000"
    local_budget = fmt_money(cfg["local_budget_usd"]) if cfg else fmt_money(DEFAULT_LOCAL_BUDGET_USD)
    checked = cfg["last_remote_check_at"] if cfg and cfg["last_remote_check_at"] else "还没有检测"
    error = f"<br><span class=\"bad\">{h(cfg['error'])}</span>" if cfg and cfg["error"] else ""
    checked += error
    cfg_values = {
        "remote_threshold_usd": cfg["remote_threshold_usd"] if cfg else DEFAULT_REMOTE_THRESHOLD_USD,
        "local_budget_usd": cfg["local_budget_usd"] if cfg else DEFAULT_LOCAL_BUDGET_USD,
        "poll_interval_sec": cfg["poll_interval_sec"] if cfg else DEFAULT_POLL_SECONDS,
        "cooldown_sec": cfg["cooldown_sec"] if cfg else DEFAULT_COOLDOWN_SECONDS,
    }
    checked_attr = "checked" if enabled else ""
    monitor_text = "已开启监控" if enabled else "未开启监控"
    monitor_class = "ok" if enabled else "muted"
    return f"""
    <div class="modal-card">
      <div class="card-head">
        <div class="card-title">
          <strong>{h(row['name'])}</strong>
          <span class="muted">#{row['account_id']} · {h(row['platform'] or 'unknown')} · {h(row['account_type'] or 'account')}</span>
        </div>
        <span class="pill {state_class(state)}">{h(state_label(state))}</span>
      </div>

      <div class="metrics">
        <div class="metric"><span>Sub2API 状态</span><b>{h(row['status'] or '-')}</b><br><small class="muted">schedulable={h(row['schedulable'])}</small></div>
        <div class="metric"><span>监控开关</span><b class="{monitor_class}">{h(monitor_text)}</b><br><small class="muted">{h(trigger_label(mode))}</small></div>
        <div class="metric"><span>远程增量</span><b>{remote_delta}</b><br><small class="muted">基线 {remote_baseline} / 当前 {remote_last}</small></div>
        <div class="metric"><span>本地额度</span><b>{local_spent} / {local_budget}</b><br><small class="muted">用完自动禁用</small></div>
      </div>

      <p class="muted">最近检测：{checked}</p>

      <form method="post" action="/account/save">
          <input type="hidden" name="account_id" value="{row['account_id']}">
          <label class="switch">
            <span><b>开启监控</b><br><small class="muted">保存后会立刻检测一次并提示结果</small></span>
            <input type="checkbox" name="enabled" value="1" {checked_attr}>
          </label>
          <div class="form-grid">
            <div class="wide">
              <label>触发模式</label>
              <select name="trigger_mode">
                {option(TRIGGER_THRESHOLD, "远程增量阈值", mode)}
                {option(TRIGGER_TWO_INCREASES, "二次确认增加", mode)}
                {option(TRIGGER_MONITOR_ONLY, "只监控，不自动启用", mode)}
              </select>
            </div>
            <div>
              <label>远程阈值 USD</label>
              <input name="remote_threshold_usd" value="{h(cfg_values['remote_threshold_usd'])}">
            </div>
            <div>
              <label>本地额度 USD</label>
              <input name="local_budget_usd" value="{h(cfg_values['local_budget_usd'])}">
            </div>
            <div>
              <label>监控间隔 秒</label>
              <input name="poll_interval_sec" value="{h(cfg_values['poll_interval_sec'])}">
            </div>
            <div>
              <label>关闭冷却 秒</label>
              <input name="cooldown_sec" value="{h(cfg_values['cooldown_sec'])}">
            </div>
          </div>
          <div class="actions">
            <button type="submit">保存并立即检测</button>
            <button class="secondary" type="submit" formaction="/account/check">检测</button>
            <button class="secondary" type="submit" formaction="/account/reset-baseline">重置基线</button>
            <button class="danger" type="submit" formaction="/account/disable">禁用</button>
          </div>
        </form>
    </div>
    """


def render_account_list_row(row):
    cfg = row["cfg"]
    enabled = int(cfg["enabled"] or 0) if cfg else 0
    state = cfg["state"] if cfg else "-"
    mode = cfg["trigger_mode"] if cfg else TRIGGER_MONITOR_ONLY
    remote_delta = fmt_money(cfg["remote_delta_usd"]) if cfg else "-"
    local_spent = fmt_money(cfg["local_spent_usd"]) if cfg else "$0.0000"
    local_budget = fmt_money(cfg["local_budget_usd"]) if cfg else fmt_money(DEFAULT_LOCAL_BUDGET_USD)
    checked = cfg["last_remote_check_at"] if cfg and cfg["last_remote_check_at"] else "还没有检测"
    monitor_text = "已开启" if enabled else "未开启"
    monitor_class = "ok" if enabled else "muted"
    modal_id = f"account-modal-{row['account_id']}"
    return f"""
    <div class="account-row">
      <div class="account-main">
        <strong>{h(row['name'])}</strong>
        <span class="muted">#{row['account_id']} · {h(row['platform'] or 'unknown')} · {h(row['account_type'] or 'account')}</span>
      </div>
      <div><span class="cell-label">状态</span><span class="pill {state_class(state)}">{h(state_label(state))}</span></div>
      <div><span class="cell-label">监控</span><b class="{monitor_class}">{h(monitor_text)}</b><br><small class="muted">{h(trigger_label(mode))}</small></div>
      <div><span class="cell-label">远程增量</span><b>{remote_delta}</b></div>
      <div><span class="cell-label">本地额度</span><b>{local_spent} / {local_budget}</b></div>
      <div class="actions">
        <label class="button link-button" for="{modal_id}">详情/配置</label>
      </div>
    </div>
    <input class="modal-toggle" id="{modal_id}" type="checkbox">
    <div class="modal">
      <label class="modal-backdrop" for="{modal_id}"></label>
      <div class="modal-box">
        <div class="modal-head">
          <div>
            <h2>{h(row['name'])}</h2>
            <p class="muted">#{row['account_id']} · Sub2API 状态 {h(row['status'] or '-')} · schedulable={h(row['schedulable'])} · 最近检测：{h(checked)}</p>
          </div>
          <label class="modal-close" for="{modal_id}">关闭</label>
        </div>
        {render_account_card(row)}
      </div>
    </div>
    """


def option(value, label, selected):
    attr = " selected" if value == selected else ""
    return f'<option value="{h(value)}"{attr}>{h(label)}</option>'


def fmt_money(value):
    if value is None:
        return "-"
    return f"${float(value):.4f}"


def event_title(event_type):
    return {
        "config": "保存了监控配置",
        "activated": "账号已启用调度",
        "disabled": "账号因额度用完被禁用",
        "watching": "冷却结束，恢复监控",
        "baseline": "记录了远程用量基线",
        "poll_failed": "自动检测失败",
        "reset_baseline": "手动重置远程基线",
        "manual_disable": "手动禁用账号",
        "logs_cleared": "清空了操作日志",
    }.get(event_type, event_type or "事件")


def event_detail(row):
    msg = row["message"] or ""
    event_type = row["event_type"]
    if event_type == "config":
        if "monitor enabled" in msg:
            return "已开启该账号监控，并保存触发模式、远程阈值和本地额度。"
        if "monitor disabled" in msg:
            return "已关闭该账号监控，并保存当前配置。"
        return "账号的监控开关、触发模式或额度配置已保存。"
    if event_type == "activated":
        return "远程使用触发了规则，系统已把该账号设为 active 并允许 Sub2API 调度。"
    if event_type == "disabled":
        return "该账号在 Sub2API 内的本地消耗达到你设置的额度，系统已关闭调度。"
    if event_type == "watching":
        return "冷却时间结束，系统刷新远程用量基线后继续监控。"
    if event_type == "baseline":
        return "首次检测或重置后，系统记录了当前远程用量作为后续比较起点。"
    if event_type == "poll_failed":
        return f"后台轮询检测失败：{zh_message(msg)}"
    if event_type == "reset_baseline":
        return "你手动清空了远程基线，下次检测会重新记录起点。"
    if event_type == "manual_disable":
        return "你在面板中手动禁用了该账号，账号进入冷却或等待状态。"
    if event_type == "logs_cleared":
        return "你清空了操作日志；监控检测记录和图表历史仍保留。"
    return zh_message(msg)


def event_amount_usd(message):
    if not message:
        return None
    matches = re.findall(r"\$([0-9]+(?:\.[0-9]+)?)", message)
    if not matches:
        return None
    try:
        return float(matches[-1])
    except ValueError:
        return None


def event_usage_amount_usd(row):
    if row["event_type"] not in ("baseline", "activated", "disabled", "watching"):
        return None
    return event_amount_usd(row["message"] or "")


def event_kind_matches(row, kind):
    if not kind:
        return True
    event_type = row["event_type"]
    level = row["level"]
    message = row["message"] or ""
    if kind == "enabled":
        return event_type == "activated" or (event_type == "config" and "monitor enabled" in message)
    if kind == "disabled":
        return event_type in ("disabled", "manual_disable") or (event_type == "config" and "monitor disabled" in message)
    if kind == "usage":
        return event_usage_amount_usd(row) is not None
    if kind == "config":
        return event_type in ("config", "reset_baseline")
    if kind == "error":
        return level == "error" or event_type == "poll_failed"
    return True


def normalize_event_dt(value, end=False):
    value = (value or "").strip()
    if not value:
        return ""
    value = value.replace("T", " ")
    if len(value) == 16:
        return value + (":59" if end else ":00")
    if len(value) == 10:
        return value + (" 23:59:59" if end else " 00:00:00")
    return value


def paged_events(page=1, page_size=10, filters=None):
    page = max(1, int(page or 1))
    page_size = min(50, max(10, int(page_size or 10)))
    offset = (page - 1) * page_size
    filters = filters or {}
    where = []
    args = list(EVENT_OPERATION_TYPES)
    where.append("e.event_type IN (%s)" % ",".join("?" for _ in EVENT_OPERATION_TYPES))
    account_id = as_int(filters.get("account_id"), 0)
    if account_id > 0:
        where.append("e.account_id = ?")
        args.append(account_id)
    start_at = normalize_event_dt(filters.get("start_at"))
    if start_at:
        where.append("e.created_at >= ?")
        args.append(start_at)
    end_at = normalize_event_dt(filters.get("end_at"), end=True)
    if end_at:
        where.append("e.created_at <= ?")
        args.append(end_at)
    if filters.get("kind") == "error":
        where.append("(e.level = ? OR e.event_type = ?)")
        args.extend(["error", "poll_failed"])
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    with connect_db() as con:
        rows = con.execute(
            f"""
            SELECT e.*, a.name AS account_name
            FROM events e
            LEFT JOIN account_snapshots a ON a.account_id = e.account_id
            {where_sql}
            ORDER BY e.id DESC
            """,
            args,
        ).fetchall()
    kind = filters.get("kind") or ""
    amount_min = as_float(filters.get("amount_min"), None)
    amount_max = as_float(filters.get("amount_max"), None)
    filtered = []
    for row in rows:
        amount = event_usage_amount_usd(row)
        if not event_kind_matches(row, kind):
            continue
        if amount_min is not None and (amount is None or amount < amount_min):
            continue
        if amount_max is not None and (amount is None or amount > amount_max):
            continue
        filtered.append((row, amount))
    total = len(filtered)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    offset = (page - 1) * page_size
    page_rows = filtered[offset : offset + page_size]
    events = []
    for row, amount in page_rows:
        detail = event_detail(row)
        raw = zh_message(row["message"]) if row["message"] and detail != zh_message(row["message"]) else ""
        events.append(
            {
                "id": row["id"],
                "account_id": row["account_id"],
                "level": row["level"],
                "event_type": row["event_type"],
                "title": event_title(row["event_type"]),
                "detail": detail,
                "raw": raw,
                "amount_usd": amount,
                "account_name": row["account_name"] or "",
                "created_at": row["created_at"],
            }
        )
    return {"events": events, "page": page, "pages": pages, "total": total}


def paged_monitor_checks(page=1, page_size=20, filters=None):
    page = max(1, int(page or 1))
    page_size = min(100, max(10, int(page_size or 20)))
    filters = filters or {}
    where = []
    args = []
    account_id = as_int(filters.get("account_id"), 0)
    if account_id > 0:
        where.append("m.account_id = ?")
        args.append(account_id)
    kind = (filters.get("kind") or "").strip()
    if kind in ("remote", "local"):
        where.append("m.check_kind = ?")
        args.append(kind)
    result = (filters.get("result") or "").strip()
    if result:
        where.append("m.result = ?")
        args.append(result)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    with connect_db() as con:
        rows = con.execute(
            f"""
            SELECT m.*, a.name AS account_name
            FROM monitor_checks m
            LEFT JOIN account_snapshots a ON a.account_id = m.account_id
            {where_sql}
            ORDER BY m.id DESC
            """,
            args,
        ).fetchall()
    total = len(rows)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    offset = (page - 1) * page_size
    checks = []
    for row in rows[offset : offset + page_size]:
        checks.append(
            {
                "id": row["id"],
                "account_id": row["account_id"],
                "account_name": row["account_name"] or "",
                "check_kind": row["check_kind"],
                "result": row["result"],
                "state": row["state"],
                "remote_baseline_usd": row["remote_baseline_usd"],
                "remote_last_usd": row["remote_last_usd"],
                "remote_delta_usd": row["remote_delta_usd"],
                "remote_total_usd": row["remote_total_usd"],
                "local_baseline_usd": row["local_baseline_usd"],
                "local_last_usd": row["local_last_usd"],
                "local_spent_usd": row["local_spent_usd"],
                "message": zh_message(row["message"]),
                "error": zh_message(row["error"]),
                "created_at": row["created_at"],
            }
        )
    return {"checks": checks, "page": page, "pages": pages, "total": total}


def dashboard_chart_data(accounts):
    states = [
        (STATE_WATCHING, "监控中"),
        (STATE_SUSPECT, "已发现一次增长"),
        (STATE_ACTIVE, "已启用调度"),
        (STATE_COOLDOWN, "冷却中"),
        (STATE_UNAVAILABLE, "不可监控"),
        ("", "未配置"),
    ]
    state_counts = []
    for state, label in states:
        count = sum(1 for account in accounts if (account.get("state") or "") == state)
        if count:
            state_counts.append({"state": state or "unconfigured", "label": label, "count": count})

    budget_usage = []
    for account in accounts:
        budget = as_float(account.get("local_budget_usd"), 0)
        spent = as_float(account.get("local_spent_usd"), 0)
        if budget > 0 or spent > 0:
            budget_usage.append(
                {
                    "account_id": account["account_id"],
                    "name": account["name"],
                    "spent": spent,
                    "budget": budget,
                    "ratio": spent / budget if budget > 0 else 0,
                }
            )
    budget_usage.sort(key=lambda item: item["ratio"], reverse=True)

    with connect_db() as con:
        trend_rows = con.execute(
            """
            SELECT substr(created_at, 1, 10) AS day,
                   COUNT(*) AS total,
                   SUM(CASE WHEN result IN ('error', 'unavailable') OR error != '' THEN 1 ELSE 0 END) AS errors,
                   SUM(CASE WHEN check_kind = 'remote' THEN 1 ELSE 0 END) AS remote_checks,
                   SUM(CASE WHEN check_kind = 'local' THEN 1 ELSE 0 END) AS local_checks
            FROM monitor_checks
            GROUP BY day
            ORDER BY day DESC
            LIMIT 14
            """
        ).fetchall()
        error_rows = con.execute(
            """
            SELECT a.name AS account_name, m.account_id, COUNT(*) AS errors
            FROM monitor_checks m
            LEFT JOIN account_snapshots a ON a.account_id = m.account_id
            WHERE m.result IN ('error', 'unavailable') OR m.error != ''
            GROUP BY m.account_id, a.name
            ORDER BY errors DESC
            LIMIT 8
            """
        ).fetchall()
    trend = [
        {
            "date": row["day"],
            "total": row["total"],
            "errors": row["errors"] or 0,
            "remote_checks": row["remote_checks"] or 0,
            "local_checks": row["local_checks"] or 0,
        }
        for row in reversed(trend_rows)
    ]
    error_accounts = [
        {
            "account_id": row["account_id"],
            "name": row["account_name"] or f"账号 #{row['account_id']}",
            "errors": row["errors"],
        }
        for row in error_rows
    ]
    return {
        "state_counts": state_counts,
        "budget_usage": budget_usage[:8],
        "check_trend": trend,
        "error_accounts": error_accounts,
    }


def dashboard_rows():
    with connect_db() as con:
        accounts = con.execute(
            """
            SELECT a.*, c.account_id AS cfg_id, c.*
            FROM account_snapshots a
            LEFT JOIN monitor_configs c ON c.account_id = a.account_id
            ORDER BY a.platform, a.name, a.account_id
            """
        ).fetchall()
    rows = []
    for row in accounts:
        cfg = {key: row[key] for key in row.keys() if key not in ("name", "platform", "account_type", "status", "schedulable", "snapshot_json")}
        if row["cfg_id"] is None:
            cfg = None
        rows.append(
            {
                "account_id": row["account_id"],
                "name": row["name"],
                "platform": row["platform"],
                "account_type": row["account_type"],
                "status": row["status"],
                "schedulable": row["schedulable"],
                "cfg": cfg,
            }
        )
    return rows


def dashboard_api_rows():
    rows = []
    for row in dashboard_rows():
        cfg = row["cfg"] or {}
        item = {
            "account_id": row["account_id"],
            "name": row["name"],
            "platform": row["platform"],
            "account_type": row["account_type"],
            "status": row["status"],
            "schedulable": bool(row["schedulable"]),
            "enabled": bool(cfg.get("enabled", 0)),
            "trigger_mode": cfg.get("trigger_mode", TRIGGER_MONITOR_ONLY),
            "remote_threshold_usd": cfg.get("remote_threshold_usd", DEFAULT_REMOTE_THRESHOLD_USD),
            "local_budget_usd": cfg.get("local_budget_usd", DEFAULT_LOCAL_BUDGET_USD),
            "poll_interval_sec": cfg.get("poll_interval_sec", DEFAULT_POLL_SECONDS),
            "cooldown_sec": cfg.get("cooldown_sec", DEFAULT_COOLDOWN_SECONDS),
            "state": cfg.get("state", ""),
            "remote_baseline_usd": cfg.get("remote_baseline_usd"),
            "remote_last_usd": cfg.get("remote_last_usd"),
            "remote_delta_usd": cfg.get("remote_delta_usd", 0),
            "local_baseline_usd": cfg.get("local_baseline_usd"),
            "local_last_usd": cfg.get("local_last_usd"),
            "local_spent_usd": cfg.get("local_spent_usd", 0),
            "suspect_count": cfg.get("suspect_count", 0),
            "last_remote_check_at": cfg.get("last_remote_check_at"),
            "last_local_check_at": cfg.get("last_local_check_at"),
            "last_transition_at": cfg.get("last_transition_at"),
            "error": cfg.get("error", ""),
        }
        item.update(next_check_info(item))
        rows.append(item)
    return rows


def render_events(page=1):
    page = max(1, int(page or 1))
    page_size = 10
    offset = (page - 1) * page_size
    with connect_db() as con:
        total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        rows = con.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ? OFFSET ?",
            (page_size, offset),
        ).fetchall()
    body = "".join(
        f"""
        <div class="event-item">
          <div>
            <span class="cell-label">时间</span>
            <b>{h(row['created_at'])}</b><br>
            <span class="muted">账号 #{h(row['account_id'] or '-')} · {h(row['level'])}</span>
          </div>
          <div>
            <div class="event-title">{h(event_title(row['event_type']))}</div>
            <div>{h(event_detail(row))}</div>
            {f'<small class="muted">原始信息：{h(row["message"])}</small>' if row['message'] and event_detail(row) != row['message'] else ''}
          </div>
        </div>
        """
        for row in rows
    ) or '<div class="muted">暂无事件。</div>'
    pages = max(1, (total + page_size - 1) // page_size)
    prev_cls = "button secondary" if page > 1 else "button disabled"
    next_cls = "button secondary" if page < pages else "button disabled"
    prev_href = f"/?events_page={page - 1}"
    next_href = f"/?events_page={page + 1}"
    return f"""
    <div class="panel">
      <h2>最近事件</h2>
      <div class="event-list">{body}</div>
      <div class="pager">
        <a class="{prev_cls}" href="{prev_href}">上一页</a>
        <span class="muted">第 {page} / {pages} 页，共 {total} 条</span>
        <a class="{next_cls}" href="{next_href}">下一页</a>
      </div>
    </div>
    """


def render_dashboard(username, notice="", events_page=1):
    settings = get_settings()
    rows = dashboard_rows()
    total = len(rows)
    enabled_count = sum(1 for row in rows if row["cfg"] and int(row["cfg"]["enabled"] or 0))
    active_count = sum(1 for row in rows if row["cfg"] and row["cfg"]["state"] == STATE_ACTIVE)
    unavailable_count = sum(1 for row in rows if row["cfg"] and row["cfg"]["state"] == STATE_UNAVAILABLE)
    account_rows = "".join(render_account_list_row(row) for row in rows) or '<div class="panel muted">还没有账号，请先点“同步账号列表”。</div>'
    summary = f"""
    <div class="summary">
      <div class="stat"><b>{total}</b><span class="muted">已同步账号</span></div>
      <div class="stat"><b>{enabled_count}</b><span class="muted">已开启监控</span></div>
      <div class="stat"><b>{active_count}</b><span class="muted">正在调度</span></div>
      <div class="stat"><b>{unavailable_count}</b><span class="muted">不可远程监控</span></div>
    </div>
    """
    accounts = f"""
    <div class="panel">
      <h2>账号监控</h2>
      <div class="account-list">{account_rows}</div>
    </div>
    """
    help_text = """
    <div class="panel">
      <h2>运行规则</h2>
      <p class="muted">开启监控后会立即检测一次：第一次通常是记录远程基线。监控期账号会被设为 inactive 且不参与调度；远程阈值或二次确认触发后启用；本地额度用完后禁用并冷却。</p>
    </div>
    """
    return layout(
        "Sub2API 账号监控器",
        summary + render_settings_panel(settings) + help_text + accounts + render_events(events_page),
        username=username,
        notice=notice,
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "account-monitor/1.0"

    def log_message(self, fmt, *args):
        print("%s - - [%s] %s" % (self.client_address[0], self.log_date_time_string(), fmt % args), flush=True)

    def cookies(self):
        result = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                result[key] = value
        return result

    def current_user(self):
        return verify_session(self.cookies().get("am_session"))

    def read_form(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        parsed = urllib.parse.parse_qs(data)
        return {key: values[-1] for key, values in parsed.items()}

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        data = self.rfile.read(length).decode("utf-8", "replace")
        return json.loads(data or "{}")

    def send_html(self, content, status=HTTPStatus.OK, headers=None):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, payload, status=HTTPStatus.OK):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, path, notice=""):
        location = path
        if notice:
            location += ("&" if "?" in location else "?") + urllib.parse.urlencode({"notice": notice})
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    def redirect_with_cookie(self, path, token):
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Set-Cookie", f"am_session={token}; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.end_headers()

    def require_user(self):
        user = self.current_user()
        if not user:
            self.redirect("/login")
            return None
        return user

    def do_HEAD(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/login"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self.send_error(404)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            if self.current_user():
                self.redirect("/")
                return
            self.send_html(render_login())
            return
        user = self.require_user()
        if not user:
            return
        if parsed.path == "/":
            self.send_html(render_spa())
            return
        if parsed.path == "/api/dashboard":
            accounts = dashboard_api_rows()
            self.send_json(
                {
                    "ok": True,
                    "settings": public_settings(),
                    "accounts": accounts,
                    "charts": dashboard_chart_data(accounts),
                }
            )
            return
        if parsed.path in ("/api/account/checks", "/api/monitor-checks"):
            query = urllib.parse.parse_qs(parsed.query)
            page = as_int((query.get("page") or ["1"])[0], 1)
            page_size = as_int((query.get("page_size") or ["20"])[0], 20)
            filters = {
                "account_id": (query.get("account_id") or [""])[0],
                "kind": (query.get("kind") or [""])[0],
                "result": (query.get("result") or [""])[0],
            }
            payload = paged_monitor_checks(page, page_size, filters)
            payload["ok"] = True
            self.send_json(payload)
            return
        if parsed.path == "/api/events":
            query = urllib.parse.parse_qs(parsed.query)
            page = as_int((query.get("page") or ["1"])[0], 1)
            page_size = as_int((query.get("page_size") or ["10"])[0], 10)
            filters = {
                "account_id": (query.get("account_id") or [""])[0],
                "kind": (query.get("kind") or [""])[0],
                "start_at": (query.get("start_at") or [""])[0],
                "end_at": (query.get("end_at") or [""])[0],
                "amount_min": (query.get("amount_min") or [""])[0],
                "amount_max": (query.get("amount_max") or [""])[0],
            }
            payload = paged_events(page, page_size, filters)
            payload["ok"] = True
            self.send_json(payload)
            return
        if parsed.path == "/api/update/check":
            try:
                payload = update_status()
                payload["ok"] = True
                self.send_json(payload)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        self.send_error(404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            form = self.read_form()
            creds = get_credentials()
            if form.get("username") == creds["username"] and verify_password(form.get("password", ""), creds["password"]):
                self.redirect_with_cookie("/", sign_session(creds["username"]))
            else:
                self.send_html(render_login("用户名或密码错误"), status=HTTPStatus.UNAUTHORIZED)
            return
        user = self.require_user()
        if not user:
            return
        if parsed.path.startswith("/api/"):
            try:
                payload = self.handle_api(parsed.path, self.read_json())
                self.send_json({"ok": True, **payload})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        form = self.read_form()
        try:
            notice = self.handle_action(parsed.path, form)
            if notice is not None:
                self.redirect("/", notice=notice)
        except Exception as exc:
            self.redirect("/", notice=f"操作失败：{exc}")

    def handle_api(self, path, data):
        form = {key: data.get(key, "") for key in data.keys()}
        if path == "/api/settings":
            old = get_settings()
            admin_password = data.get("admin_password", "")
            admin_api_key = data.get("admin_api_key", "")
            save_settings(
                {
                    "sub2api_url": str(data.get("sub2api_url", DEFAULT_SUB2API_URL)).rstrip("/"),
                    "admin_api_key": admin_api_key if admin_api_key else old.get("admin_api_key", ""),
                    "admin_email": data.get("admin_email", ""),
                    "admin_password": admin_password if admin_password else old.get("admin_password", ""),
                    "update_manifest_url": str(data.get("update_manifest_url", old.get("update_manifest_url", DEFAULT_UPDATE_MANIFEST_URL))).strip(),
                }
            )
            return {"notice": "配置已保存"}
        if path == "/api/update/apply":
            return apply_update_from_manifest()
        if path == "/api/sync-accounts":
            self.handle_api("/api/settings", data)
            result = sync_accounts()
            return {"notice": sync_accounts_notice(result)}
        if path == "/api/account/save":
            account_id = as_int(data.get("account_id"))
            form["enabled"] = "1" if boolish(data.get("enabled")) else ""
            ensure_monitor_config(account_id, form)
            if boolish(data.get("enabled")):
                result = monitor_one(account_id, force=True)
                notice = {
                    "baseline set": "已开启监控，并完成首次检测：已记录远程用量基线。",
                    "activated": "已开启监控，并完成检测：触发条件已满足，账号已启用调度。",
                    "remote checked": "已开启监控，并完成检测：暂未达到触发条件。",
                    "remote unavailable": "已保存配置，但该账号暂时无法读取远程用量。",
                    "active budget checked": "配置已保存：账号当前正在调度，已检查本地额度。",
                    "cooldown": "配置已保存：账号仍在冷却期。",
                    "watching": "已开启监控，账号正在等待下一轮检测。",
                }.get(result, f"配置已保存，并完成检测：{result}")
                notice = zh_message(notice)
            else:
                notice = "账号监控配置已保存，当前未开启监控。"
            return {"notice": notice}
        if path == "/api/account/check":
            account_id = as_int(data.get("account_id"))
            form["enabled"] = "1" if boolish(data.get("enabled")) else ""
            ensure_monitor_config(account_id, form)
            result = monitor_one(account_id, force=True)
            return {"notice": f"检测完成：{zh_message(result)}"}
        if path == "/api/account/reset-baseline":
            account_id = as_int(data.get("account_id"))
            form["enabled"] = "1" if boolish(data.get("enabled")) else ""
            ensure_monitor_config(account_id, form)
            with connect_db() as con:
                con.execute(
                    """
                    UPDATE monitor_configs
                    SET state = ?, remote_baseline_usd = NULL, remote_last_usd = NULL,
                        remote_delta_usd = 0, suspect_count = 0, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (STATE_WATCHING, utc_ts(), account_id),
                )
                log_event(account_id, "info", "reset_baseline", "remote baseline reset", con=con)
            return {"notice": "远程基线已重置，下次检测会重新记录"}
        if path == "/api/account/disable":
            account_id = as_int(data.get("account_id"))
            client = Sub2APIClient(get_settings()).authed()
            set_account_disabled(client, account_id)
            with connect_db() as con:
                con.execute(
                    """
                    UPDATE monitor_configs
                    SET state = ?, last_transition_at = ?, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (STATE_COOLDOWN, utc_ts(), utc_ts(), account_id),
                )
                log_event(account_id, "info", "manual_disable", "disabled by panel", con=con)
            return {"notice": "账号已禁用并进入冷却"}
        if path == "/api/events/clear":
            with connect_db() as con:
                total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                con.execute("DELETE FROM events")
            return {"notice": f"已清除 {total} 条操作日志，监控记录已保留"}
        if path == "/api/monitor-checks/delete":
            check_id = as_int(data.get("id"), 0)
            if check_id <= 0:
                raise RuntimeError("缺少监控记录 ID")
            with connect_db() as con:
                cur = con.execute("DELETE FROM monitor_checks WHERE id = ?", (check_id,))
            return {"notice": "监控记录已删除" if cur.rowcount else "未找到该监控记录"}
        if path == "/api/monitor-checks/clear":
            with connect_db() as con:
                total = con.execute("SELECT COUNT(*) FROM monitor_checks").fetchone()[0]
                con.execute("DELETE FROM monitor_checks")
            return {"notice": f"已清除 {total} 条监控记录"}
        raise RuntimeError("未知 API")

    def handle_action(self, path, form):
        if path == "/logout":
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "am_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
            self.end_headers()
            return None
        if path == "/settings":
            save_settings(
                {
                    "sub2api_url": form.get("sub2api_url", DEFAULT_SUB2API_URL).rstrip("/"),
                    "admin_api_key": form.get("admin_api_key", ""),
                    "admin_email": form.get("admin_email", ""),
                    "admin_password": form.get("admin_password", ""),
                }
            )
            return "配置已保存"
        if path == "/sync-accounts":
            self.handle_action("/settings", form)
            result = sync_accounts()
            return sync_accounts_notice(result)
        if path == "/account/save":
            account_id = as_int(form.get("account_id"))
            ensure_monitor_config(account_id, form)
            if boolish(form.get("enabled")):
                result = monitor_one(account_id, force=True)
                result_text = {
                    "baseline set": "已开启监控，并完成首次检测：已记录远程用量基线。",
                    "activated": "已开启监控，并完成检测：触发条件已满足，账号已启用调度。",
                    "remote checked": "已开启监控，并完成检测：暂未达到触发条件。",
                    "remote unavailable": "已保存配置，但该账号暂时无法读取远程用量。",
                    "active budget checked": "配置已保存：账号当前正在调度，已检查本地额度。",
                    "cooldown": "配置已保存：账号仍在冷却期。",
                    "watching": "已开启监控，账号正在等待下一轮检测。",
                }.get(result, f"配置已保存，并完成检测：{zh_message(result)}")
                return zh_message(result_text)
            return "账号监控配置已保存，当前未开启监控。"
        if path == "/account/check":
            account_id = as_int(form.get("account_id"))
            ensure_monitor_config(account_id, form)
            result = monitor_one(account_id, force=True)
            return f"检测完成：{zh_message(result)}"
        if path == "/account/reset-baseline":
            account_id = as_int(form.get("account_id"))
            ensure_monitor_config(account_id, form)
            with connect_db() as con:
                con.execute(
                    """
                    UPDATE monitor_configs
                    SET state = ?, remote_baseline_usd = NULL, remote_last_usd = NULL,
                        remote_delta_usd = 0, suspect_count = 0, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (STATE_WATCHING, utc_ts(), account_id),
                )
                log_event(account_id, "info", "reset_baseline", "remote baseline reset", con=con)
            return "远程基线已重置，下次检测会重新记录"
        if path == "/account/disable":
            account_id = as_int(form.get("account_id"))
            client = Sub2APIClient(get_settings()).authed()
            set_account_disabled(client, account_id)
            with connect_db() as con:
                con.execute(
                    """
                    UPDATE monitor_configs
                    SET state = ?, last_transition_at = ?, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (STATE_COOLDOWN, utc_ts(), utc_ts(), account_id),
                )
                log_event(account_id, "info", "manual_disable", "disabled by panel", con=con)
            return "账号已禁用并进入冷却"
        raise RuntimeError("未知操作")


def serve():
    init_db()
    ensure_credentials()
    stop_event = threading.Event()
    worker = threading.Thread(target=monitor_loop, args=(stop_event,), daemon=True)
    worker.start()
    host = os.environ.get("ACCOUNT_MONITOR_HOST", "127.0.0.1")
    port = int(os.environ.get("ACCOUNT_MONITOR_PORT", "18089"))
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"account-monitor listening on {host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    finally:
        stop_event.set()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--init", action="store_true")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--sync-accounts", action="store_true")
    parser.add_argument("--poll-once", action="store_true")
    parser.add_argument("--set", action="append", default=[], help="key=value setting")
    args = parser.parse_args()

    init_db()
    ensure_credentials()
    if args.set:
        values = {}
        for item in args.set:
            if "=" not in item:
                raise SystemExit(f"invalid --set value: {item}")
            key, value = item.split("=", 1)
            values[key] = value
        save_settings(values)
    if args.sync_accounts:
        result = sync_accounts()
        print(f"synced {result['synced']} account(s), removed {result['removed']} stale account(s)")
    if args.poll_once:
        for account_id in due_configs():
            print(account_id, monitor_one(account_id, force=True))
    if args.serve or not (args.init or args.sync_accounts or args.poll_once or args.set):
        serve()


if __name__ == "__main__":
    main()
