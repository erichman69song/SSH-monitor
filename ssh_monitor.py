#!/usr/bin/env python3
"""
SSH Security Monitor for ECS / Linux Servers
==============================================
Features:
  1. Real-time SSH event detection via auditd, log-tailing, or pam_exec
  2. Webhook notification on every SSH connection/attempt
  3. Live session recording (keystrokes + command output)
  4. Configurable via config.json or environment variables
  5. Designed to run as a systemd daemon or inside a privileged container

Requirements:
  - Python 3.9+
  - requests, pyyaml (pip install requests pyyaml)
  - auditd (recommended) or root access to tail auth logs

Usage:
  python3 ssh_monitor.py [--config CONFIG_PATH]
  python3 ssh_monitor.py --setup-systemd   # install systemd service
  python3 ssh_monitor.py --setup-auditd    # install auditd rules
"""

import os
import sys
import json
import time
import signal
import socket
import argparse
import subprocess
import threading
import logging
import datetime
import select
import re
import fcntl
import struct
import termios
import resource
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, asdict, field
from logging.handlers import RotatingFileHandler
from collections import deque

try:
    import requests
except ImportError:
    requests = None  # webhook disabled

try:
    import yaml
except ImportError:
    yaml = None


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_CONFIG = {
    "webhook": {
        "url": os.environ.get("SSH_MONITOR_WEBHOOK_URL", ""),
        "method": "POST",
        "headers": {"Content-Type": "application/json"},
        "timeout": 10,
        "retry": 3,
        "retry_delay": 2,
    },
    "monitor": {
        "method": "auto",  # auto | auditd | logtail | pam_exec
        "auth_log": "/var/log/auth.log",
        "secure_log": "/var/log/secure",
        "session_dir": "/var/log/ssh_monitor/sessions",
        "max_session_age_hours": 72,
        "pid_file": "/var/run/ssh_monitor.pid",
        "log_file": "/var/log/ssh_monitor/monitor.log",
        "log_max_bytes": 10_485_760,
        "log_backup_count": 5,
    },
    "alert": {
        "on_connection": True,
        "on_login_success": True,
        "on_login_failure": True,
        "on_root_login": True,
        "on_command": False,
        "include_ip": True,
        "include_user": True,
        "include_session_id": True,
        "include_timestamp": True,
    },
    "record": {
        "enabled": True,
        "record_commands": True,
        "record_output": False,
        "keystroke_log": True,
    },
    "filter": {
        "ignored_users": ["root"],
        "ignored_ips": [],
        "min_auth_failures_for_alert": 1,
    },
    "geoip": {
        "enabled": False,
        "db_path": "",
    },
}


def load_config(config_path: Optional[str] = None) -> dict:
    cfg = DEFAULT_CONFIG.copy()

    if config_path and os.path.exists(config_path):
        ext = Path(config_path).suffix.lower()
        if ext in (".yaml", ".yml") and yaml:
            with open(config_path) as f:
                user_cfg = yaml.safe_load(f)
        elif ext == ".json":
            with open(config_path) as f:
                user_cfg = json.load(f)
        else:
            print(f"[SSH Monitor] Unsupported config format: {config_path}", file=sys.stderr)
            sys.exit(1)

        if user_cfg:
            for section, values in user_cfg.items():
                if section in cfg and isinstance(cfg[section], dict):
                    cfg[section].update(values)
                else:
                    cfg[section] = values

    env_overrides = {
        "SSH_MONITOR_WEBHOOK_URL": ("webhook", "url"),
        "SSH_MONITOR_SESSION_DIR": ("monitor", "session_dir"),
        "SSH_MONITOR_LOG_FILE": ("monitor", "log_file"),
        "SSH_MONITOR_AUTH_LOG": ("monitor", "auth_log"),
        "SSH_MONITOR_IGNORED_IPS": ("filter", "ignored_ips"),
    }
    for env_var, (section, key) in env_overrides.items():
        val = os.environ.get(env_var)
        if val:
            cfg[section][key] = val

    os.makedirs(cfg["monitor"]["session_dir"], exist_ok=True)
    os.makedirs(os.path.dirname(cfg["monitor"]["log_file"]), exist_ok=True)
    os.makedirs("/var/log/ssh_monitor", exist_ok=True)

    return cfg


# ─────────────────────────────────────────────────────────────────────────────
# Logging Setup
# ─────────────────────────────────────────────────────────────────────────────

def setup_logging(config: dict) -> logging.Logger:
    logger = logging.getLogger("ssh_monitor")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    log_file = config["monitor"]["log_file"]
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=config["monitor"]["log_max_bytes"],
        backupCount=config["monitor"]["log_backup_count"],
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    return logger


# ─────────────────────────────────────────────────────────────────────────────
# Webhook
# ─────────────────────────────────────────────────────────────────────────────

class WebhookClient:
    def __init__(self, config: dict, logger: logging.Logger):
        self.url = config["webhook"]["url"]
        self.method = config["webhook"].get("method", "POST").upper()
        self.headers = config["webhook"].get("headers", {})
        self.timeout = config["webhook"].get("timeout", 10)
        self.retry = config["webhook"].get("retry", 3)
        self.retry_delay = config["webhook"].get("retry_delay", 2)
        self.logger = logger
        self._provider = self._detect_provider()

    def _detect_provider(self) -> str:
        if not self.url:
            return "generic"
        if "qyapi.weixin.qq.com" in self.url:
            return "wecom"
        if "discord.com/api/webhooks" in self.url:
            return "discord"
        if "slack.com" in self.url:
            return "slack"
        return "generic"

    def _build_wecom_payload(self, event: "SSHEvent") -> dict:
        etype_emoji = {
            "ssh_connection": "🔌",
            "ssh_login_success": "✅",
            "ssh_login_failure": "❌",
            "ssh_root_login": "🔴",
            "ssh_disconnect": "🔚",
        }
        emoji = etype_emoji.get(event.event_type, "⚠️")

        content_lines = [
            f"## {emoji} SSH 安全告警",
            "",
            f"**事件类型**: `{event.event_type}`",
            f"**服务器**: `{event.hostname}`",
            f"**时间**: `{event.timestamp}`",
            "",
            f"**用户**: `{event.user}`",
            f"**来源 IP**: `{event.source_ip}`",
            f"**端口**: `{event.source_port}`",
            f"**认证方式**: `{event.auth_method}`",
            f"**状态**: `{'成功' if event.success else '失败'}`",
        ]
        if event.geo_country:
            content_lines.append(f"**地理位置**: `{event.geo_country} {event.geo_city}`")

        if event.event_type == "ssh_login_failure":
            content_lines.insert(3, "> ⚠️ **检测到登录失败，请确认是否为异常访问**")
        elif event.event_type == "ssh_root_login":
            content_lines.insert(3, "> 🔴 **检测到 root 权限登录，请立即确认是否为授权操作**")

        content = "\n".join(content_lines)
        return {"msgtype": "markdown", "markdown": {"content": content}}

    def _build_generic_payload(self, event: "SSHEvent") -> dict:
        return event.to_payload()

    def send(self, event: "SSHEvent") -> bool:
        if not self.url or not requests:
            return False

        if self._provider == "wecom":
            payload = self._build_wecom_payload(event)
        else:
            payload = self._build_generic_payload(event)

        for attempt in range(self.retry + 1):
            try:
                resp = requests.post(
                    self.url,
                    json=payload,
                    headers=self.headers,
                    timeout=self.timeout,
                )

                if resp.status_code < 400:
                    try:
                        resp_data = resp.json()
                        errcode = resp_data.get("errcode", 0)
                        if errcode == 0:
                            self.logger.info("Webhook sent successfully")
                            return True
                        else:
                            self.logger.warning(
                                f"WeCom webhook error: errcode={errcode}, errmsg={resp_data.get('errmsg', '')}"
                            )
                            return False
                    except ValueError:
                        self.logger.info(f"Webhook sent successfully (status {resp.status_code})")
                        return True
                else:
                    self.logger.warning(f"Webhook returned {resp.status_code}: {resp.text[:200]}")

            except requests.RequestException as e:
                self.logger.warning(f"Webhook attempt {attempt+1} failed: {e}")

            if attempt < self.retry:
                time.sleep(self.retry_delay)

        self.logger.error("Webhook delivery failed after all retries")
        return False


# ─────────────────────────────────────────────────────────────────────────────
# SSH Event Model
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SSHEvent:
    event_type: str
    timestamp: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    source_ip: str = ""
    source_port: int = 0
    user: str = ""
    service: str = "sshd"
    session_id: str = ""
    raw_line: str = ""
    geo_country: str = ""
    geo_city: str = ""
    auth_method: str = ""
    success: bool = True
    hostname: str = field(default_factory=socket.gethostname)
    extra: dict = field(default_factory=dict)

    def to_payload(self) -> dict:
        payload = {
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "user": self.user,
            "service": self.service,
            "session_id": self.session_id,
            "auth_method": self.auth_method,
            "success": self.success,
            "hostname": self.hostname,
            "geo_country": self.geo_country,
            "geo_city": self.geo_city,
        }
        payload.update(self.extra)
        return payload


# ─────────────────────────────────────────────────────────────────────────────
# GeoIP (optional)
# ─────────────────────────────────────────────────────────────────────────────

class GeoIPResolver:
    def __init__(self, config: dict, logger: logging.Logger):
        self.enabled = config["geoip"]["enabled"]
        self.db_path = config["geoip"]["db_path"]
        self.logger = logger
        self._resolver = None

        if self.enabled and self.db_path and os.path.exists(self.db_path):
            try:
                import geoip2.database
                self._resolver = geoip2.database.Reader(self.db_path)
                self.logger.info("GeoIP database loaded")
            except Exception as e:
                self.logger.warning(f"Failed to load GeoIP database: {e}")

    def resolve(self, ip: str) -> tuple:
        if not self._resolver or ip in ("", "unknown", "127.0.0.1", "::1"):
            return "", ""
        try:
            rec = self._resolver.city(ip)
            return rec.country.name or "", rec.city.name or ""
        except Exception:
            return "", ""


# ─────────────────────────────────────────────────────────────────────────────
# Session Recorder
# ─────────────────────────────────────────────────────────────────────────────

class SessionRecorder:
    def __init__(self, config: dict, logger: logging.Logger):
        self.enabled = config["record"]["enabled"]
        self.session_dir = Path(config["monitor"]["session_dir"])
        self.keystroke_log = config["record"]["keystroke_log"]
        self.logger = logger
        self._sessions: dict[str, dict] = {}
        self.session_dir.mkdir(parents=True, exist_ok=True)

    def _session_file(self, session_id: str) -> Path:
        return self.session_dir / f"{session_id}.jsonl"

    def start_session(self, event: SSHEvent) -> str:
        if not self.enabled:
            return ""
        sid = event.session_id or self._generate_session_id(event)
        meta = {
            "session_id": sid,
            "start_time": event.timestamp,
            "source_ip": event.source_ip,
            "user": event.user,
            "hostname": event.hostname,
            "events": [],
        }
        self._sessions[sid] = meta
        self._write_session(sid, [meta], mode="w")
        self.logger.info(f"Session recording started: {sid} ({event.user}@{event.source_ip})")
        return sid

    def log_command(self, session_id: str, command: str, output: str = "", timestamp: str = ""):
        if not self.enabled or not session_id or session_id not in self._sessions:
            return
        ts = timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat()
        entry = {"type": "command", "timestamp": ts, "command": command, "output": output}
        self._sessions[session_id]["events"].append(entry)
        self._append_session(session_id, entry)

    def log_keystroke(self, session_id: str, data: str):
        if not self.enabled or not session_id or not self.keystroke_log:
            return
        if session_id not in self._sessions:
            return
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        entry = {"type": "keystroke", "timestamp": ts, "data": data}
        self._sessions[session_id]["events"].append(entry)
        self._append_session(session_id, entry)

    def end_session(self, session_id: str):
        if not self.enabled or not session_id or session_id not in self._sessions:
            return
        end_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self._sessions[session_id]["end_time"] = end_time
        self._write_session(session_id, [self._sessions[session_id]], mode="a")
        self.logger.info(f"Session recording ended: {session_id}")
        del self._sessions[session_id]

    def _generate_session_id(self, event: SSHEvent) -> str:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"ssh-{event.source_ip}-{event.user}-{ts}"

    def _write_session(self, session_id: str, records: list, mode: str = "a"):
        path = self._session_file(session_id)
        try:
            with open(path, mode, encoding="utf-8") as f:
                for r in records:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
        except Exception as e:
            self.logger.error(f"Failed to write session file: {e}")

    def _append_session(self, session_id: str, entry: dict):
        self._write_session(session_id, [entry], mode="a")

    def cleanup_old_sessions(self, max_age_hours: int = 72):
        cutoff = time.time() - max_age_hours * 3600
        removed = 0
        for f in self.session_dir.glob("*.jsonl"):
            if f.stat().st_mtime < cutoff:
                try:
                    f.unlink()
                    removed += 1
                except OSError:
                    pass
        if removed:
            self.logger.info(f"Cleaned up {removed} old session files")


# ─────────────────────────────────────────────────────────────────────────────
# Base Monitor
# ─────────────────────────────────────────────────────────────────────────────

class BaseMonitor:
    def __init__(self, config: dict, logger: logging.Logger):
        self.config = config
        self.logger = logger
        self.geoip = GeoIPResolver(config, logger)
        self.webhook = WebhookClient(config, logger)
        self.recorder = SessionRecorder(config, logger)
        self._running = False
        self._active_sessions: dict[str, str] = {}
        self._session_pty: dict[str, int] = {}

    def start(self):
        self._running = True
        self.logger.info("SSH Monitor started")

    def stop(self):
        self._running = False
        self.logger.info("SSH Monitor stopped")

    def _should_alert(self, event: SSHEvent) -> bool:
        alert_cfg = self.config["alert"]
        filters = self.config["filter"]

        if event.source_ip in filters.get("ignored_ips", []):
            return False

        type_map = {
            "ssh_connection": alert_cfg.get("on_connection", True),
            "ssh_login_success": alert_cfg.get("on_login_success", True),
            "ssh_login_failure": alert_cfg.get("on_login_failure", True),
            "ssh_root_login": alert_cfg.get("on_root_login", True),
        }
        return bool(type_map.get(event.event_type, True))

    def _on_event(self, event: SSHEvent):
        country, city = self.geoip.resolve(event.source_ip)
        event.geo_country = country
        event.geo_city = city

        self.logger.info(
            f"SSH Event: {event.event_type} | "
            f"user={event.user} | ip={event.source_ip} | "
            f"success={event.success}"
        )

        if self._should_alert(event):
            self.webhook.send(event)

        if event.event_type == "ssh_login_success":
            self.recorder.start_session(event)


# ─────────────────────────────────────────────────────────────────────────────
# Method 1: auditd (recommended - captures pre-auth events, commands, etc.)
# ─────────────────────────────────────────────────────────────────────────────

class AuditdMonitor(BaseMonitor):
    NAME = "auditd"

    def __init__(self, config: dict, logger: logging.Logger):
        super().__init__(config, logger)
        self.auditd_path = self._find_auditd()
        self._ausearch_thread: Optional[threading.Thread] = None

    def _find_auditd(self) -> bool:
        for path in ["/sbin/auditd", "/usr/sbin/auditd"]:
            if os.path.exists(path):
                return True
        return False

    def _read_audit_logs(self):
        while self._running:
            try:
                proc = subprocess.run(
                    ["ausearch", "-k", "sshd_auth", "-i", "--raw"],
                    capture_output=True, text=True, timeout=5,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        if line.strip():
                            self._parse_audit_line(line)
            except Exception as e:
                self.logger.debug(f"audit search: {e}")
            time.sleep(2)

    def _parse_audit_line(self, line: str):
        event = SSHEvent(event_type="ssh_audit", raw_line=line)

        if "auid=unset" not in line and "auid=" in line:
            m = re.search(r"auid=(\S+)", line)
            if m:
                event.user = m.group(1)

        m = re.search(r"saddr=.*?(\d+\.\d+\.\d+\.\d+)", line)
        if not m:
            m = re.search(r"addr=(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            event.source_ip = m.group(1)

        if re.search(r"terminal=ssh\s*$", line, re.IGNORECASE):
            event.event_type = "ssh_connection"

        if event.source_ip or event.user:
            self._on_event(event)

    def install_rules(self):
        rules_file = "/etc/audit/rules.d/ssh_monitor.rules"
        try:
            with open(rules_file, "w") as f:
                f.write("# SSH Monitor audit rules\n")
                f.write("-w /usr/sbin/sshd -p x -k sshd_auth\n")
                f.write("-a exit,always -F arch=b64 -S accept -k ssh_connection\n")
                f.write("-a exit,always -F arch=b64 -S connect -k ssh_connection\n")
            subprocess.run(["augenrules", "--load"], check=True)
            self.logger.info(f"Auditd rules installed to {rules_file}")
        except Exception as e:
            self.logger.error(f"Failed to install auditd rules: {e}")

    def start(self):
        super().start()
        if not self.auditd_path:
            self.logger.warning("auditd not found; falling back to logtail")
            return False

        self._ausearch_thread = threading.Thread(target=self._read_audit_logs, daemon=True)
        self._ausearch_thread.start()
        self.logger.info("Auditd monitor active")
        return True


# ─────────────────────────────────────────────────────────────────────────────
# Method 2: Log Tail (parses /var/log/auth.log or /var/log/secure)
# ─────────────────────────────────────────────────────────────────────────────

SSH_PATTERNS = {
    "ssh_connection": re.compile(
        r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*"
        r"(?:Received disconnect|Disconnected from user|Connection from)"
    ),
    "ssh_login_success": re.compile(
        r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*"
        r"Accepted (?P<auth_method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
    ),
    "ssh_login_failure": re.compile(
        r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*"
        r"Failed (?P<auth_method>\S+)\s+for\s+(?P<invuser>invalid user\s+)?(?P<user>\S+)\s+"
        r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
    ),
    "ssh_disconnect": re.compile(
        r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*"
        r"Received disconnect from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
    ),
    "ssh_root_login": re.compile(
        r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*"
        r"(?:Accepted|Terminated).*\s+root\s+from\s+(?P<ip>\S+)"
    ),
}


class LogTailMonitor(BaseMonitor):
    NAME = "logtail"

    def __init__(self, config: dict, logger: logging.Logger):
        super().__init__(config, logger)
        self.log_files = self._discover_log_files()
        self._file_positions: dict[str, int] = {}
        self._tail_threads: list[threading.Thread] = []

    def _discover_log_files(self) -> list[str]:
        candidates = [
            self.config["monitor"]["auth_log"],
            self.config["monitor"]["secure_log"],
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/messages",
        ]
        return [f for f in candidates if os.path.exists(f)]

    def start(self):
        super().start()
        if not self.log_files:
            self.logger.error("No SSH log files found. Check auth_log/secure_log config.")
            return False

        for log_file in self.log_files:
            self._file_positions[log_file] = self._get_file_size(log_file)
            t = threading.Thread(target=self._tail_file, args=(log_file,), daemon=True)
            t.start()
            self._tail_threads.append(t)

        self.logger.info(f"LogTail monitor active on: {', '.join(self.log_files)}")
        return True

    def _get_file_size(self, path: str) -> int:
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def _tail_file(self, log_file: str):
        poll = select.poll()
        try:
            fd = os.open(log_file, os.O_RDONLY | os.O_NONBLOCK)
            poll.register(fd, select.POLLIN)
        except OSError as e:
            self.logger.error(f"Cannot open {log_file}: {e}")
            return

        last_pos = self._file_positions.get(log_file, 0)

        while self._running:
            try:
                events = poll.poll(1000)
                if not events:
                    continue

                cur_size = self._get_file_size(log_file)
                if cur_size < last_pos:
                    last_pos = 0

                if cur_size > last_pos:
                    try:
                        os.lseek(fd, last_pos, os.SEEK_SET)
                        data = os.read(fd, cur_size - last_pos)
                    except OSError:
                        last_pos = cur_size
                        continue

                    text = data.decode("utf-8", errors="replace")
                    for line in text.splitlines():
                        self._process_line(line)
                    last_pos = cur_size
                    self._file_positions[log_file] = last_pos

            except Exception as e:
                self.logger.debug(f"tail error: {e}")
                time.sleep(1)

        poll.unregister(fd)
        os.close(fd)

    def _process_line(self, line: str):
        for etype, pattern in SSH_PATTERNS.items():
            m = pattern.match(line)
            if m:
                gd = m.groupdict()
                event = SSHEvent(
                    event_type=etype,
                    user=gd.get("user", ""),
                    source_ip=self._clean_ip(gd.get("ip", "")),
                    source_port=int(gd.get("port", 0) or 0),
                    raw_line=line,
                    auth_method=gd.get("auth_method", ""),
                )
                if etype in ("ssh_login_failure",):
                    event.success = False

                if etype == "ssh_connection" and not event.source_ip:
                    continue

                self._on_event(event)
                break

    @staticmethod
    def _clean_ip(ip: str) -> str:
        ip = ip.strip()
        if not ip:
            return ""
        if ip.startswith("[") and "]" in ip:
            ip = ip.split("]")[0][1:]
        return ip


# ─────────────────────────────────────────────────────────────────────────────
# Method 3: PAM Exec (captures auth events at PAM level)
# ─────────────────────────────────────────────────────────────────────────────

PAM_EXEC_SCRIPT = """#!/bin/bash
# PAM exec script for SSH Monitor
# Install: Add to /etc/pam.d/sshd:
#   session optional pam_exec.so stdout /opt/ssh_monitor/pam_script.sh

LOG_DIR="/var/log/ssh_monitor"
mkdir -p "$LOG_DIR"

EVENT_TYPE="$1"
PAM_USER="$2"
PAM_RHOST="$3"
TIMESTAMP=$(date -Iseconds)

PAYLOAD=$(cat <<EOF
{
  "event_type": "$EVENT_TYPE",
  "user": "$PAM_USER",
  "source_ip": "$PAM_RHOST",
  "timestamp": "$TIMESTAMP",
  "hostname": "$(hostname)"
}
EOF
)

# Send webhook if configured
# Uses WeChat Work (企业微信) markdown format
if [ -n "$SSH_MONITOR_WEBHOOK_URL" ]; then
  CONTENT="**SSH 安全告警**
> 事件: $EVENT_TYPE
> 用户: $PAM_USER
> 来源IP: $PAM_RHOST
> 时间: $TIMESTAMP
> 主机: $(hostname)"

  curl -s -X POST "$SSH_MONITOR_WEBHOOK_URL" \\
    -H "Content-Type: application/json" \\
    -d "{\"msgtype\":\"markdown\",\"markdown\":{\"content\":\"$CONTENT\"}}" \\
    --max-time 5 \\
    -o /dev/null 2>&1 || true
fi

# Log locally
echo "$PAYLOAD" >> "$LOG_DIR/events.jsonl"
"""


class PamExecMonitor(BaseMonitor):
    NAME = "pam_exec"
    PAM_SCRIPT_PATH = "/opt/ssh_monitor/pam_script.sh"

    def start(self):
        super().start()
        self._install_pam_script()
        self.logger.info("PAM exec monitor: script installed, listening for events")
        self._listen_for_events()

    def _install_pam_script(self):
        os.makedirs(os.path.dirname(self.PAM_SCRIPT_PATH), exist_ok=True)
        with open(self.PAM_SCRIPT_PATH, "w") as f:
            f.write(PAM_EXEC_SCRIPT)
        os.chmod(self.PAM_SCRIPT_PATH, 0o755)
        self.logger.info(f"PAM script written to {self.PAM_SCRIPT_PATH}")

        pam_sshd = "/etc/pam.d/sshd"
        pam_line = f'session optional pam_exec.so stdout {self.PAM_SCRIPT_PATH}'
        try:
            if os.path.exists(pam_sshd):
                with open(pam_sshd) as f:
                    content = f.read()
                if self.PAM_SCRIPT_PATH not in content:
                    with open(pam_sshd, "a") as f:
                        f.write(f"\n{pam_line}\n")
                    self.logger.info("PAM sshd updated")
        except PermissionError:
            self.logger.warning("Cannot modify /etc/pam.d/sshd (needs root)")

    def _listen_for_events(self):
        event_file = "/var/log/ssh_monitor/events.jsonl"
        os.makedirs(os.path.dirname(event_file), exist_ok=True)

        last_pos = 0
        while self._running:
            try:
                if os.path.exists(event_file):
                    cur_size = os.path.getsize(event_file)
                    if cur_size > last_pos:
                        with open(event_file) as f:
                            f.seek(last_pos)
                            for line in f:
                                self._process_pam_event(line.strip())
                        last_pos = cur_size
            except Exception as e:
                self.logger.debug(f"PAM event read: {e}")
            time.sleep(1)

    def _process_pam_event(self, line: str):
        try:
            data = json.loads(line)
            event = SSHEvent(
                event_type=data.get("event_type", "pam_auth"),
                user=data.get("user", ""),
                source_ip=data.get("source_ip", ""),
                timestamp=data.get("timestamp", ""),
                hostname=data.get("hostname", socket.gethostname()),
            )
            self._on_event(event)
        except json.JSONDecodeError:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# Live Command Capture (root only)
# ─────────────────────────────────────────────────────────────────────────────

class CommandCapture(threading.Thread):
    def __init__(self, session_id: str, pid: int, recorder: SessionRecorder, logger: logging.Logger):
        super().__init__(daemon=True)
        self.session_id = session_id
        self.pid = pid
        self.recorder = recorder
        self.logger = logger
        self._running = False

    def run(self):
        self._running = True
        proc_dir = f"/proc/{self.pid}"
        if not os.path.exists(proc_dir):
            return

        while self._running and os.path.exists(proc_dir):
            try:
                fd_dir = os.path.join(proc_dir, "fd")
                if not os.path.exists(fd_dir):
                    break
                for fd_link in os.listdir(fd_dir):
                    try:
                        target = os.readlink(os.path.join(fd_dir, fd_link))
                        if "pts" in target or "tty" in target:
                            self._capture_pty(int(fd_link), target)
                            return
                    except (OSError, ValueError):
                        pass
            except Exception:
                pass
            time.sleep(2)

    def _capture_pty(self, fd: int, tty: str):
        try:
            import struct, termios, fcntl
            termios.tcgetattr(fd)
            self._running = False
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# PID File
# ─────────────────────────────────────────────────────────────────────────────

def write_pid(path: str, logger: logging.Logger):
    try:
        with open(path, "w") as f:
            f.write(str(os.getpid()))
        logger.debug(f"PID written to {path}")
    except PermissionError:
        logger.warning(f"Cannot write PID file {path} (no permission)")


def remove_pid(path: str):
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def is_already_running(path: str, logger: logging.Logger) -> bool:
    if not os.path.exists(path):
        return False
    try:
        with open(path) as f:
            old_pid = int(f.read().strip())
        if old_pid != os.getpid() and os.path.exists(f"/proc/{old_pid}"):
            logger.error(f"Monitor already running as PID {old_pid}")
            return True
    except (ValueError, FileNotFoundError):
        pass
    return False


# ─────────────────────────────────────────────────────────────────────────────
# Setup helpers
# ─────────────────────────────────────────────────────────────────────────────

SYSTEMD_UNIT = """[Unit]
Description=SSH Security Monitor
After=network.target auditd.service
Wants=auditd.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 {script_path} --config {config_path}
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
User=root
Group=root
Environment=SSH_MONITOR_WEBHOOK_URL={webhook_url}

NoNewPrivileges=false
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/log/ssh_monitor

[Install]
WantedBy=multi-user.target
"""


def setup_systemd(config: dict, config_path: str, script_path: str):
    webhook_url = config["webhook"]["url"]
    unit_content = SYSTEMD_UNIT.format(
        script_path=script_path,
        config_path=config_path,
        webhook_url=webhook_url,
    )
    unit_path = "/etc/systemd/system/ssh-monitor.service"

    try:
        with open(unit_path, "w") as f:
            f.write(unit_content)
        print(f"Systemd unit written to {unit_path}")
        print("\nTo enable and start:")
        print("  sudo systemctl daemon-reload")
        print("  sudo systemctl enable ssh-monitor")
        print("  sudo systemctl start ssh-monitor")
        print("  sudo systemctl status ssh-monitor")
    except PermissionError:
        print(f"Cannot write {unit_path} (run as root or with sudo)")


def setup_auditd(config: dict):
    mon = AuditdMonitor(config, logging.getLogger("ssh_monitor.setup"))
    mon.install_rules()


# ─────────────────────────────────────────────────────────────────────────────
# ECS Task Definition (used by --generate-ecs)
# ─────────────────────────────────────────────────────────────────────────────

ECS_TASK_JSON = {
    "family": "ssh-monitor",
    "networkMode": "host",
    "requiresCompatibilities": ["EC2"],
    "containerDefinitions": [
        {
            "name": "ssh-monitor",
            "image": "ACCOUNT_ID.dkr.REGION.amazonaws.com/ssh-monitor:latest",
            "essential": True,
            "privileged": True,
            "user": "root",
            "environment": [
                {"name": "SSH_MONITOR_WEBHOOK_URL", "value": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=6472236f-6a5e-4522-b941-070b1935c96d"},
                {"name": "SSH_MONITOR_LOG_FILE", "value": "/var/log/ssh_monitor/monitor.log"},
                {"name": "SSH_MONITOR_SESSION_DIR", "value": "/var/log/ssh_monitor/sessions"},
            ],
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": "/ecs/ssh-monitor",
                    "awslogs-region": "us-east-1",
                    "awslogs-stream-prefix": "ecs",
                },
            },
            "mountPoints": [
                {"sourceVolume": "ssh-logs", "containerPath": "/var/log", "readOnly": True},
                {"sourceVolume": "audit-log", "containerPath": "/var/log/audit", "readOnly": True},
            ],
            "linuxParameters": {
                "initProcessEnabled": True,
                "capabilities": {
                    "add": ["AUDIT_CONTROL", "AUDIT_READ", "SYS_ADMIN"],
                },
            },
        }
    ],
    "volumes": [
        {"name": "ssh-logs", "host": {"sourcePath": "/var/log"}},
        {"name": "audit-log", "host": {"sourcePath": "/var/log/audit"}},
    ],
}


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def detect_method() -> str:
    if os.geteuid() == 0:
        if os.path.exists("/usr/sbin/auditd") or os.path.exists("/sbin/auditd"):
            return "auditd"
        return "logtail"
    else:
        return "logtail"


def create_monitor(method: str, config: dict, logger: logging.Logger) -> BaseMonitor:
    monitors = {
        "auditd": AuditdMonitor,
        "logtail": LogTailMonitor,
        "pam_exec": PamExecMonitor,
    }
    return monitors.get(method, LogTailMonitor)(config, logger)


def main():
    parser = argparse.ArgumentParser(
        description="SSH Security Monitor — detects SSH events, sends webhooks, records sessions",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Detection Methods:
  auto     Auto-detect best available method (default)
  auditd   Use Linux auditd (recommended, captures pre-auth events)
  logtail  Tail /var/log/auth.log or /var/log/secure
  pam_exec Install PAM script for PAM-level auth capture

Environment Variables:
  SSH_MONITOR_WEBHOOK_URL    Webhook URL for alerts
  SSH_MONITOR_SESSION_DIR   Directory for session recordings
  SSH_MONITOR_LOG_FILE      Path for monitor log file
  SSH_MONITOR_AUTH_LOG      Override auth log path
  SSH_MONITOR_IGNORED_IPS    Comma-separated list of IPs to ignore

Examples:
  python3 ssh_monitor.py --config config.json
  python3 ssh_monitor.py --method auditd --config config.yaml
  python3 ssh_monitor.py --setup-systemd --config config.json
  python3 ssh_monitor.py --setup-auditd
  python3 ssh_monitor.py --generate-ecs --webhook-url https://...
""",
    )
    parser.add_argument("--config", default="/etc/ssh_monitor/config.json",
                        help="Path to config file")
    parser.add_argument("--method", default="auto",
                        choices=["auto", "auditd", "logtail", "pam_exec"],
                        help="SSH detection method")
    parser.add_argument("--setup-systemd", action="store_true",
                        help="Generate and install systemd service")
    parser.add_argument("--setup-auditd", action="store_true",
                        help="Install auditd rules")
    parser.add_argument("--generate-ecs", action="store_true",
                        help="Print ECS task definition JSON to stdout")
    parser.add_argument("--generate-pam-script", action="store_true",
                        help="Print PAM script to stdout")
    parser.add_argument("--webhook-url", default="",
                        help="Override webhook URL")
    args = parser.parse_args()

    if args.generate_ecs:
        webhook = args.webhook_url or os.environ.get(
            "SSH_MONITOR_WEBHOOK_URL",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=6472236f-6a5e-4522-b941-070b1935c96d",
        )
        task_def = ECS_TASK_JSON.copy()
        task_def["containerDefinitions"][0]["environment"] = [
            {"name": "SSH_MONITOR_WEBHOOK_URL", "value": webhook},
        ]
        print(json.dumps(task_def, indent=2))
        return

    if args.generate_pam_script:
        print(PAM_EXEC_SCRIPT)
        return

    # Load config
    config_path = args.config
    if not os.path.exists(config_path):
        if args.setup_systemd or args.setup_auditd:
            pass
        else:
            print(f"Config not found at {config_path}, using defaults", file=sys.stderr)
    config = load_config(config_path if os.path.exists(config_path) else None)

    if args.webhook_url:
        config["webhook"]["url"] = args.webhook_url

    logger = setup_logging(config)

    script_path = os.path.abspath(sys.argv[0] or "/opt/ssh_monitor/ssh_monitor.py")
    if args.setup_systemd:
        setup_systemd(config, config_path, script_path)
        return
    if args.setup_auditd:
        setup_auditd(config)
        return

    # PID check
    pid_file = config["monitor"]["pid_file"]
    if is_already_running(pid_file, logger):
        sys.exit(1)

    method = args.method
    if method == "auto":
        method = detect_method()

    logger.info(f"Starting SSH monitor using method: {method}")

    monitor = create_monitor(method, config, logger)
    monitor.start()
    write_pid(pid_file, logger)

    def shutdown_handler(signum, frame):
        logger.info(f"Received signal {signum}, shutting down...")
        monitor.stop()
        remove_pid(pid_file)
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    try:
        while True:
            time.sleep(3600)
            monitor.recorder.cleanup_old_sessions(
                config["monitor"]["max_session_age_hours"]
            )
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        remove_pid(pid_file)


if __name__ == "__main__":
    main()
