#!/usr/bin/env python3
"""remote-mcp: MCP remote operations with dynamic per-key permissions.

Python stdlib only. One process serves:
  POST /mcp          Streamable HTTP MCP endpoint (Bearer key per agent)
  GET  /             visual admin panel (admin password login, separate from agent keys)
  GET  /healthz      unauthenticated liveness (ok + version only)

Permission model: key = agent identity. Scopes are re-read from the config
file on every call, so toggling a switch in the panel takes effect on the
next call without rotating the key or restarting the service.
"""
import argparse, base64, hashlib, hmac, json, os, platform, re, secrets
import shutil, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "1.0.0"
SUPPORTED_PROTOCOLS = ["2025-03-26", "2025-06-18", "2025-11-25"]

SCOPES = ["view", "logs", "fs_read", "fs_write", "exec_readonly", "exec",
          "exec_shell", "service_restart", "upload", "download", "sensitive_view"]
SCOPE_LABELS = {
    "view": "查看状态", "logs": "看日志", "fs_read": "读文件",
    "fs_write": "写文件", "exec_readonly": "只读命令", "exec": "执行命令",
    "exec_shell": "Shell模式", "service_restart": "重启服务",
    "upload": "上传", "download": "下载", "sensitive_view": "看敏感配置",
}
# Role ceiling: even if a scope switch is on, a role can never exceed this.
ROLE_CEILING = {
    "root": set(SCOPES),
    "user": set(SCOPES) - {"sensitive_view"},
    "readonly": {"view", "logs", "fs_read", "exec_readonly"},
}
ROLE_LABELS = {"root": "root 管理员", "user": "普通用户", "readonly": "只读观察"}
PRESETS = {
    "full":     {"label": "全权",     "role": "root",
                 "scopes": {s: True for s in SCOPES}},
    "collab":   {"label": "协同开发", "role": "user",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 1,
                            "exec_readonly": 1, "exec": 1, "exec_shell": 0,
                            "service_restart": 0, "upload": 1, "download": 1,
                            "sensitive_view": 0}},
    "readonly": {"label": "只读观察", "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 0,
                            "exec_readonly": 1, "exec": 0, "exec_shell": 0,
                            "service_restart": 0, "upload": 0, "download": 0,
                            "sensitive_view": 0}},
    "viewonly": {"label": "仅查看",   "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 0,
                            "exec_readonly": 0, "exec": 0, "exec_shell": 0,
                            "service_restart": 0, "upload": 0, "download": 0,
                            "sensitive_view": 0}},
}

TOOL_SCOPE = {
    "health": "view", "sys_info": "view", "security_rules": "view",
    "service_status": "view", "proc_list": "view", "net_listen": "view",
    "journal_tail": "logs", "fs_list": "fs_read", "fs_read": "fs_read",
    "exec_readonly": "exec_readonly", "exec": "exec",
    "fs_write": "fs_write", "fs_edit": "fs_write",
    "upload": "upload", "download": "download",
    "service_restart": "service_restart",
}
READONLY_TOOLS = {"health", "sys_info", "security_rules", "service_status",
                  "proc_list", "net_listen", "journal_tail", "fs_list",
                  "fs_read", "exec_readonly"}

# Hard blacklist: blocked for every role, including root. Protects SSH access.
BLACKLIST_PATTERNS = [
    r"systemctl\s+(stop|disable|mask|kill)\s+.*\b(ssh|sshd)\b",
    r"service\s+(ssh|sshd)\s+(stop|restart)",
    r"\bufw\b", r"\biptables\b", r"\bnft\b", r"\bfirewall-cmd\b",
    r"ip\s+(link\s+set|addr\s+(add|del)|route\s+(add|del))",
    r"\b(useradd|usermod|userdel|groupadd|passwd|visudo|chpasswd)\b",
    r"sshd_config", r"\b(reboot|shutdown|poweroff|halt|init\s+0)\b",
    r"\bmkfs\b", r"dd\s+.*of=/dev/",
]
BLACKLIST_RE = [re.compile(p) for p in BLACKLIST_PATTERNS]

# Readonly exec: command -> allowed flag pattern (None = no flags at all).
READONLY_COMMANDS = {
    "hostname": r"^-[a-zA-Z]*$", "whoami": None, "id": r"^-[a-zA-Z]*$",
    "date": r"^\+?[A-Za-z0-9 :%._/-]*$", "uptime": None, "uname": r"^-[a-zA-Z]*$",
    "df": r"^-[a-zA-Z]*$", "free": r"^-[a-zA-Z]*$", "lsblk": r"^-[a-zA-Z]*$",
    "ps": r"^-?[a-zA-Z]+$", "ss": r"^-[a-zA-Z]*$", "mount": None,
    "ls": r"^-[a-zA-Z]*$", "cat": None, "head": r"^-n$|^\d+$",
    "tail": r"^-n$|^\d+$", "wc": r"^-[a-zA-Z]*$", "stat": None, "file": None,
    "grep": r"^-[a-zA-Z]*$", "systemctl": None, "journalctl": None, "ip": None,
}
READONLY_PATH_COMMANDS = {"ls", "cat", "head", "tail", "wc", "stat", "file", "grep", "df"}
SHELL_META_RE = re.compile(r"[;|&`$<>\n\r]|\$\(|&&|\|\|")
SENSITIVE_NAME_RE = re.compile(
    r"(^|/)(\.ssh|shadow|id_rsa|id_ed25519|id_ecdsa)(/|$)|"
    r"\.(pem|key|p12)$|(token|credential|secret|password)", re.I)
REDACT_RE = re.compile(
    r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization|private[_-]?key)"
    r"\s*[:=]\s*)(\S+)")

MAX_OUTPUT = 200_000
MAX_FILE = 10 * 1024 * 1024


def sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def redact(text):
    return REDACT_RE.sub(r"\1***REDACTED***", text)


class Config:
    """Config is re-read from disk on every request: that is what makes
    panel toggles effective on the next call with no restart."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def load(self):
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def save(self, cfg):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)


def default_config(admin_password):
    return {
        "bind": "0.0.0.0", "port": 8798,
        "admin_username": "admin",
        "session_ttl_hours": 12,
        "admin_password_hash": sha256_hex(admin_password),
        "public_base_url": "",
        "allowed_roots": ["/root/catmi", "/home"],
        "service_allowlist": ["remote-mcp"],
        "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
        "use_sudo": True,
        "audit_log": "audit.jsonl",
        "keys": [],
    }


def effective_scopes(key):
    ceiling = ROLE_CEILING.get(key.get("role", "readonly"), set())
    return {s: bool(key.get("scopes", {}).get(s)) and s in ceiling for s in SCOPES}


def public_base_url(cfg, headers):
    """Base URL for client configs. Explicit public_base_url wins; otherwise
    follow how the admin reached the panel: X-Forwarded-Host/Proto (Argo /
    Cloudflare tunnel) first, then the request Host. Domain in -> domain
    config out; IP:port in -> IP:port config out. Nothing hardcoded."""
    explicit = str(cfg.get("public_base_url") or "").strip().rstrip("/")
    if explicit:
        return explicit
    host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").split(",")[0].strip()
    proto = (headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    if proto not in ("http", "https"):
        proto = "https" if host and not re.match(r"^(\d+\.\d+\.\d+\.\d+|localhost|\[)", host) else "http"
    return f"{proto}://{host}" if host else ""


def client_config(cfg, headers, key_name, plain_key=None):
    """Copy-paste mcpServers config for another agent. Existing keys only
    store a hash, so without plain_key the Bearer value is a placeholder."""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(key_name or "key")).strip("-") or "key"
    url = public_base_url(cfg, headers) + "/mcp"
    tok = plain_key or "<你的钥匙>"
    config = {"mcpServers": {f"remote-mcp-{slug}": {
        "url": url, "headers": {"Authorization": "Bearer " + tok}}}}
    curl = ("curl -s " + url + " -H 'Content-Type: application/json' "
            "-H 'Authorization: Bearer " + tok + "' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'")
    return config, curl, url


class ToolError(Exception):
    pass


class Server:
    def __init__(self, config_path):
        self.config = Config(config_path)
        self.sessions = {}          # panel session token -> expiry
        self.rate = {}              # key id -> [timestamps]
        self.rate_lock = threading.Lock()

    # ---------- auth / permission ----------
    def authenticate(self, cfg, auth_header):
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        digest = sha256_hex(auth_header[7:].strip())
        for key in cfg.get("keys", []):
            if hmac.compare_digest(digest, key.get("key_hash", "")):
                if not key.get("enabled", True):
                    return None
                exp = key.get("expires_at")
                if exp and time.time() > exp:
                    return None
                return key
        return None

    def check_rate(self, key):
        limit = int(key.get("rate_per_min", 120))
        now = time.time()
        with self.rate_lock:
            hits = [t for t in self.rate.get(key["id"], []) if now - t < 60]
            if len(hits) >= limit:
                raise ToolError(f"rate limit exceeded ({limit}/min)")
            hits.append(now)
            self.rate[key["id"]] = hits

    def audit(self, cfg, key, tool, params, ok, detail="", exit_code=None, ms=0):
        summary = {}
        for k, v in (params or {}).items():
            if k in ("content", "data_base64"):
                summary[k] = f"<{len(str(v))} chars>"
            else:
                summary[k] = redact(str(v))[:300]
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                 "key": key.get("name") if key else None,
                 "owner": key.get("owner") if key else None,
                 "role": key.get("role") if key else None,
                 "tool": tool, "params": summary, "ok": ok,
                 "detail": redact(str(detail))[:300],
                 "exit_code": exit_code, "ms": ms}
        path = cfg.get("audit_log", "audit.jsonl")
        if not os.path.isabs(path):
            path = os.path.join(os.path.dirname(os.path.abspath(self.config.path)), path)
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return entry

    # ---------- path safety ----------
    def resolve_path(self, cfg, key, path, write=False):
        if not path or not isinstance(path, str):
            raise ToolError("path required")
        real = os.path.realpath(path)
        roots = [os.path.realpath(r) for r in cfg.get("allowed_roots", [])]
        if not any(real == r or real.startswith(r + os.sep) for r in roots):
            raise ToolError(f"path outside allowed roots: {path}")
        if SENSITIVE_NAME_RE.search(real):
            if not effective_scopes(key).get("sensitive_view"):
                raise ToolError("sensitive path denied (needs sensitive_view scope)")
        return real

    def identity_prefix(self, cfg, key):
        """Map role -> real unix user when deployed with use_sudo=true and the
        service itself runs as root: readonly exec then truly runs as mcp-ro."""
        if cfg.get("use_sudo") and hasattr(os, "geteuid") and os.geteuid() == 0:
            user = cfg.get("unix_users", {}).get(key.get("role", "readonly"))
            if user and user != "root":
                return ["sudo", "-n", "-u", user, "--"]
        return []

    def run_argv(self, cfg, key, argv, timeout=30):
        timeout = max(1, min(int(timeout), 120))
        full = self.identity_prefix(cfg, key) + argv
        try:
            p = subprocess.run(full, capture_output=True, text=True,
                               timeout=timeout, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                      "HOME": "/tmp", "LANG": "C.UTF-8"})
        except subprocess.TimeoutExpired:
            raise ToolError(f"command timed out after {timeout}s")
        except FileNotFoundError:
            raise ToolError(f"command not found: {argv[0]}")
        return {"exit_code": p.returncode,
                "stdout": p.stdout[:MAX_OUTPUT], "stderr": p.stderr[:MAX_OUTPUT],
                "truncated": len(p.stdout) > MAX_OUTPUT}

    def check_blacklist(self, text):
        for rx in BLACKLIST_RE:
            if rx.search(text):
                raise ToolError("blocked by hard blacklist (SSH/firewall/network/user management)")

    # ---------- tools ----------
    def call_tool(self, cfg, key, name, args):
        args = args or {}
        scope = TOOL_SCOPE.get(name)
        if scope is None:
            raise ToolError(f"unknown tool: {name}")
        if not effective_scopes(key).get(scope):
            raise ToolError(f"permission denied: scope '{scope}' is off for key '{key.get('name')}'")
        self.check_rate(key)
        fn = getattr(self, "tool_" + name)
        return fn(cfg, key, args)

    def tool_health(self, cfg, key, args):
        return {"ok": True, "version": VERSION, "hostname": platform.node(),
                "role": key.get("role"), "key": key.get("name")}

    def tool_sys_info(self, cfg, key, args):
        info = {"hostname": platform.node(), "system": platform.system(),
                "release": platform.release(), "machine": platform.machine(),
                "python": platform.python_version()}
        try:
            info["loadavg"] = list(os.getloadavg())
        except OSError:
            pass
        try:
            mem = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    k, _, v = line.partition(":")
                    if k in ("MemTotal", "MemAvailable"):
                        mem[k] = v.strip()
            info["memory"] = mem
        except OSError:
            pass
        try:
            du = shutil.disk_usage(cfg.get("allowed_roots", ["/"])[0])
            info["disk"] = {"total": du.total, "used": du.used, "free": du.free}
        except OSError:
            pass
        return info

    def tool_security_rules(self, cfg, key, args):
        return {"key": key.get("name"), "owner": key.get("owner"),
                "role": key.get("role"), "role_label": ROLE_LABELS.get(key.get("role")),
                "unix_user": cfg.get("unix_users", {}).get(key.get("role")),
                "scopes": effective_scopes(key),
                "allowed_roots": cfg.get("allowed_roots"),
                "service_allowlist": cfg.get("service_allowlist"),
                "readonly_commands": sorted(READONLY_COMMANDS)}

    def _unit(self, cfg, args):
        unit = str(args.get("unit", ""))
        if not re.fullmatch(r"[A-Za-z0-9_.@-]+", unit):
            raise ToolError("invalid unit name")
        if unit not in cfg.get("service_allowlist", []):
            raise ToolError(f"unit not in allowlist: {unit}")
        return unit

    def tool_service_status(self, cfg, key, args):
        unit = self._unit(cfg, args)
        if not shutil.which("systemctl"):
            return {"unit": unit, "available": False, "note": "systemctl not present"}
        r = self.run_argv(cfg, key, ["systemctl", "is-active", unit])
        return {"unit": unit, "available": True, "active": r["stdout"].strip(),
                "exit_code": r["exit_code"]}

    def tool_service_restart(self, cfg, key, args):
        unit = self._unit(cfg, args)
        if unit in ("ssh", "sshd"):
            raise ToolError("blocked: ssh service")
        if not shutil.which("systemctl"):
            return {"unit": unit, "restarted": False, "note": "systemctl not present"}
        r = self.run_argv(cfg, key, ["systemctl", "restart", unit], timeout=60)
        return {"unit": unit, "restarted": r["exit_code"] == 0, **r}

    def tool_journal_tail(self, cfg, key, args):
        unit = self._unit(cfg, args)
        lines = max(1, min(int(args.get("lines", 50)), 500))
        if not shutil.which("journalctl"):
            return {"unit": unit, "available": False, "note": "journalctl not present"}
        r = self.run_argv(cfg, key, ["journalctl", "-u", unit, "-n", str(lines),
                                     "--no-pager", "-o", "short-iso"])
        r["stdout"] = redact(r["stdout"])
        return {"unit": unit, "available": True, **r}

    def tool_proc_list(self, cfg, key, args):
        limit = max(1, min(int(args.get("limit", 30)), 200))
        procs = []
        for pid in sorted((p for p in os.listdir("/proc") if p.isdigit()), key=int):
            try:
                with open(f"/proc/{pid}/comm") as f:
                    comm = f.read().strip()
                with open(f"/proc/{pid}/status") as f:
                    uid = next((l.split()[1] for l in f if l.startswith("Uid:")), "?")
                procs.append({"pid": int(pid), "comm": comm, "uid": uid})
            except OSError:
                continue
            if len(procs) >= limit:
                break
        return {"processes": procs, "count": len(procs)}

    def tool_net_listen(self, cfg, key, args):
        if shutil.which("ss"):
            r = self.run_argv(cfg, key, ["ss", "-tln"])
            return {"source": "ss", **r}
        ports = []
        try:
            with open("/proc/net/tcp") as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if parts[3] == "0A":  # LISTEN
                        ports.append(int(parts[1].split(":")[1], 16))
        except OSError:
            pass
        return {"source": "/proc/net/tcp", "listen_ports": sorted(set(ports))}

    def tool_fs_list(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path", cfg["allowed_roots"][0]))
        entries = []
        for name in sorted(os.listdir(path))[:500]:
            full = os.path.join(path, name)
            try:
                st = os.lstat(full)
                entries.append({"name": name, "dir": os.path.isdir(full),
                                "size": st.st_size, "symlink": os.path.islink(full)})
            except OSError:
                entries.append({"name": name})
        return {"path": path, "entries": entries}

    def tool_fs_read(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"))
        offset = max(0, int(args.get("offset", 0)))
        length = max(1, min(int(args.get("length", 65536)), MAX_OUTPUT))
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(length)
        text = data.decode("utf-8", "replace")
        if not effective_scopes(key).get("sensitive_view"):
            text = redact(text)
        return {"path": path, "offset": offset, "bytes": len(data), "content": text}

    def tool_fs_write(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        content = args.get("content", "")
        if not isinstance(content, str) or len(content) > MAX_FILE:
            raise ToolError("content too large or not text")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp-" + secrets.token_hex(4)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp, path)  # atomic
        digest = sha256_hex(content)
        expected = args.get("sha256")
        if expected and expected != digest:
            raise ToolError("sha256 mismatch after write")
        return {"path": path, "bytes": len(content.encode()), "sha256": digest}

    def tool_fs_edit(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        old, new = args.get("old", ""), args.get("new", "")
        if not old:
            raise ToolError("old text required")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        count = text.count(old)
        if count != 1:
            raise ToolError(f"old text occurs {count} times, need exactly 1")
        return self.tool_fs_write(cfg, key, {"path": path, "content": text.replace(old, new)})

    def tool_upload(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        try:
            data = base64.b64decode(args.get("data_base64", ""), validate=True)
        except Exception:
            raise ToolError("invalid base64")
        if len(data) > MAX_FILE:
            raise ToolError("file too large")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp-" + secrets.token_hex(4)
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        return {"path": path, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}

    def tool_download(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"))
        if os.path.getsize(path) > MAX_FILE:
            raise ToolError("file too large")
        with open(path, "rb") as f:
            data = f.read()
        return {"path": path, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "data_base64": base64.b64encode(data).decode()}

    # ----- exec: readonly (true readonly) and write modes -----
    def validate_readonly_argv(self, cfg, key, argv):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ToolError("argv must be a non-empty string array (no shell)")
        for a in argv:
            if SHELL_META_RE.search(a):
                raise ToolError(f"shell metacharacter rejected in readonly mode: {a!r}")
        cmd = os.path.basename(argv[0])
        if cmd not in READONLY_COMMANDS:
            raise ToolError(f"command not in readonly whitelist: {cmd}")
        flag_re = READONLY_COMMANDS[cmd]
        rest = argv[1:]
        if cmd == "systemctl":
            if not rest or rest[0] not in ("status", "is-active", "is-enabled",
                                           "show", "list-units", "cat"):
                raise ToolError("systemctl readonly: only status/is-active/is-enabled/show/list-units/cat")
            for a in rest[1:]:
                if a.startswith("-") and a not in ("--no-pager", "-l"):
                    raise ToolError(f"flag not allowed: {a}")
            return [cmd] + rest
        if cmd == "journalctl":
            for a in rest:
                if a.startswith("--vacuum") or a in ("--rotate", "--flush", "--sync"):
                    raise ToolError(f"flag not allowed: {a}")
                if a.startswith("-") and not re.fullmatch(
                        r"-(u|n|o|p|f|r|b|k|x|e|l|q|no-pager|-no-pager)", a) \
                        and not re.fullmatch(r"--(no-pager|unit|lines|output|priority|since|until|boot|dmesg|reverse|follow)(=.*)?", a):
                    raise ToolError(f"flag not allowed: {a}")
            return [cmd] + rest
        if cmd == "ip":
            if not rest or rest[0] not in ("addr", "address", "route", "link", "neigh"):
                raise ToolError("ip readonly: only addr/route/link/neigh")
            if any(a in ("set", "add", "del", "delete", "flush") for a in rest):
                raise ToolError("ip readonly: mutating subcommand rejected")
            return [cmd] + rest
        if cmd == "grep" and any(a in ("-r", "-R", "--recursive") for a in rest):
            raise ToolError("grep -r not allowed in readonly mode (path scope)")
        for a in rest:
            if a.startswith("-") and a != "-":
                if flag_re is None or not re.fullmatch(flag_re, a):
                    raise ToolError(f"flag not allowed for {cmd}: {a}")
        if cmd in READONLY_PATH_COMMANDS:
            paths = [a for a in rest if not a.startswith("-")]
            if cmd == "grep":
                paths = paths[1:]  # first positional is the pattern
            if cmd in ("head", "tail"):
                paths = [p for p in paths if not p.isdigit()]
            for p in paths:
                self.resolve_path(cfg, key, p)
        return [cmd] + rest

    def tool_exec_readonly(self, cfg, key, args):
        argv = self.validate_readonly_argv(cfg, key, args.get("argv"))
        self.check_blacklist(" ".join(argv))
        r = self.run_argv(cfg, key, argv, timeout=args.get("timeout", 30))
        if not effective_scopes(key).get("sensitive_view"):
            r["stdout"] = redact(r["stdout"])
        return {"argv": argv, **r}

    def tool_exec(self, cfg, key, args):
        if args.get("shell"):
            if not effective_scopes(key).get("exec_shell"):
                raise ToolError("permission denied: scope 'exec_shell' is off")
            command = str(args["shell"])
            self.check_blacklist(command)
            return {"shell": True, **self.run_argv(
                cfg, key, ["bash", "-lc", command], timeout=args.get("timeout", 60))}
        argv = args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ToolError("argv must be a non-empty string array, or use shell mode")
        self.check_blacklist(" ".join(argv))
        return {"argv": argv, **self.run_argv(cfg, key, argv,
                                              timeout=args.get("timeout", 60))}


TOOL_DEFS = [
    ("health", "服务健康与当前钥匙身份", {}),
    ("sys_info", "系统信息：负载/内存/磁盘", {}),
    ("security_rules", "当前钥匙的权限边界（动手前自查）", {}),
    ("service_status", "白名单服务状态", {"unit": "string"}),
    ("journal_tail", "白名单服务日志尾巴（脱敏）", {"unit": "string", "lines": "integer"}),
    ("proc_list", "进程列表", {"limit": "integer"}),
    ("net_listen", "监听端口", {}),
    ("fs_list", "列目录（路径白名单内）", {"path": "string"}),
    ("fs_read", "读文件（分页、默认脱敏）", {"path": "string", "offset": "integer", "length": "integer"}),
    ("exec_readonly", "只读命令：argv 数组、命令+参数双白名单、无 shell",
     {"argv": "array", "timeout": "integer"}),
    ("exec", "执行命令：argv 默认，shell 需单独开关",
     {"argv": "array", "shell": "string", "timeout": "integer"}),
    ("fs_write", "原子写文件，可带 sha256 校验", {"path": "string", "content": "string", "sha256": "string"}),
    ("fs_edit", "精确文本替换（old 须恰好出现一次）", {"path": "string", "old": "string", "new": "string"}),
    ("upload", "上传文件 base64，原子落盘", {"path": "string", "data_base64": "string"}),
    ("download", "下载文件 base64 + sha256", {"path": "string"}),
    ("service_restart", "重启白名单服务", {"unit": "string"}),
]


def tool_list_for(key):
    scopes = effective_scopes(key)
    out = []
    for name, desc, props in TOOL_DEFS:
        if not scopes.get(TOOL_SCOPE[name]):
            continue
        schema = {"type": "object",
                  "properties": {k: {"type": v} for k, v in props.items()}}
        out.append({"name": name, "description": desc, "inputSchema": schema,
                    "annotations": {"readOnlyHint": name in READONLY_TOOLS,
                                    "destructiveHint": name in ("exec", "fs_write",
                                                                "fs_edit", "service_restart"),
                                    "openWorldHint": False}})
    return out


# PCC dynamic-login assets (from 柒柒's mascot-plugin v1.2 + PCC HD asset
# package, shared via cos mi connection 2026-12-29). HD originals live as
# external files in assets/ next to the install dir (poster 1200x1792, video
# 1080x1440) and are served as-is under /panel/assets/ -- never recompress:
# a downscaled 540x720 video stretched fullscreen is visibly blurry while
# the small circular avatar stays sharp. install.sh syncs assets/ on
# install/update without touching config/keys/audit.
PANEL_ASSET_NAMES = {"whale.jpg", "whale.mp4", "dragon.jpg", "dragon.mp4"}


def panel_asset_path(cfg, config_path, name):
    """Locate a panel asset: config assets_dir first, then <install>/assets
    (config dir and program dir layouts), so dev tree and deployed tree both
    work with no config change."""
    if name not in PANEL_ASSET_NAMES:
        return None
    prog_dir = os.path.dirname(os.path.abspath(__file__))
    cfg_dir = os.path.dirname(os.path.abspath(config_path))
    candidates = []
    if cfg.get("assets_dir"):
        d = cfg["assets_dir"]
        candidates.append(d if os.path.isabs(d) else os.path.join(cfg_dir, d))
    candidates += [os.path.join(cfg_dir, "assets"),
                   os.path.join(prog_dir, "..", "assets"),
                   os.path.join(prog_dir, "assets")]
    for d in candidates:
        path = os.path.normpath(os.path.join(d, name))
        if os.path.isfile(path):
            return path
    return None


PANEL_HTML = r"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>remote-mcp 权限面板</title><style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;color:#eaf2ff;min-height:100vh;
background:linear-gradient(135deg,#0b1e3a 0%,#123a6d 45%,#0e5a7a 100%)}
.ambient{position:fixed;inset:0;overflow:hidden;pointer-events:none}
.blob{position:absolute;border-radius:50%;filter:blur(70px);opacity:.55}
.b1{width:520px;height:520px;background:#2f7fe0;top:-180px;left:-120px}
.b2{width:460px;height:460px;background:#19b8c9;bottom:-200px;right:-100px}
.b3{width:300px;height:300px;background:#7a5af8;top:40%;left:55%;opacity:.35}
.grid{position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.05) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(ellipse at 50% 40%,#000 30%,transparent 75%)}
header{position:relative;z-index:2;padding:14px 22px;display:flex;justify-content:space-between;align-items:center;
background:rgba(10,25,50,.45);backdrop-filter:blur(14px);border-bottom:1px solid rgba(255,255,255,.14)}
main{position:relative;z-index:2;padding:20px;max-width:1240px;margin:auto}
.card{background:rgba(255,255,255,.09);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,.18);
border-radius:18px;padding:18px;margin:14px 0;box-shadow:0 18px 44px rgba(2,10,30,.35)}
h2{margin:4px 0 12px;font-size:17px}table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{border-bottom:1px solid rgba(255,255,255,.13);padding:8px 6px;text-align:left;vertical-align:top}
button{background:linear-gradient(135deg,#2f9eef,#1b6fd1);color:#fff;border:0;border-radius:10px;
padding:8px 14px;cursor:pointer;font-size:13.5px;box-shadow:0 6px 16px rgba(27,111,209,.4)}
button:hover{filter:brightness(1.12)}button.ghost{background:rgba(255,255,255,.14);box-shadow:none}
button.danger{background:linear-gradient(135deg,#e05252,#c22e2e)}
input,select{background:rgba(6,18,38,.55);color:#eaf2ff;border:1px solid rgba(255,255,255,.25);
border-radius:10px;padding:9px 11px;font-size:14px}input:focus,select:focus{outline:2px solid #4db2ff;border-color:transparent}
.sw{position:relative;display:inline-block;width:40px;height:22px}.sw input{opacity:0;width:0;height:0}
.sl{position:absolute;inset:0;background:rgba(255,255,255,.22);border-radius:22px;transition:.2s;cursor:pointer}
.sl:before{content:"";position:absolute;width:16px;height:16px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s}
.sw input:checked+.sl{background:#2fbf71}.sw input:checked+.sl:before{transform:translateX(18px)}
.sw input:disabled+.sl{opacity:.3;cursor:not-allowed}
#toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:#1d9e5f;color:#fff;
padding:11px 20px;border-radius:12px;display:none;z-index:30;box-shadow:0 12px 30px rgba(0,0,0,.4);max-width:92vw;text-align:center}
.mut{color:#b9cbe8;font-size:13px}.bad{color:#ff9c9c}.ok{color:#7ce8a8}
pre{white-space:pre-wrap;word-break:break-all;font-size:12.5px;background:rgba(4,14,30,.6);
border:1px solid rgba(255,255,255,.16);border-radius:12px;padding:12px;overflow:auto}
.cfg{display:none;margin-top:10px}.cfg.open{display:block}
.rowbtns{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}.rowbtns button{padding:6px 10px;font-size:12.5px}
/* login scene */
#login{display:none;position:relative;z-index:2;min-height:calc(100vh - 57px);align-items:center;justify-content:flex-start;gap:40px;padding:24px 5vw}
.hero{max-width:330px;text-align:left;text-shadow:0 2px 18px rgba(2,10,30,.75)}
.whale-wrap{position:relative;width:196px;height:196px;margin-bottom:22px}
.whale-halo{position:absolute;inset:-26px;border-radius:50%;background:radial-gradient(circle,rgba(77,178,255,.5),transparent 66%);filter:blur(14px);animation:halo 6.4s ease-in-out infinite}
.whale{position:relative;width:196px;height:196px;object-fit:cover;border-radius:50%;
border:4px solid rgba(255,255,255,.75);box-shadow:0 22px 48px rgba(2,10,30,.5);animation:float 6s ease-in-out infinite alternate;transition:transform .35s}
.whale.shy{transform:scale(.96) rotate(-2deg)}
@keyframes float{from{transform:translateY(3px)}to{transform:translateY(-8px)}}
@keyframes halo{0%,100%{opacity:.65}50%{opacity:1}}
.hero h1{font-size:27px;margin:0 0 8px}.hero p{color:#c4d7f2;line-height:1.7;margin:0}
.login-card{width:392px;max-width:94vw;background:rgba(255,255,255,.11);backdrop-filter:blur(20px);
border:1px solid rgba(255,255,255,.24);border-radius:22px;padding:26px;box-shadow:0 26px 60px rgba(2,10,30,.45)}
.login-card h2{font-size:19px}.login-card label{display:block;margin:14px 0 6px;font-size:13px;color:#c4d7f2}
.login-card input{width:100%;padding:11px 12px}
.pw-wrap{position:relative}.pw-wrap button{position:absolute;right:6px;top:50%;transform:translateY(-50%);
background:transparent;box-shadow:none;padding:5px 8px;font-size:12px;color:#b9cbe8}
#login-btn{width:100%;padding:12px;font-size:15px;margin-top:18px}
#login-err{display:none;background:rgba(224,82,82,.18);border:1px solid rgba(255,140,140,.5);
color:#ffc4c4;border-radius:12px;padding:10px 12px;font-size:13px;margin-top:14px}
#mascot-say{margin-top:14px;font-size:13px;color:#9fd0ff;min-height:20px;text-align:center}
.remember{display:flex;align-items:center;gap:7px;font-size:12.5px;color:#b9cbe8;margin-top:12px}
.remember input{width:auto}
@media(max-width:860px){#login{flex-direction:column;gap:18px;padding-top:28px}.hero{text-align:center}
.whale-wrap{margin:0 auto 14px;width:132px;height:132px}.whale{width:132px;height:132px}.hero h1{font-size:22px}}
@media(prefers-reduced-motion:reduce){.whale,.whale-halo{animation:none}}
.tablewrap{overflow-x:auto}
</style></head><body>
<header><b>🐋 remote-mcp 权限面板</b><span><span class="mut" id="ver"></span> <button id="logout" class="ghost" style="display:none" onclick="logout()">退出登录</button></span></header>

<div id="login">
  <div class="hero">
    <div class="whale-wrap"><div class="whale-halo"></div><img class="whale mbg-avatar" id="whale" src="/panel/assets/whale.jpg?v=100" alt="看板娘"></div>
    <button type="button" class="ghost" onclick="switchChar()">换个角色</button>
    <h1>remote-mcp 权限面板</h1>
    <p>给小白和柒柒的远程工具钥匙串。<br>每把钥匙一个 Agent，权限随时开关、立即生效。</p>
  </div>
  <form class="login-card" id="login-form">
    <h2>管理员登录</h2>
    <div class="mut">面板账号与 Agent 钥匙分开：Agent 只能拿钥匙调 MCP，进不了面板。</div>
    <label for="username">账号</label>
    <input id="username" autocomplete="username" placeholder="管理员账号">
    <label for="pw">密码</label>
    <div class="pw-wrap"><input type="password" id="pw" autocomplete="current-password" placeholder="管理员密码">
    <button type="button" id="show-pw">显示</button></div>
    <label class="remember"><input type="checkbox" id="remember"> 记住账号（只存在本机浏览器）</label>
    <div id="login-err"></div>
    <button id="login-btn" type="submit">登录</button>
    <div id="mascot-say">小鲸鱼在门口等你 🐋</div>
  </form>
</div>

<main id="app" style="display:none">
<div class="card"><b>总览</b><div id="overview" class="mut" style="margin-top:6px"></div>
<p class="mut">开关改完立即生效：对方下一次调用就按新权限走，不用换钥匙、不用重启。关掉「执行命令」，对方还能查看等只读功能。</p>
<p class="mut">给其他 Agent 接入：点每把钥匙下面的「复制接入配置」，把这段 JSON 直接丢给 Agent（或填进它的 MCP 设置）就能连。配置里的地址跟随你进入面板的方式：用域名进就是域名版，用 IP+端口进就是 IP 版。</p></div>
<div class="card"><h2>新建钥匙</h2>
<input id="kname" placeholder="钥匙名 如 qiqi"> <input id="kowner" placeholder="持有人 如 柒柒">
<select id="kpreset"></select> <button onclick="createKey()">创建并显示钥匙（只显示一次）</button>
<div id="newkey"></div></div>
<div class="card"><h2>钥匙与权限开关</h2><div id="keys" class="tablewrap"></div></div>
<div class="card"><h2>最近审计</h2><div id="audit" class="tablewrap"></div></div>
</main><div id="toast"></div>
<script>
/* MascotBG - reusable interactive mascot background plugin
   Usage:
   MascotBG.init({
     characters: [{poster:'a.jpg', video:'a.mp4', lines:['你好呀']}, ...],
     bubble: true, hearts: true, parallax: true
   });
   API: MascotBG.switchTo(i) / MascotBG.next() / MascotBG.say(text) / MascotBG.destroy()
*/
(function(){
"use strict";
let root,layer,bgImg,bgVideo,bgAmbient,bubble,heartLayer,cfg,idx=0,raf,sayTimer;
const css=`
.mbg{position:fixed;inset:0;overflow:hidden;background:#0b1026;z-index:0}
/* parallax moves this overscanned layer, never .mbg itself: translating the
   fixed root exposed page background at the edges (mouse-move gaps).
   18px overscan > max parallax shift (7px/5px), so no edge can show. */
.mbg-layer{position:absolute;inset:-18px;will-change:transform}
.mbg-ambient{position:absolute;inset:-4%;width:108%;height:108%;object-fit:cover;object-position:center 20%;filter:blur(42px) brightness(.5) saturate(1.15);display:none}
.mbg-shade{position:absolute;inset:0;pointer-events:none;background:linear-gradient(90deg,rgba(4,10,26,.78) 0%,rgba(4,10,26,.45) 34%,transparent 62%),linear-gradient(0deg,rgba(4,10,26,.55),transparent 38%)}
.mbg-media{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;object-position:center 12%;transform-origin:center 18%;will-change:transform,opacity}
/* wide screens: portrait media at native 3:4 ratio anchored right, so the
   1080x1440 source is never upscaled across the whole desktop (that was
   the blur); the rest is same-image blurred ambience + shade. */
@media (min-width:861px) and (min-aspect-ratio:1/1){
.mbg-ambient{display:block}
.mbg-video{display:none}
.mbg-img{animation:none;filter:contrast(1.03) saturate(1.05)}
.mbg-media{left:auto;right:0;width:min(75vh,60vw);height:100%;object-position:center 8%;
-webkit-mask-image:linear-gradient(90deg,transparent,#000 14%);mask-image:linear-gradient(90deg,transparent,#000 14%)}
}
.mbg-img{animation:mbg-breathe 9s ease-in-out infinite}
.mbg-video{opacity:0;transition:opacity .8s}
.mbg-video.on{opacity:1}
@keyframes mbg-breathe{0%,100%{transform:scale(1.01)}50%{transform:scale(1.045) translateY(.4%)}}
.mbg.bounce .mbg-media{animation:mbg-bounce .55s cubic-bezier(.28,2.2,.45,1)}
@keyframes mbg-bounce{0%{transform:scale(1)}35%{transform:scale(1.05,.94)}65%{transform:scale(.98,1.03)}100%{transform:scale(1)}}
.mbg-spark{position:absolute;inset:0;pointer-events:none}
.mbg-bubble{position:absolute;left:50%;top:16%;transform:translate(-50%,8px) scale(.92);max-width:78vw;padding:10px 16px;border-radius:18px;background:rgba(255,255,255,.88);color:#334;font-size:15px;opacity:0;transition:.28s;pointer-events:none;box-shadow:0 8px 28px rgba(0,0,0,.18);text-align:center}
.mbg-bubble.show{opacity:1;transform:translate(-50%,0) scale(1)}
.mbg-avatar{border-radius:50%;object-fit:cover;object-position:center 8%}
.mbg-heart{position:absolute;font-size:22px;pointer-events:none;animation:mbg-float 1.15s ease-out forwards}
@keyframes mbg-float{to{transform:translate(var(--dx),-130px) rotate(var(--rot)) scale(1.25);opacity:0}}
@media (prefers-reduced-motion:reduce){.mbg-img{animation:none}}
`;
function el(tag,cls){const e=document.createElement(tag);e.className=cls;return e}
function say(text){
  if(!bubble)return;
  bubble.textContent=text;bubble.classList.add('show');
  clearTimeout(sayTimer);sayTimer=setTimeout(()=>bubble.classList.remove('show'),2600);
}
function hearts(x,y){
  if(cfg.hearts===false)return;
  const glyphs=['\u2764','\u2728','\u2605'];
  for(let i=0;i<9;i++){
    const h=el('span','mbg-heart');h.textContent=glyphs[i%3];
    h.style.left=(x-10)+'px';h.style.top=(y-10)+'px';
    h.style.setProperty('--dx',(Math.random()*130-65)+'px');
    h.style.setProperty('--rot',(Math.random()*70-35)+'deg');
    h.style.color=['#ff7aa2','#ffb3c8','#ffd166'][i%3];
    heartLayer.appendChild(h);setTimeout(()=>h.remove(),1200);
  }
}
function load(i){
  idx=(i+cfg.characters.length)%cfg.characters.length;
  const ch=cfg.characters[idx];
  const fy=(ch.focusY!=null?ch.focusY:12)+'%';
  bgImg.style.objectPosition='center '+fy;
  document.querySelectorAll('.mbg-avatar').forEach(a=>{a.src=ch.poster||'';a.style.objectPosition='center '+((ch.avatarFocusY!=null?ch.avatarFocusY:8))+'%'});
  bgVideo.style.objectPosition='center '+fy;
  bgImg.src=ch.poster||'';if(bgAmbient)bgAmbient.src=ch.poster||'';
  bgVideo.classList.remove('on');
  const wide=matchMedia('(min-width:861px) and (min-aspect-ratio:1/1)').matches;
  if(ch.video&&!wide){bgVideo.src=ch.video;bgVideo.load();
    bgVideo.oncanplay=()=>{bgVideo.play().catch(()=>{});bgVideo.classList.add('on')};
  }else{bgVideo.removeAttribute('src');bgVideo.load()}
  try{localStorage.setItem('mbg-char',idx)}catch(e){}
}
function sparkles(){
  const c=el('canvas','mbg-spark');(layer||root).appendChild(c);
  const x=c.getContext('2d');let W,H;
  const rs=()=>{W=c.width=innerWidth;H=c.height=innerHeight};rs();addEventListener('resize',rs);
  const ps=Array.from({length:60},()=>({x:Math.random(),y:Math.random(),r:Math.random()*1.8+.6,s:Math.random()*.0005+.00015,p:Math.random()*6.28}));
  (function loop(t){x.clearRect(0,0,W,H);ps.forEach(p=>{p.y-=p.s;if(p.y<0)p.y=1;
    x.beginPath();x.arc(p.x*W,p.y*H,p.r,0,6.28);
    x.fillStyle='rgba(255,255,255,'+(.3+.3*Math.sin(t/700+p.p))+')';x.fill()});
    raf=requestAnimationFrame(loop)})(0);
}
window.MascotBG={
  init(options){
    cfg=options||{};if(!cfg.characters||!cfg.characters.length)throw new Error('MascotBG: characters required');
    const st=document.createElement('style');st.textContent=css;document.head.appendChild(st);
    root=el('div','mbg');root.id='mascot-bg';
    layer=el('div','mbg-layer');root.appendChild(layer);
    bgAmbient=el('img','mbg-ambient');bgAmbient.alt='';
    bgImg=el('img','mbg-media mbg-img');bgImg.alt='';
    bgVideo=el('video','mbg-media mbg-video');
    Object.assign(bgVideo,{muted:true,loop:true,playsInline:true,preload:'auto'});
    bubble=el('div','mbg-bubble');heartLayer=el('div','');heartLayer.style.cssText='position:absolute;inset:0;pointer-events:none';
    layer.append(bgAmbient,bgImg,bgVideo,el('div','mbg-shade'),heartLayer,bubble);
    document.body.prepend(root);
    if(cfg.sparkles!==false)sparkles();
    let start=0;try{start=+localStorage.getItem('mbg-char')||0}catch(e){}
    load(cfg.startIndex!=null?cfg.startIndex:start);
    root.addEventListener('pointerdown',e=>{
      root.classList.remove('bounce');void root.offsetWidth;root.classList.add('bounce');
      hearts(e.clientX+18,e.clientY+18);
      const lines=cfg.characters[idx].lines||cfg.lines||[];
      if(lines.length)say(lines[Math.floor(Math.random()*lines.length)]);
      if(cfg.onTap)cfg.onTap(idx,e);
    });
    if(cfg.parallax!==false){
      addEventListener('pointermove',e=>{
        const dx=Math.max(-7,Math.min(7,(e.clientX/innerWidth-.5)*14));
        const dy=Math.max(-5,Math.min(5,(e.clientY/innerHeight-.5)*10));
        layer.style.transform=`translate(${-dx}px,${-dy}px)`;
      });
    }
    // password fields: mascot "looks away"
    document.addEventListener('focusin',e=>{
      if(e.target&&e.target.type==='password')say(cfg.passwordLine||'我不看我不看，你输吧');
    });
    return this;
  },
  next(){load(idx+1);return idx},
  switchTo(i){load(i);return idx},
  say,
  destroy(){cancelAnimationFrame(raf);if(root)root.remove()}
};
})();

</script>
<script>
let S=null;
MascotBG.init({characters:[
 {poster:'/panel/assets/whale.jpg?v=100',video:'/panel/assets/whale.mp4?v=100',focusY:12,avatarFocusY:8,lines:['欢迎回来呀 🐋','戳我干嘛','钥匙串我帮你看好了','今天也要顺顺利利']},
 {poster:'/panel/assets/dragon.jpg?v=100',video:'/panel/assets/dragon.mp4?v=100',focusY:12,avatarFocusY:8,lines:['欢迎回来','白龙值班中','权限开关交给我盯着','戳一下有爱心哦']}],
 passwordLine:'输密码啦，我转过去不偷看 🙈'});
function switchChar(){MascotBG.next();toast('换好啦，这个角色会记住')}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function toast(m){let t=document.getElementById('toast');t.textContent=m;t.style.display='block';
setTimeout(()=>t.style.display='none',3000)}
async function copyText(txt,label){try{await navigator.clipboard.writeText(txt)}
catch(e){let ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);
ta.select();document.execCommand('copy');ta.remove()}toast((label||'内容')+'已复制，粘贴给 Agent 就能用')}
async function api(p,m,b){let r=await fetch(p,{method:m||'GET',headers:{'Content-Type':'application/json'},
body:b?JSON.stringify(b):undefined});let d=await r.json().catch(()=>({}));
if(r.status===401&&p!=='/panel/api/login'&&p!=='/panel/api/logout'){show(false);throw new Error('未登录')}return d}
function show(logged){document.getElementById('login').style.display=logged?'none':'flex';
document.getElementById('app').style.display=logged?'block':'none';
document.getElementById('logout').style.display=logged?'inline-block':'none';
let mb=document.getElementById('mascot-bg');if(mb)mb.style.display=logged?'none':'block';
if(!logged)document.getElementById('ver').textContent=''}
async function logout(){try{await api('/panel/api/logout','POST',{})}catch(e){}
document.getElementById('pw').value='';show(false);toast('已退出登录')}
const say=document.getElementById('mascot-say'),whale=document.getElementById('whale');
document.getElementById('username').addEventListener('focus',()=>say.textContent='欢迎回来，先告诉我你是谁 🐋');
document.getElementById('pw').addEventListener('focus',()=>{say.textContent='输密码啦，我转过去不偷看 🙈';whale.classList.add('shy')});
document.getElementById('pw').addEventListener('blur',()=>whale.classList.remove('shy'));
document.getElementById('show-pw').onclick=function(){let p=document.getElementById('pw');
p.type=p.type==='password'?'text':'password';this.textContent=p.type==='password'?'显示':'隐藏'};
try{let saved=localStorage.getItem('rmcp-remember-user');
if(saved){document.getElementById('username').value=saved;document.getElementById('remember').checked=true}}catch(e){}
document.getElementById('login-form').addEventListener('submit',async e=>{e.preventDefault();
let err=document.getElementById('login-err');err.style.display='none';
let u=document.getElementById('username').value.trim();
let d=await api('/panel/api/login','POST',{username:u,password:document.getElementById('pw').value});
if(d.ok){try{if(document.getElementById('remember').checked)localStorage.setItem('rmcp-remember-user',u);
else localStorage.removeItem('rmcp-remember-user')}catch(e){}
MascotBG.say('登录成功，欢迎回来 ❤');toast('登录成功，欢迎回来 🐋');load()}
else{err.textContent='账号或密码不对，再检查一下';err.style.display='block';
say.textContent='唔…对不上，再试一次？';MascotBG.say('唔…对不上，再试一次？')}});
async function load(){S=await api('/panel/api/state');show(true);
document.getElementById('ver').textContent='v'+S.version+' · 管理员 '+S.admin_username;
document.getElementById('overview').textContent=
`钥匙 ${S.keys.length} 把（启用 ${S.keys.filter(k=>k.enabled).length}）· 接入地址 ${S.mcp_url} · 允许目录 ${(S.allowed_roots||[]).join(', ')} · 服务白名单 ${(S.service_allowlist||[]).join(', ')}`;
let sel=document.getElementById('kpreset');sel.innerHTML='';
for(let k in S.presets){let o=document.createElement('option');o.value=k;
o.textContent=S.presets[k].label+'（'+S.role_labels[S.presets[k].role]+'）';sel.appendChild(o)}
renderKeys();renderAudit()}
function cfgBlock(id,cfg,curl,note){return '<div class="cfg" id="cfg-'+id+'">'+
(note?'<div class="mut">'+esc(note)+'</div>':'')+
'<pre>'+esc(JSON.stringify(cfg,null,2))+'</pre>'+
'<div class="rowbtns"><button onclick="copyCfg(\''+id+'\')">复制接入配置</button>'+
'<button class="ghost" onclick="copyCurl(\''+id+'\')">复制 curl 示例</button></div>'+
'<pre>'+esc(curl)+'</pre></div>'}
let CFG={};
function renderKeys(){CFG={};let h='<table><tr><th>钥匙</th><th>角色</th>';
for(let s of S.scopes)h+='<th>'+S.scope_labels[s]+'</th>';
h+='<th>操作</th></tr>';
for(let k of S.keys){CFG[k.id]={cfg:k.client_config,curl:k.curl_example};
h+='<tr><td><b>'+esc(k.name)+'</b><br><span class="mut">'+esc(k.owner)+
(k.enabled?'':' · <span class="bad">已停用</span>')+'</span></td><td>'+
S.role_labels[k.role]+'<br><span class="mut">unix: '+esc(k.unix_user)+'</span></td>';
for(let s of S.scopes){let dis=S.ceilings[k.role].includes(s)?'':'disabled';
h+='<td><label class="sw"><input type="checkbox" '+dis+' '+(k.scopes[s]?'checked':'')+
' onchange="toggle(\''+k.id+'\',\''+s+'\',this.checked)"><span class="sl"></span></label></td>'}
h+='<td><select onchange="preset(\''+k.id+'\',this.value)"><option value="">套预设…</option>';
for(let p in S.presets)h+='<option value="'+p+'">'+S.presets[p].label+'</option>';
h+='</select><div class="rowbtns">'+
'<button onclick="toggleCfg(\''+k.id+'\')">接入配置</button>'+
'<button class="ghost" onclick="copyCfg(\''+k.id+'\')">复制接入配置</button>'+
'<button class="ghost" onclick="rotateKey(\''+k.id+'\',\''+esc(k.name)+'\')">轮换钥匙</button>'+
'<button class="ghost" onclick="enable(\''+k.id+'\','+(!k.enabled)+')">'+
(k.enabled?'停用':'启用')+'</button></div>'+
cfgBlock(k.id,k.client_config,k.curl_example,
'已有钥匙只存哈希、明文找不回，配置里是 <你的钥匙> 占位：把持有人手里的真实钥匙填进去；忘了就点「轮换钥匙」生成新的（旧的立即失效）。')+
'</td></tr>'}
document.getElementById('keys').innerHTML=h+'</table>'}
function toggleCfg(id){document.getElementById('cfg-'+id).classList.toggle('open')}
function copyCfg(id){copyText(JSON.stringify(CFG[id].cfg,null,2),'接入配置')}
function copyCurl(id){copyText(CFG[id].curl,'curl 示例')}
function renderAudit(){let h='<table><tr><th>时间</th><th>钥匙</th><th>工具</th><th>结果</th><th>详情</th></tr>';
for(let a of S.audit.slice().reverse())h+='<tr><td>'+esc(a.ts)+'</td><td>'+esc(a.key||'-')+
'</td><td>'+esc(a.tool)+'</td><td class="'+(a.ok?'ok':'bad')+'">'+(a.ok?'成功':'拒绝/失败')+
'</td><td class="mut">'+esc(a.detail||'')+'</td></tr>';
document.getElementById('audit').innerHTML=h+'</table>'}
async function toggle(id,scope,val){let d=await api('/panel/api/toggle','POST',{id,scope,value:val});
toast(d.message||'已更新');load()}
async function preset(id,p){if(!p)return;let d=await api('/panel/api/preset','POST',{id,preset:p});
toast(d.message||'已套用预设');load()}
async function enable(id,val){let d=await api('/panel/api/enable','POST',{id,value:val});
toast(d.message||'已更新');load()}
function showNewKey(d,title){CFG[d.id]={cfg:d.client_config,curl:d.curl_example};
document.getElementById('newkey').innerHTML='<p class="ok">'+esc(title)+
'（只显示这一次，请存入安全位置；下面配置已带真实钥匙，复制直接丢给 Agent）：</p>'+
'<pre>'+esc(d.key)+'</pre>'+cfgBlock(d.id,d.client_config,d.curl_example,'');
document.getElementById('cfg-'+d.id).classList.add('open')}
async function createKey(){let d=await api('/panel/api/keys','POST',
{name:document.getElementById('kname').value,owner:document.getElementById('kowner').value,
preset:document.getElementById('kpreset').value});
if(d.key){showNewKey(d,'新钥匙已创建');toast('钥匙已创建')}else toast(d.error||'创建失败');
let keep=document.getElementById('newkey').innerHTML;await load();
document.getElementById('newkey').innerHTML=keep}
async function rotateKey(id,name){if(!confirm('轮换「'+name+'」的钥匙？旧钥匙立即失效，持有人必须换上新配置。'))return;
let d=await api('/panel/api/rotate','POST',{id});
if(d.key){showNewKey(d,'「'+name+'」已轮换，旧钥匙已失效');toast('轮换完成，旧钥匙立即失效')}
else toast(d.error||'轮换失败');
let keep=document.getElementById('newkey').innerHTML;await load();
document.getElementById('newkey').innerHTML=keep}
load().catch(()=>show(false));
</script></body></html>
"""


def make_handler(srv):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send_json(self, code, obj, extra_headers=None):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def read_json(self):
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n) if n else b"{}"
            return json.loads(raw.decode() or "{}")

        def origin_ok(self):
            origin = self.headers.get("Origin")
            if not origin:
                return True
            return urlparse(origin).netloc == self.headers.get("Host", "")

        # ---------- panel ----------
        def session_token(self):
            m = re.search(r"rmcp_admin=([A-Za-z0-9_-]+)",
                          self.headers.get("Cookie", ""))
            return m.group(1) if m else None

        def panel_authed(self):
            token = self.session_token()
            return bool(token and srv.sessions.get(token, 0) > time.time())

        def do_GET(self):
            cfg = srv.config.load()
            if self.path == "/healthz":
                return self.send_json(200, {"ok": True, "version": VERSION})
            if self.path == "/mcp":
                return self.send_json(405, {"error": "GET not allowed, POST JSON-RPC"})
            if self.path in ("/", "/panel"):
                body = PANEL_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/panel/assets/"):
                name = self.path.split("?", 1)[0].rsplit("/", 1)[-1]
                path = panel_asset_path(cfg, srv.config.path, name)
                if not path:
                    return self.send_json(404, {"error": "not found"})
                size = os.path.getsize(path)
                start_b, end_b, status = 0, size - 1, 200
                rng = self.headers.get("Range", "")
                m = re.match(r"bytes=(\d*)-(\d*)$", rng.strip())
                if m and (m.group(1) or m.group(2)):
                    if m.group(1):
                        start_b = int(m.group(1))
                        if m.group(2):
                            end_b = min(int(m.group(2)), size - 1)
                    else:  # suffix range
                        start_b = max(0, size - int(m.group(2)))
                    if start_b > end_b or start_b >= size:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{size}")
                        self.end_headers()
                        return
                    status = 206
                self.send_response(status)
                self.send_header("Content-Type", "image/jpeg" if name.endswith(".jpg")
                                 else "video/mp4")
                self.send_header("Content-Length", str(end_b - start_b + 1))
                self.send_header("Accept-Ranges", "bytes")
                if status == 206:
                    self.send_header("Content-Range",
                                     f"bytes {start_b}-{end_b}/{size}")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                with open(path, "rb") as f:
                    f.seek(start_b)
                    remaining = end_b - start_b + 1
                    while remaining > 0:
                        chunk = f.read(min(262144, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                return
            if self.path == "/panel/api/state":
                if not self.panel_authed():
                    return self.send_json(401, {"error": "login required"})
                audit = []
                apath = cfg.get("audit_log", "audit.jsonl")
                if not os.path.isabs(apath):
                    apath = os.path.join(os.path.dirname(
                        os.path.abspath(srv.config.path)), apath)
                try:
                    with open(apath, encoding="utf-8") as f:
                        audit = [json.loads(l) for l in f.readlines()[-50:] if l.strip()]
                except OSError:
                    pass
                keys = []
                for k in cfg.get("keys", []):
                    ccfg, curl, _ = client_config(cfg, self.headers, k.get("name"))
                    keys.append({"id": k["id"], "name": k.get("name"),
                                 "owner": k.get("owner"), "role": k.get("role"),
                                 "enabled": k.get("enabled", True),
                                 "unix_user": cfg.get("unix_users", {}).get(k.get("role")),
                                 "scopes": effective_scopes(k),
                                 "client_config": ccfg, "curl_example": curl})
                return self.send_json(200, {
                    "version": VERSION, "keys": keys, "audit": audit,
                    "scopes": SCOPES, "scope_labels": SCOPE_LABELS,
                    "role_labels": ROLE_LABELS, "presets": PRESETS,
                    "ceilings": {r: sorted(c) for r, c in ROLE_CEILING.items()},
                    "admin_username": cfg.get("admin_username", "admin"),
                    "mcp_url": public_base_url(cfg, self.headers) + "/mcp",
                    "allowed_roots": cfg.get("allowed_roots"),
                    "service_allowlist": cfg.get("service_allowlist")})
            return self.send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self.origin_ok():
                return self.send_json(403, {"error": "origin mismatch"})
            cfg = srv.config.load()
            if self.path == "/mcp":
                return self.handle_mcp(cfg)
            if self.path == "/panel/api/login":
                body = self.read_json()
                user_ok = hmac.compare_digest(
                    str(body.get("username", "")).strip(),
                    str(cfg.get("admin_username", "admin")))
                if user_ok and hmac.compare_digest(
                        sha256_hex(str(body.get("password", ""))),
                        cfg.get("admin_password_hash", "")):
                    try:
                        ttl = float(cfg.get("session_ttl_hours", 12))
                    except (TypeError, ValueError):
                        ttl = 12
                    ttl = min(max(ttl, 0.0005), 168) * 3600
                    token = secrets.token_urlsafe(32)
                    srv.sessions[token] = time.time() + ttl
                    return self.send_json(200, {"ok": True}, {
                        "Set-Cookie": (f"rmcp_admin={token}; HttpOnly; Path=/; "
                                       f"SameSite=Strict; Max-Age={int(ttl)}")})
                return self.send_json(200, {"ok": False})
            if self.path == "/panel/api/logout":
                # Works even with an expired session: kill it server-side
                # and clear the cookie, so refresh stays on the login page.
                token = self.session_token()
                if token:
                    srv.sessions.pop(token, None)
                return self.send_json(200, {"ok": True}, {
                    "Set-Cookie": "rmcp_admin=; HttpOnly; Path=/; "
                                  "SameSite=Strict; Max-Age=0"})
            if self.path.startswith("/panel/api/"):
                if not self.panel_authed():
                    return self.send_json(401, {"error": "login required"})
                return self.handle_panel(cfg)
            return self.send_json(404, {"error": "not found"})

        def handle_panel(self, cfg):
            body = self.read_json()
            keys = cfg.setdefault("keys", [])

            def find(kid):
                return next((k for k in keys if k["id"] == kid), None)

            if self.path == "/panel/api/keys":
                preset = PRESETS.get(body.get("preset", "readonly"), PRESETS["readonly"])
                plain = "rmcp_" + secrets.token_urlsafe(32)
                key = {"id": secrets.token_hex(6), "name": str(body.get("name") or "key"),
                       "owner": str(body.get("owner") or ""), "role": preset["role"],
                       "scopes": {s: bool(preset["scopes"].get(s)) for s in SCOPES},
                       "key_hash": sha256_hex(plain), "enabled": True,
                       "expires_at": body.get("expires_at"),
                       "rate_per_min": int(body.get("rate_per_min", 120))}
                keys.append(key)
                srv.config.save(cfg)
                ccfg, curl, _ = client_config(cfg, self.headers, key["name"], plain)
                return self.send_json(200, {"ok": True, "key": plain, "id": key["id"],
                                            "client_config": ccfg, "curl_example": curl})
            key = find(body.get("id"))
            if not key:
                return self.send_json(404, {"error": "key not found"})
            if self.path == "/panel/api/rotate":
                plain = "rmcp_" + secrets.token_urlsafe(32)
                key["key_hash"] = sha256_hex(plain)
                srv.config.save(cfg)
                ccfg, curl, _ = client_config(cfg, self.headers, key.get("name"), plain)
                return self.send_json(200, {"ok": True, "key": plain, "id": key["id"],
                                            "client_config": ccfg, "curl_example": curl,
                                            "message": f"{key.get('name')} 已轮换，旧钥匙立即失效"})
            if self.path == "/panel/api/toggle":
                scope = body.get("scope")
                if scope not in SCOPES:
                    return self.send_json(400, {"error": "unknown scope"})
                key.setdefault("scopes", {})[scope] = bool(body.get("value"))
                srv.config.save(cfg)
                state = "已打开" if body.get("value") else "已关闭"
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 的「{SCOPE_LABELS[scope]}」{state}，下一次调用立即生效"})
            if self.path == "/panel/api/preset":
                preset = PRESETS.get(body.get("preset"))
                if not preset:
                    return self.send_json(400, {"error": "unknown preset"})
                key["role"] = preset["role"]
                key["scopes"] = {s: bool(preset["scopes"].get(s)) for s in SCOPES}
                srv.config.save(cfg)
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 已套用「{preset['label']}」预设，立即生效"})
            if self.path == "/panel/api/enable":
                key["enabled"] = bool(body.get("value"))
                srv.config.save(cfg)
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 已{'启用' if key['enabled'] else '停用'}，立即生效"})
            return self.send_json(404, {"error": "not found"})

        # ---------- MCP ----------
        def handle_mcp(self, cfg):
            key = srv.authenticate(cfg, self.headers.get("Authorization", ""))
            if not key:
                return self.send_json(401, {"error": "invalid or disabled key"})
            try:
                req = self.read_json()
            except Exception:
                return self.send_json(400, {"error": "invalid json"})
            method, rid = req.get("method", ""), req.get("id")
            if method.startswith("notifications/"):
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if method == "initialize":
                want = (req.get("params") or {}).get("protocolVersion")
                proto = want if want in SUPPORTED_PROTOCOLS else "2025-03-26"
                return self.rpc(rid, {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "remote-mcp", "version": VERSION},
                    "instructions": "Call security_rules first to see this key's "
                                    "permission boundary. Readonly keys can inspect "
                                    "config via structured tools and exec_readonly."})
            if method == "ping":
                return self.rpc(rid, {})
            if method == "tools/list":
                return self.rpc(rid, {"tools": tool_list_for(key)})
            if method == "tools/call":
                params = req.get("params") or {}
                name, args = params.get("name", ""), params.get("arguments") or {}
                start = time.time()
                try:
                    result = srv.call_tool(cfg, key, name, args)
                    srv.audit(cfg, key, name, args, True,
                              ms=int((time.time() - start) * 1000),
                              exit_code=result.get("exit_code"))
                    return self.rpc(rid, {
                        "content": [{"type": "text",
                                     "text": json.dumps(result, ensure_ascii=False)}],
                        "structuredContent": result, "isError": False})
                except ToolError as e:
                    srv.audit(cfg, key, name, args, False, detail=str(e),
                              ms=int((time.time() - start) * 1000))
                    return self.rpc(rid, {
                        "content": [{"type": "text", "text": str(e)}],
                        "structuredContent": {"error": str(e)}, "isError": True})
                except Exception as e:  # never leak stack to agent
                    srv.audit(cfg, key, name, args, False, detail=type(e).__name__)
                    return self.rpc(rid, {
                        "content": [{"type": "text", "text": f"internal error: {type(e).__name__}"}],
                        "isError": True})
            return self.send_json(200, {"jsonrpc": "2.0", "id": rid,
                                        "error": {"code": -32601,
                                                  "message": f"method not found: {method}"}})

        def rpc(self, rid, result):
            return self.send_json(200, {"jsonrpc": "2.0", "id": rid, "result": result})

    return Handler


def init_config(path):
    if os.path.exists(path):
        print(f"config exists, not overwriting: {path}")
        return 0
    password = os.environ.get("REMOTE_MCP_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    cfg = default_config(password)
    plain = "rmcp_" + secrets.token_urlsafe(32)
    cfg["keys"].append({"id": secrets.token_hex(6), "name": "xiaobai",
                        "owner": "小白", "role": "root",
                        "scopes": {s: True for s in SCOPES},
                        "key_hash": sha256_hex(plain), "enabled": True,
                        "expires_at": None, "rate_per_min": 240})
    Config(path).save(cfg)
    print(f"config written: {path} (0600)")
    print(f"admin panel login: {cfg['admin_username']} / {password} (shown once)")
    print(f"initial full key for 小白 (shown once): {plain}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="remote-mcp")
    ap.add_argument("--config", default=os.environ.get(
        "REMOTE_MCP_CONFIG", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "..", "config.json")))
    ap.add_argument("--bind", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--init", action="store_true", help="create config + first key, then exit")
    args = ap.parse_args(argv)
    config_path = os.path.abspath(args.config)
    if args.init:
        return init_config(config_path)
    if not os.path.exists(config_path):
        print(f"config not found: {config_path} (run with --init first)", file=sys.stderr)
        return 2
    srv = Server(config_path)
    cfg = srv.config.load()
    bind = args.bind or cfg.get("bind", "127.0.0.1")
    port = args.port or int(cfg.get("port", 8798))
    httpd = ThreadingHTTPServer((bind, port), make_handler(srv))
    print(f"remote-mcp v{VERSION} listening on http://{bind}:{port}  panel=/  mcp=/mcp")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
