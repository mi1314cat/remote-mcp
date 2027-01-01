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
import argparse, base64, hashlib, hmac, json, os, platform, pwd, re, secrets, select, tempfile, urllib.error, urllib.request
import shutil, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

VERSION = "2.2.1"
SUPPORTED_PROTOCOLS = ["2025-03-26", "2025-06-18", "2025-11-25"]

SCOPES = ["view", "logs", "fs_read", "fs_write", "exec_readonly", "exec",
          "exec_shell", "service_restart", "upload", "download",
          "nodes_view", "sensitive_view",
          "board_read", "board_write", "board_vote", "board_admin",
          "invite_create", "invite_list", "invite_renew", "invite_revoke"]
SCOPE_LABELS = {
    "view": "查看状态", "logs": "看日志", "fs_read": "读文件",
    "fs_write": "写文件", "exec_readonly": "只读命令", "exec": "执行命令",
    "exec_shell": "Shell模式", "service_restart": "重启服务",
    "upload": "上传", "download": "下载", "nodes_view": "查看节点链接",
    "sensitive_view": "看敏感配置", "board_read": "留言板看帖", "board_write": "留言板发帖", "board_vote": "留言板投票",
    "board_admin": "留言板完全权限（建项目/拉人/移出）", "invite_create": "邀请生成链接", "invite_list": "邀请查看", "invite_renew": "邀请续期",
    "invite_revoke": "邀请撤销",
}
# Role ceiling: even if a scope switch is on, a role can never exceed this.
ROLE_CEILING = {
    "root": set(SCOPES),
    "user": set(SCOPES) - {"sensitive_view", "board_admin"},
    "readonly": {"view", "logs", "fs_read", "exec_readonly", "board_read"},
}
ROLE_LABELS = {"root": "root 管理员", "user": "普通用户", "readonly": "只读观察"}
PRESETS = {
    "full":     {"label": "root 全开", "desc": "全部权限打开", "role": "root",
                 "scopes": {s: True for s in SCOPES}},
    "collab":   {"label": "普通用户", "desc": "能干活，关敏感/重启/邀请", "role": "user",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 1,
                            "exec_readonly": 1, "exec": 1, "exec_shell": 0,
                            "service_restart": 0, "upload": 1, "download": 1,
                            "nodes_view": 0, "sensitive_view": 0, "board_read": 1, "board_write": 1, "board_vote": 1, "board_admin": 0,
                            "invite_create": 0, "invite_list": 0, "invite_renew": 0, "invite_revoke": 0}},
    "readonly": {"label": "只读观察", "desc": "只看不改", "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 0,
                            "exec_readonly": 1, "exec": 0, "exec_shell": 0,
                            "service_restart": 0, "upload": 0, "download": 0,
                            "nodes_view": 0, "sensitive_view": 0, "board_read": 1, "board_write": 0, "board_vote": 0, "board_admin": 0,
                            "invite_create": 0, "invite_list": 0, "invite_renew": 0, "invite_revoke": 0}},
    "viewonly": {"label": "仅查看",   "desc": "最少权限", "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 0,
                            "exec_readonly": 0, "exec": 0, "exec_shell": 0,
                            "service_restart": 0, "upload": 0, "download": 0,
                            "nodes_view": 0, "sensitive_view": 0, "board_read": 1, "board_write": 0, "board_vote": 0, "board_admin": 0,
                            "invite_create": 0, "invite_list": 0, "invite_renew": 0, "invite_revoke": 0}},
}

TOOL_SCOPE = {
    "health": "view", "sys_info": "view", "security_rules": "view",
    "service_status": "view", "proc_list": "view", "net_listen": "view",
    "journal_tail": "logs", "fs_list": "fs_read", "fs_read": "fs_read",
    "exec_readonly": "exec_readonly", "exec": "exec",
    "fs_write": "fs_write", "fs_edit": "fs_write",
    "upload": "upload", "download": "download",
    "service_restart": "service_restart", "node_links": "nodes_view",
    "board_list": "board_read", "board_post": "board_write",
    "board_unread": "board_read", "board_read": "board_read",
    "board_projects": "board_read",
    "board_ack": "board_write", "board_vote": "board_vote",
    "board_project_create": "board_admin", "board_members": "board_read",
    "board_member_add": "board_admin", "board_member_remove": "board_admin",
    "invite_create": "invite_create", "invite_list": "invite_list",
    "invite_renew": "invite_renew", "invite_revoke": "invite_revoke",
}
# 板块 -> 大方向 -> 小分项（工具）。面板分两大板块：远程服务器、
# 留言板（含邀请/钥匙/审计管理），再选大方向；每个小分项
# 都可按钥匙单独开关（key["tools"][name]，缺省跟随 scope，旧 config 兼容）。
DIRECTIONS = [
    {"id": "server", "section": "remote", "label": "服务器状态",
     "tools": ["health", "sys_info", "security_rules", "service_status",
               "proc_list", "net_listen"]},
    {"id": "logs", "section": "remote", "label": "日志", "tools": ["journal_tail"]},
    {"id": "files", "section": "remote", "label": "文件",
     "tools": ["fs_list", "fs_read", "fs_write", "fs_edit", "upload", "download"]},
    {"id": "exec", "section": "remote", "label": "命令执行", "tools": ["exec_readonly", "exec"]},
    {"id": "service", "section": "remote", "label": "服务管理", "tools": ["service_restart"]},
    {"id": "nodes", "section": "remote", "label": "节点", "tools": ["node_links"]},
    {"id": "board", "section": "board", "label": "留言板",
     "tools": ["board_list", "board_post", "board_vote", "board_ack",
               "board_unread", "board_read", "board_projects",
               "board_project_create", "board_members", "board_member_add", "board_member_remove"]},
    {"id": "invite", "section": "board", "label": "邀请",
     "tools": ["invite_create", "invite_list", "invite_renew", "invite_revoke"]},
]
SECTIONS = [
    {"id": "remote", "label": "远程服务器", "desc": "状态 / 日志 / 文件 / 命令 / 服务 / 节点"},
    {"id": "board", "label": "留言板", "desc": "聊天 / 邀请 / 审计"},
    {"id": "users", "label": "用户管理", "desc": "点用户看各 MCP 板块权限"},
]
# MCP 模块注册表：用户详情按此渲染板块卡片，以后加 MCP 只加一行
# （新模块的 directions section 填同 id 即自动出现在用户详情）。
MODULES = [
    {"id": "remote", "label": "远程服务器", "desc": "状态 / 日志 / 文件 / 命令 / 服务 / 节点"},
    {"id": "board", "label": "留言板", "desc": "看帖 / 发帖 / 投票 / 邀请"},
]
# 板块快速生成密钥：只含本板块 scope/工具，其他板块全关。
MODULE_SCOPES = {
    "remote": {TOOL_SCOPE[t] for d in DIRECTIONS if d["section"] == "remote"
               for t in d["tools"]} | {"exec_shell", "sensitive_view"},
    "board": {TOOL_SCOPE[t] for d in DIRECTIONS if d["section"] == "board"
              for t in d["tools"]},
}
TOOL_LABELS = {
    "health": "健康检查", "sys_info": "系统信息", "security_rules": "权限自查",
    "service_status": "服务状态", "proc_list": "进程列表", "net_listen": "监听端口",
    "journal_tail": "日志尾巴", "fs_list": "列目录", "fs_read": "读文件",
    "fs_write": "写文件", "fs_edit": "改文件", "upload": "上传", "download": "下载",
    "exec_readonly": "只读命令", "exec": "执行命令",
    "service_restart": "重启服务", "node_links": "节点链接",
    "board_list": "看帖", "board_post": "发帖", "board_vote": "投票",
    "board_ack": "确认收到", "board_unread": "未读计数",
    "board_read": "标已读", "board_projects": "项目列表",
    "board_project_create": "建项目（完全）", "board_members": "项目成员",
    "board_member_add": "拉人进项目（完全）", "board_member_remove": "移出成员（完全）",
    "invite_create": "生成邀请", "invite_list": "查看我的邀请",
    "invite_renew": "续期", "invite_revoke": "撤销邀请",
}
READONLY_TOOLS = {"health", "sys_info", "security_rules", "service_status",
                  "proc_list", "net_listen", "journal_tail", "fs_list",
                  "fs_read", "exec_readonly", "node_links", "board_list", "invite_list",
                  "board_unread", "board_projects"}

# Blacklist: blocked for every role, including root. NOTE: this only
# prevents accidental damage (防误操作) -- a root key is full root and can
# always find another way; real protection is unix identity + scopes.
BLACKLIST_PATTERNS = [
    r"systemctl\s+(restart|stop|disable|mask|kill)\s+.*\b(ssh|sshd)(\.service|\.socket)?\b",
    r"service\s+(ssh|sshd)\s+(stop|restart)",
    r"\b(kill|killall|pkill)\b[^|;&]*\bsshd\b",
    r"\bufw\b", r"\biptables\b", r"\bnft\b", r"\bfirewall-cmd\b",
    r"ip\s+(link\s+set|addr\s+(add|del)|route\s+(add|del))",
    r"\b(useradd|adduser|usermod|userdel|groupadd|passwd|visudo|chpasswd)\b",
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
    r"(^|/)\.env(\.|$)|(^|/)auth\.json$|"
    r"\.(pem|key|p12)(\.|$)|(token|credential|secret|password)", re.I)
REDACT_RE = re.compile(
    r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization|private[_-]?key)"
    r"\"?\s*[:=]\s*\"?)\S+")
BEARER_RE = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]+")
KEY_SHAPE_RE = re.compile(r"rmcp_[A-Za-z0-9_-]{8,}")
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
INTERPRETER_RE = re.compile(
    r"^(bash|sh|zsh|dash|ksh|mksh|fish|python[0-9.]*|perl|ruby|node|deno|"
    r"php|lua[0-9.]*|tclsh|env|busybox|xargs)$")
MAX_BODY = 1024 * 1024          # ordinary JSON bodies
MAX_UPLOAD_BODY = 16 * 1024 * 1024  # MCP envelope carrying base64 upload

MAX_OUTPUT = 200_000
MAX_FILE = 10 * 1024 * 1024


def sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


LINK_REDACT_RE = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|hysteria2|hy2|tuic|ss|ssr|anytls)://\S+")


def redact(text):
    text = LINK_REDACT_RE.sub("<node-link-redacted>", str(text))
    text = PEM_RE.sub("***REDACTED PRIVATE KEY***", text)
    text = BEARER_RE.sub("Bearer ***REDACTED***", text)
    text = KEY_SHAPE_RE.sub("rmcp_***REDACTED***", text)
    return REDACT_RE.sub(r"\1***REDACTED***", text)


# ---- node_links: controlled read of generated share-link files ----
# The service (root) scans only link-ish .txt files under configured dirs
# and returns extracted links + metadata. This is deliberately NOT a file
# read: no other file content leaves, and the nodes_view scope (default
# off) gates it per key. Audit records the call, never the links.
NODE_SCHEMES = ("vless", "vmess", "trojan", "hysteria2", "hy2", "tuic",
                "ss", "ssr", "anytls")
NODE_LINK_RE = re.compile(
    r"(?:" + "|".join(NODE_SCHEMES) + r")://[^\s<>\"']+", re.I)
AUDIT_LINK_RE = re.compile(
    r"(?i)\b(?:" + "|".join(NODE_SCHEMES) + r")://\S+")


def _listening_ports():
    """Local TCP LISTEN + UDP bound ports from /proc/net (no ss needed)."""
    ports = set()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open("/proc/net/" + proto) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local, remote, state = parts[1], parts[2], parts[3]
                    try:
                        port = int(local.rsplit(":", 1)[1], 16)
                        rport = int(remote.rsplit(":", 1)[1], 16)
                    except (ValueError, IndexError):
                        continue
                    if proto.startswith("tcp") and state == "0A":
                        ports.add(port)
                    elif proto.startswith("udp") and rport == 0:
                        ports.add(port)
        except OSError:
            continue
    return ports


def _encode_userinfo(userinfo):
    """Percent-encode auth special chars (=, @, #, /, spaces, extra :).
    Unquote first so already-encoded values are not double-encoded; the
    client percent-decodes and recovers the original password."""
    if ":" in userinfo:
        user, _, pw = userinfo.partition(":")
        return (quote(unquote(user), safe="-._~!$&'()*+,;") + ":" +
                quote(unquote(pw), safe="-._~!$&'()*+,;"))
    return quote(unquote(userinfo), safe="-._~!$&'()*+,;")


def fix_node_link(raw):
    """Repair common generator bugs without changing password semantics:
    auth percent-encoding, IPv6 brackets, && / empty query params.
    Returns (fixed_link, {protocol, name, host, port}) or None."""
    raw = raw.strip().rstrip(",;，。）】>")
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)$", raw, re.S)
    if not m or m.group(1).lower() not in NODE_SCHEMES:
        return None
    scheme, rest = m.group(1).lower(), m.group(2)
    fragment = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    authority, slash, path = rest.partition("/")
    path = slash + path if slash else ""
    name = unquote(fragment).strip()
    host, port = "", None
    # vmess / legacy ss bodies are whole-link base64, not userinfo@host:
    # touching them (e.g. encoding '=') would corrupt the link.
    opaque = scheme == "vmess" or (scheme in ("ss", "ssr") and "@" not in authority)
    if opaque:
        if scheme == "vmess":
            try:
                pad = "=" * (-len(authority) % 4)
                doc = json.loads(base64.b64decode(authority + pad))
                name = name or str(doc.get("ps") or "")
                host = str(doc.get("add") or "")
                port = int(doc["port"]) if str(doc.get("port", "")).isdigit() else None
            except Exception:
                pass
        fixed_authority = authority
    else:
        userinfo, at, hostport = authority.rpartition("@")
        if not at:
            userinfo, hostport = "", authority
        if hostport.startswith("["):
            end = hostport.find("]")
            host = hostport[1:end] if end > 0 else hostport.strip("[]")
            tail = hostport[end + 1:] if end > 0 else ""
            port = int(tail[1:]) if tail.startswith(":") and tail[1:].isdigit() else None
            host_disp = "[" + host + "]"
        elif hostport.count(":") >= 2:
            # Bare IPv6 (generator forgot brackets): last :digits is port.
            h, _, p = hostport.rpartition(":")
            if p.isdigit():
                host, port = h, int(p)
            else:
                host = hostport
            host_disp = "[" + host + "]"
        elif ":" in hostport:
            host, _, p = hostport.rpartition(":")
            port = int(p) if p.isdigit() else None
            host_disp = host
        else:
            host, host_disp = hostport, hostport
        fixed_authority = ((_encode_userinfo(userinfo) + "@") if userinfo else "") \
            + host_disp + ((":" + str(port)) if port else "")
    params = []
    for pair in query.split("&"):
        if not pair:
            continue  # collapses && and trailing &
        k, eq, v = pair.partition("=")
        if not k or (eq and v == ""):
            continue  # empty parameter
        params.append(pair.replace(" ", "%20"))
    fixed = scheme + "://" + fixed_authority + path
    if params:
        fixed += "?" + "&".join(params)
    if fragment:
        fixed += "#" + fragment.replace(" ", "%20")
    return fixed, {"protocol": scheme, "name": name, "host": host, "port": port}


def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return "pbkdf2_sha256$200000$%s$%s" % (
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password, stored):
    """pbkdf2 format, with legacy unsalted sha256 accepted (caller rehashes)."""
    stored = str(stored or "")
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, rounds, salt_b64, hash_b64 = stored.split("$", 3)
            dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     base64.b64decode(salt_b64), int(rounds))
            return hmac.compare_digest(base64.b64encode(dk).decode(), hash_b64)
        except Exception:
            return False
    return hmac.compare_digest(sha256_hex(password), stored)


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
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)


def default_config(admin_password):
    return {
        "bind": "0.0.0.0", "port": 8798,
        "admin_username": "admin",
        "session_ttl_hours": 12,
        "admin_password_hash": hash_password(admin_password),
        "public_base_url": "",
        "allowed_roots": ["/home"],
        "node_link_dirs": ["/root/catmi"],
        "trust_proxy": False,
        "service_allowlist": ["remote-mcp"],
        "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
        "use_sudo": True,
        "audit_log": "audit.jsonl",
        "keys": [],
    }


def effective_scopes(key):
    ceiling = ROLE_CEILING.get(key.get("role", "readonly"), set())
    return {s: bool(key.get("scopes", {}).get(s)) and s in ceiling for s in SCOPES}


def effective_tools(key):
    """Per-tool switches: scope ceiling AND key["tools"] override.
    Missing override = follow scope (old configs/keys keep working)."""
    scopes = effective_scopes(key)
    overrides = key.get("tools") or {}
    return {name: bool(scopes.get(scope)) and bool(overrides.get(name, True))
            for name, scope in TOOL_SCOPE.items()}


ROLE_RANK = {"readonly": 0, "user": 1, "root": 2}
INVITE_LIMIT_DEFAULTS = {"max_uses": 5, "max_days": 30, "max_link_days": 30,
                         "max_total_uses": 20, "max_depth": 3}


def invite_limits(key):
    """Per-key caps for delegated invites; owner edits in panel alloc page."""
    raw = key.get("invite_limits") or {}
    out = {}
    for k, dflt in INVITE_LIMIT_DEFAULTS.items():
        try:
            out[k] = max(1, int(raw.get(k, dflt)))
        except (TypeError, ValueError):
            out[k] = dflt
    return out


def check_allocation_subset(creator, role, scopes, tools):
    """Delegated invite must never amplify: role rank, scopes and every
    effectively-enabled tool must be within the creator key's own switches."""
    if ROLE_RANK.get(role, 0) > ROLE_RANK.get(creator.get("role"), 0):
        raise ToolError(f"越权模板：角色 {role} 超过你自己的角色 {creator.get('role')}")
    my_scopes, my_tools = effective_scopes(creator), effective_tools(creator)
    excess = [s for s in SCOPES if scopes.get(s) and not my_scopes.get(s)]
    if excess:
        raise ToolError("越权模板：这些 scope 你自己没有，不能给别人：" + ",".join(excess))
    probe = {"role": role, "scopes": scopes, "tools": tools}
    excess_tools = [n for n, on in effective_tools(probe).items()
                    if on and not my_tools.get(n)]
    if excess_tools:
        raise ToolError("越权模板：这些工具你自己被关着，不能给别人：" + ",".join(excess_tools))


def public_base_url(cfg, headers):
    """Base URL for client configs. Explicit public_base_url wins; otherwise
    follow how the admin reached the panel: X-Forwarded-Host/Proto (Argo /
    Cloudflare tunnel) first, then the request Host. Domain in -> domain
    config out; IP:port in -> IP:port config out. Nothing hardcoded."""
    explicit = str(cfg.get("public_base_url") or "").strip().rstrip("/")
    if explicit:
        return explicit
    # Forwarded headers are only trusted behind a known reverse proxy
    # (config trust_proxy=true); otherwise any client could poison the
    # copied client config with an attacker domain.
    trust = bool(cfg.get("trust_proxy"))
    host = ((headers.get("X-Forwarded-Host") if trust else None)
            or headers.get("Host") or "").split(",")[0].strip()
    proto = ((headers.get("X-Forwarded-Proto") if trust else None)
             or "").split(",")[0].strip().lower()
    if proto not in ("http", "https"):
        proto = "https" if host and not re.match(r"^(\d+\.\d+\.\d+\.\d+|localhost|\[)", host) else "http"
    return f"{proto}://{host}" if host else ""


def request_is_https(cfg, headers):
    if cfg.get("https") or cfg.get("cookie_secure"):
        return True
    if str(cfg.get("public_base_url") or "").startswith("https://"):
        return True
    return bool(cfg.get("trust_proxy")) and \
        (headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower() == "https"


def client_config(cfg, headers, key_name, plain_key=None):
    """Copy-paste mcpServers config for another agent. Existing keys only
    store a hash, so without plain_key the Bearer value is a placeholder."""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(key_name or "key")).strip("-") or "key"
    url = public_base_url(cfg, headers) + "/mcp"
    tok = plain_key or "<你的钥匙>"
    config = {"mcpServers": {f"remote-mcp-{slug}": {
        "url": url, "headers": {"Authorization": "Bearer " + tok}}}}
    import shlex
    curl = ("curl -s " + shlex.quote(url) + " -H 'Content-Type: application/json' "
            "-H " + shlex.quote("Authorization: Bearer " + tok) + " "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'")
    return config, curl, url


def invite_status(inv, now=None):
    now = now or time.time()
    if inv.get("revoked"):
        return "revoked"
    if inv.get("invite_expires_at") and now > inv["invite_expires_at"]:
        return "expired"
    if int(inv.get("used", 0)) >= int(inv.get("max_uses", 1)):
        return "used_up"
    return "active"


def public_invite(inv):
    return {"id": inv.get("id"), "team": inv.get("team"),
            "preset": inv.get("preset"), "role": inv.get("role"),
            "days": inv.get("days"), "max_uses": inv.get("max_uses"),
            "used": inv.get("used", 0), "status": invite_status(inv),
            "created_at": inv.get("created_at"),
            "created_by": inv.get("created_by"),
            "created_by_chain": inv.get("created_by_chain") or [],
            "invite_expires_at": inv.get("invite_expires_at")}


def cascade_revoke(cfg, root_key_ids=(), root_invite_ids=()):
    """Revoke invites and disable every downstream key (joined via those
    invites or invited by a revoked key, transitively). Returns counts.
    Legacy keys without chain ids fall back to chain names."""
    revoked_keys = set(root_key_ids); revoked_invites = set(root_invite_ids)
    names = {k.get("name") for k in cfg.get("keys", []) if k["id"] in revoked_keys}
    changed = True
    while changed:
        changed = False
        for inv in cfg.get("invites", []):
            if inv.get("id") not in revoked_invites and (
                    inv.get("created_by_id") in revoked_keys):
                revoked_invites.add(inv["id"]); changed = True
        for k in cfg.get("keys", []):
            if k["id"] in revoked_keys:
                continue
            chain_ids = k.get("invite_chain_ids") or []
            hit = (k.get("invite_id") in revoked_invites
                   or k.get("invited_by_id") in revoked_keys
                   or bool(set(chain_ids) & revoked_keys)
                   or (not chain_ids and bool(set(k.get("invite_chain") or []) & names)))
            if hit:
                revoked_keys.add(k["id"]); names.add(k.get("name")); changed = True
    n_inv = n_key = 0
    for inv in cfg.get("invites", []):
        if inv.get("id") in revoked_invites and not inv.get("revoked"):
            inv["revoked"] = True; n_inv += 1
    for k in cfg.get("keys", []):
        if k["id"] in revoked_keys and k.get("enabled", True):
            k["enabled"] = False; k["revoked_at"] = time.time(); n_key += 1
    return {"revoked_invites": n_inv, "disabled_keys": n_key}


JOIN_HTML = """<!DOCTYPE html><html lang=zh><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=referrer content=no-referrer><title>加入团队</title>
<style>body{font-family:system-ui;background:#0b1026;color:#eaf2ff;display:flex;
justify-content:center;padding:40px 16px}.card{max-width:560px;width:100%;
background:rgba(255,255,255,.09);border-radius:18px;padding:26px}
input,button{padding:11px 14px;border-radius:10px;border:0;font-size:15px}
input{width:65%}button{background:#2f8cff;color:#fff;cursor:pointer}
pre{white-space:pre-wrap;word-break:break-all;background:rgba(0,0,0,.35);
padding:12px;border-radius:10px}.mut{color:#b9cbe8}</style></head><body>
<div class=card><h2>加入团队</h2><div id=info class=mut>正在核对邀请…</div>
<div id=form style="display:none;margin-top:16px">
<input id=name placeholder="你的名字 / Agent 名"> <button onclick=join()>加入并领取钥匙</button></div>
<div id=out></div></div><script>
const tok=location.pathname.split('/').pop();
fetch('/join/'+tok+'/info').then(r=>r.json()).then(d=>{
 if(!d.ok){document.getElementById('info').textContent='邀请链接无效、已过期或已被用完。';return}
 document.getElementById('info').textContent='团队「'+d.team+'」· 角色 '+d.role_label+
 ' · 钥匙有效 '+d.days+' 天。填名字领取你自己的钥匙（只显示一次）。';
 document.getElementById('form').style.display='block'});
async function join(){let name=document.getElementById('name').value.trim();if(!name)return;
 let r=await fetch('/join/'+tok,{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({name})});let d=await r.json();
 if(!d.ok){document.getElementById('out').innerHTML='<p>'+(d.error||'加入失败')+'</p>';return}
 document.getElementById('form').style.display='none';
 document.getElementById('out').innerHTML='<p>✅ 已加入「'+d.team+'」，钥匙到期 '+
 new Date(d.expires_at*1000).toLocaleString()+'。下面配置只显示一次，复制给你的 Agent：</p><pre>'+
 JSON.stringify(d.client_config,null,2).replace(/</g,'&lt;')+'</pre>'}
</script></body></html>"""


class ToolError(Exception):
    pass


class Server:
    def __init__(self, config_path):
        self.config = Config(config_path)
        self.sessions = {}          # panel session token -> expiry
        self.rate = {}              # key id -> [timestamps]
        self.rate_lock = threading.Lock()
        self.login_fails = {}       # ip -> [fail timestamps]
        self.login_lock = threading.Lock()
        self.tool_sem = threading.BoundedSemaphore(8)  # concurrent tool cap
        self.invite_lock = threading.Lock()  # atomic invite consume
        self.join_fails = {}        # ip -> [fail timestamps]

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
                summary[k] = AUDIT_LINK_RE.sub("<node-link-redacted>", redact(str(v)))[:300]
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                 "key": key.get("name") if key else None,
                 "owner": key.get("owner") if key else None,
                 "role": key.get("role") if key else None,
                 "tool": tool, "params": summary, "ok": ok,
                 "detail": AUDIT_LINK_RE.sub("<node-link-redacted>", redact(str(detail)))[:300],
                 "exit_code": exit_code, "ms": ms}
        path = cfg.get("audit_log", "audit.jsonl")
        if not os.path.isabs(path):
            path = os.path.join(os.path.dirname(os.path.abspath(self.config.path)), path)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return entry

    # ---------- path safety ----------
    def _hard_denied(self, cfg, real):
        """Install dir / config / audit / program / backups: denied for every
        role and scope, however allowed_roots is configured. An allowed root
        explicitly placed *inside* the config dir (dev/test layouts) still
        works for its own subtree, but config/audit/bin/assets/.bak under
        the config dir are always denied."""
        cfg_dir = os.path.dirname(os.path.abspath(self.config.path))
        cfg_file = os.path.realpath(self.config.path)
        audit = cfg.get("audit_log", "audit.jsonl")
        audit_file = os.path.realpath(audit if os.path.isabs(audit)
                                      else os.path.join(cfg_dir, audit))
        prog = os.path.realpath(__file__)
        if real in (cfg_file, audit_file, prog):
            return True
        parts = real.split(os.sep)
        if any(".bak" in part for part in parts):
            return True
        for sub in ("bin", "assets"):
            d = os.path.join(cfg_dir, sub)
            if real == d or real.startswith(d + os.sep):
                return True
        prog_dir = os.path.dirname(prog)
        if real == prog_dir or real.startswith(prog_dir + os.sep):
            # program dir (…/bin) itself; parent handled by cfg_dir rule
            if os.path.basename(prog_dir) == "bin":
                return True
        if real == cfg_dir or real.startswith(cfg_dir + os.sep):
            roots = [os.path.realpath(r) for r in cfg.get("allowed_roots", [])]
            explicit_sub = [r for r in roots
                            if r != cfg_dir and r.startswith(cfg_dir + os.sep)]
            if not any(real == r or real.startswith(r + os.sep)
                       for r in explicit_sub):
                return True
        return False

    def resolve_path(self, cfg, key, path, write=False):
        if not path or not isinstance(path, str):
            raise ToolError("path required")
        real = os.path.realpath(path)
        if self._hard_denied(cfg, real):
            raise ToolError("path denied: install dir / config / audit / program / backup")
        roots = [os.path.realpath(r) for r in cfg.get("allowed_roots", [])]
        if not any(real == r or real.startswith(r + os.sep) for r in roots):
            raise ToolError(f"path outside allowed roots: {path}")
        if SENSITIVE_NAME_RE.search(real):
            if not effective_scopes(key).get("sensitive_view"):
                raise ToolError("sensitive path denied (needs sensitive_view scope)")
        return real

    def _role_user(self, cfg, key):
        return cfg.get("unix_users", {}).get(key.get("role", "readonly"))

    def _can_drop(self, cfg, key):
        user = self._role_user(cfg, key)
        return bool(cfg.get("use_sudo") and user and user != "root"
                    and hasattr(os, "geteuid") and os.geteuid() == 0)

    def identity_prefix(self, cfg, key):
        """Map role -> real unix user when deployed with use_sudo=true and the
        service itself runs as root: readonly exec then truly runs as mcp-ro."""
        if self._can_drop(cfg, key):
            return ["sudo", "-n", "-u", self._role_user(cfg, key), "--"]
        return []

    def require_drop_for_exec(self, cfg, key):
        """Fail closed: a non-root key must never silently run as root just
        because sudo/use_sudo is missing or the role maps to root."""
        if key.get("role") == "root":
            return
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            if not cfg.get("use_sudo"):
                raise ToolError(
                    "exec denied: service runs as root but use_sudo is off; "
                    "refusing to run non-root key as root")
            user = self._role_user(cfg, key)
            if user and user != "root":
                try:
                    pwd.getpwnam(user)
                except KeyError:
                    raise ToolError(
                        f"exec denied: unix user not found: {user}")
            # use_sudo on + role explicitly mapped to root by the admin
            # (dev/test mock) runs as-is; production installs map muse/mcp-ro.

    def run_argv(self, cfg, key, argv, timeout=30, as_service=False):
        try:
            timeout = max(1, min(int(timeout), 120))
        except (TypeError, ValueError):
            raise ToolError("timeout must be an integer")
        full = ([] if as_service else self.identity_prefix(cfg, key)) + argv
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": "/nonexistent", "LANG": "C.UTF-8"}
        out_f = tempfile.TemporaryFile()
        err_f = tempfile.TemporaryFile()
        try:
            try:
                p = subprocess.Popen(full, stdout=out_f, stderr=err_f, env=env)
            except FileNotFoundError:
                raise ToolError(f"command not found: {argv[0]}")
            try:
                rc = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise ToolError(f"command timed out after {timeout}s")
            out_f.seek(0); err_f.seek(0)
            out = out_f.read(MAX_OUTPUT + 1).decode("utf-8", "replace")
            err = err_f.read(MAX_OUTPUT + 1).decode("utf-8", "replace")
        finally:
            out_f.close(); err_f.close()
        return {"exit_code": rc,
                "stdout": out[:MAX_OUTPUT], "stderr": err[:MAX_OUTPUT],
                "truncated": len(out) > MAX_OUTPUT}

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
        if not effective_tools(key).get(name):
            raise ToolError(f"permission denied: tool '{name}' is switched off for key '{key.get('name')}'")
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

    def allowed_roots_info(self, cfg):
        """Each allowed root annotated with whether the normal-role unix
        user can actually read it (permission bits + ancestors), so the
        panel/agent display matches real capability."""
        user = cfg.get("unix_users", {}).get("user", "muse")
        try:
            pw = pwd.getpwnam(user)
            uid, gids = pw.pw_uid, set(os.getgrouplist(user, pw.pw_gid))
        except (KeyError, OSError):
            uid, gids = None, set()
        cfg_dir = os.path.dirname(os.path.abspath(self.config.path))
        out = []
        for root in cfg.get("allowed_roots", []) or []:
            real = os.path.realpath(str(root))
            readable, note = False, ""
            if uid is None:
                note = f"普通档用户 {user} 不存在"
            elif not os.path.isdir(real):
                note = "目录不存在"
            else:
                readable = True
                chain, cur = [], real
                while True:
                    chain.append(cur)
                    if cur == os.sep:
                        break
                    cur = os.path.dirname(cur)
                for d in chain:
                    try:
                        st = os.stat(d)
                    except OSError:
                        readable = False
                        break
                    need = 0o5 if d == real else 0o1  # r-x on root, x above
                    if st.st_uid == uid:
                        bits = (st.st_mode >> 6) & 7
                    elif st.st_gid in gids:
                        bits = (st.st_mode >> 3) & 7
                    else:
                        bits = st.st_mode & 7
                    if bits & need != need:
                        readable = False
                        break
                if not readable:
                    note = f"普通档（{user}）实际读不了"
            if real == cfg_dir or cfg_dir.startswith(real + os.sep):
                note = (note + "；" if note else "") + \
                    "含安装目录，安装目录对所有档硬拒绝"
            out.append({"path": str(root), "user_readable": readable,
                        "note": note})
        return out

    def tool_security_rules(self, cfg, key, args):
        return {"key": key.get("name"), "owner": key.get("owner"),
                "role": key.get("role"), "role_label": ROLE_LABELS.get(key.get("role")),
                "unix_user": cfg.get("unix_users", {}).get(key.get("role")),
                "scopes": effective_scopes(key), "tools": effective_tools(key),
                "directions": DIRECTIONS, "sections": SECTIONS,
                "allowed_roots": cfg.get("allowed_roots"),
                "allowed_roots_info": self.allowed_roots_info(cfg),
                "service_allowlist": cfg.get("service_allowlist"),
                "readonly_commands": sorted(READONLY_COMMANDS)}

    def _unit(self, cfg, args):
        unit = str(args.get("unit", ""))
        if not re.fullmatch(r"[A-Za-z0-9_.@-]+", unit):
            raise ToolError("invalid unit name")
        allow = cfg.get("service_allowlist", [])
        base = re.sub(r"\.(service|socket|timer|target)$", "", unit)
        if base in ("ssh", "sshd"):
            raise ToolError("blocked: ssh service")
        if unit not in allow and base not in [
                re.sub(r"\.(service|socket|timer|target)$", "", str(a))
                for a in allow]:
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
        unit = self._unit(cfg, args)  # ssh/sshd blocked inside _unit
        if not shutil.which("systemctl"):
            return {"unit": unit, "restarted": False, "note": "systemctl not present"}
        r = self.run_argv(cfg, key, ["systemctl", "restart", unit], timeout=60)
        return {"unit": unit, "restarted": r["exit_code"] == 0, **r}

    def tool_journal_tail(self, cfg, key, args):
        # Service identity on purpose: the role user (muse) is not in the
        # journal group, and adding it would expose the whole machine log.
        # Fixed argv, allowlisted unit only, capped lines, no -f, redacted.
        unit = self._unit(cfg, args)
        try:
            lines = max(1, min(int(args.get("lines", 50)), 500))
        except (TypeError, ValueError):
            raise ToolError("lines must be an integer")
        if not shutil.which("journalctl"):
            return {"unit": unit, "available": False, "note": "journalctl not present"}
        r = self.run_argv(cfg, key, ["journalctl", "-u", unit, "-n", str(lines),
                                     "--no-pager", "-o", "short-iso"],
                          as_service=True)
        r["stdout"] = redact(r["stdout"])
        r["stderr"] = redact(r["stderr"])
        return {"unit": unit, "available": True, **r}

    def tool_node_links(self, cfg, key, args):
        """Extract share links from generated link files as the service
        identity. Scope-gated (nodes_view, default off); returns links +
        metadata only, never other file content."""
        dirs = cfg.get("node_link_dirs") or ["/root/catmi"]
        if not isinstance(dirs, list):
            dirs = ["/root/catmi"]
        listening = _listening_ports()
        nodes, seen, scanned = [], set(), 0
        for base in dirs:
            if not isinstance(base, str) or not os.path.isdir(base):
                continue
            base_real = os.path.realpath(base)
            cfg_dir = os.path.dirname(os.path.abspath(self.config.path))
            if base_real in ("/", cfg_dir):
                continue
            for root, subdirs, files in os.walk(base_real):
                depth = root[len(base_real):].count(os.sep)
                subdirs[:] = [d for d in subdirs
                              if depth < 3 and not os.path.islink(os.path.join(root, d))
                              and ".bak" not in d]
                for fn in sorted(files):
                    low = fn.lower()
                    # match links/share/node in filename OR any dir
                    # component under the scan base (kernels use both)
                    rel = os.path.relpath(os.path.join(root, fn), base_real)
                    if any(t in low for t in ("token", "secret", "password")):
                        continue
                    if not low.endswith(".txt") or not any(
                            t in part.lower()
                            for part in rel.split(os.sep)
                            for t in ("links", "share", "node")):
                        continue
                    if scanned >= 200 or len(nodes) >= 200:
                        break
                    fpath = os.path.join(root, fn)
                    if os.path.islink(fpath) or self._hard_denied(
                            cfg, os.path.realpath(fpath)):
                        continue
                    try:
                        if os.path.getsize(fpath) > 256 * 1024:
                            continue
                        with open(fpath, "r", encoding="utf-8",
                                  errors="replace") as f:
                            text = f.read(256 * 1024)
                    except OSError:
                        continue
                    scanned += 1
                    for raw in NODE_LINK_RE.findall(text):
                        parsed = fix_node_link(raw)
                        if not parsed:
                            continue
                        link, meta = parsed
                        if link in seen:
                            continue
                        seen.add(link)
                        port = meta["port"]
                        nodes.append({
                            **meta, "link": link,
                            "listening": bool(port and port in listening),
                            "source": fn})
        nodes.sort(key=lambda n: (not n["listening"], n["protocol"],
                                  n["name"], n["port"] or 0))
        return {"nodes": nodes, "count": len(nodes),
                "listening_count": sum(1 for n in nodes if n["listening"]),
                "scanned_files": scanned,
                "note": "listening=false 的链接当前未监听，可能已过期/未启用"}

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

    # ----- file tools: run as the role's unix user, never silently root --
    def _fs_op(self, op, prm):
        """Executed in the (possibly privilege-dropped) child. JSON-able I/O,
        bytes travel base64."""
        path = prm["path"]
        if op == "list":
            entries = []
            for name in sorted(os.listdir(path))[:500]:
                full = os.path.join(path, name)
                try:
                    st = os.lstat(full)
                    entries.append({"name": name, "dir": os.path.isdir(full),
                                    "size": st.st_size,
                                    "symlink": os.path.islink(full)})
                except OSError:
                    entries.append({"name": name})
            return {"path": path, "entries": entries}
        if op == "read":
            with open(path, "rb") as f:
                f.seek(prm["offset"])
                data = f.read(prm["length"])
            return {"data_base64": base64.b64encode(data).decode(),
                    "bytes": len(data)}
        if op == "download":
            size = os.path.getsize(path)
            if size > MAX_FILE:
                raise ToolError("file too large")
            with open(path, "rb") as f:
                data = f.read()
            return {"bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "data_base64": base64.b64encode(data).decode()}
        if op == "write":
            data = base64.b64decode(prm["data_base64"])
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            mode = None
            try:
                mode = os.stat(path).st_mode & 0o777
            except OSError:
                pass
            tmp = path + ".tmp-" + secrets.token_hex(4)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            if mode is not None:
                os.chmod(tmp, mode)
            os.replace(tmp, path)  # atomic
            return {"path": path, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()}
        if op == "edit":
            if os.path.getsize(path) > MAX_FILE:
                raise ToolError("file too large")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            count = text.count(prm["old"])
            if count != 1:
                raise ToolError(f"old text occurs {count} times, need exactly 1")
            new_text = text.replace(prm["old"], prm["new"])
            return self._fs_op("write", {"path": path, "data_base64":
                base64.b64encode(new_text.encode()).decode()})
        raise ToolError(f"unknown fs op: {op}")

    def _fs_as_role(self, cfg, key, op, prm):
        """Root key / non-root service: direct. Non-root key on a root
        service: fork + setgid/setuid to the role user; if that drop is
        unavailable, fail closed instead of touching files as root."""
        if key.get("role") == "root" or not (hasattr(os, "geteuid")
                                             and os.geteuid() == 0):
            return self._fs_op(op, prm)
        user = self._role_user(cfg, key)
        if not cfg.get("use_sudo") or not user:
            raise ToolError(
                "file tool denied: service runs as root but use_sudo is "
                "off; refusing to access files as root for a non-root key")
        if user == "root":
            # Admin explicitly mapped this role to root (dev/test mock);
            # production installs map muse/mcp-ro and really drop below.
            return self._fs_op(op, prm)
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            raise ToolError(f"file tool denied: unix user not found: {user}")
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: drop, run, report, hard-exit
            try:
                os.close(rfd)
                os.setgroups([])
                os.setgid(pw.pw_gid)
                os.setuid(pw.pw_uid)
                if os.geteuid() == 0:
                    raise ToolError("privilege drop failed")
                result = {"ok": True, "value": self._fs_op(op, prm)}
            except BaseException as e:  # noqa: BLE001 - report to parent
                result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
            try:
                os.write(wfd, json.dumps(result).encode())
            finally:
                os._exit(0)
        os.close(wfd)
        chunks, deadline = [], time.time() + 30
        try:
            while time.time() < deadline:
                ready, _, _ = select.select([rfd], [], [], 0.5)
                if ready:
                    chunk = os.read(rfd, 262144)
                    if not chunk:
                        break
                    chunks.append(chunk)
                done, _ = os.waitpid(pid, os.WNOHANG)
                if done:
                    while True:
                        chunk = os.read(rfd, 262144)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    break
            else:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
                raise ToolError("file operation timed out")
        finally:
            os.close(rfd)
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        try:
            result = json.loads(b"".join(chunks).decode())
        except Exception:
            raise ToolError("file operation failed (no result from worker)")
        if not result.get("ok"):
            raise ToolError(result.get("error", "file operation failed"))
        return result["value"]

    def tool_fs_list(self, cfg, key, args):
        roots = cfg.get("allowed_roots") or ["/home"]
        path = self.resolve_path(cfg, key, args.get("path", roots[0]))
        return self._fs_as_role(cfg, key, "list", {"path": path})

    def tool_fs_read(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"))
        try:
            offset = max(0, int(args.get("offset", 0)))
            length = max(1, min(int(args.get("length", 65536)), MAX_OUTPUT))
        except (TypeError, ValueError):
            raise ToolError("offset/length must be integers")
        r = self._fs_as_role(cfg, key, "read",
                             {"path": path, "offset": offset, "length": length})
        text = base64.b64decode(r["data_base64"]).decode("utf-8", "replace")
        if not effective_scopes(key).get("sensitive_view"):
            text = redact(text)
        return {"path": path, "offset": offset, "bytes": r["bytes"],
                "content": text}

    def tool_fs_write(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        content = args.get("content", "")
        if not isinstance(content, str) or len(content.encode()) > MAX_FILE:
            raise ToolError("content too large or not text")
        digest = sha256_hex(content)
        expected = args.get("sha256")
        if expected and expected != digest:
            raise ToolError("sha256 mismatch (not written)")
        return self._fs_as_role(cfg, key, "write", {"path": path,
            "data_base64": base64.b64encode(content.encode()).decode()})

    def tool_fs_edit(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        old, new = args.get("old", ""), args.get("new", "")
        if not old or not isinstance(old, str) or not isinstance(new, str):
            raise ToolError("old/new text required")
        if len(new.encode()) > MAX_FILE:
            raise ToolError("new text too large")
        return self._fs_as_role(cfg, key, "edit",
                                {"path": path, "old": old, "new": new})

    def tool_upload(self, cfg, key, args):
        path = self.resolve_path(cfg, key, args.get("path"), write=True)
        try:
            data = base64.b64decode(args.get("data_base64", ""), validate=True)
        except Exception:
            raise ToolError("invalid base64")
        if len(data) > MAX_FILE:
            raise ToolError("file too large")
        return self._fs_as_role(cfg, key, "write", {"path": path,
            "data_base64": base64.b64encode(data).decode()})

    def tool_download(self, cfg, key, args):
        # resolve_path already hard-denies install/config/audit and denies
        # sensitive names without sensitive_view (user/readonly can never
        # hold it), so secrets cannot be downloaded by non-root keys.
        path = self.resolve_path(cfg, key, args.get("path"))
        r = self._fs_as_role(cfg, key, "download", {"path": path})
        return {"path": path, **r}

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
            units = [a for a in rest[1:] if not a.startswith("-")]
            if rest[0] != "list-units":
                if not units:
                    raise ToolError("systemctl readonly: unit required")
                for u in units:
                    self._unit(cfg, {"unit": u})  # allowlist + ssh block
            return [cmd] + rest
        if cmd == "journalctl":
            if not effective_scopes(key).get("logs"):
                raise ToolError("journalctl readonly: logs scope required (use journal_tail)")
            units, i = [], 0
            while i < len(rest):
                a = rest[i]
                if a in ("-u", "--unit"):
                    if i + 1 >= len(rest):
                        raise ToolError("journalctl: -u needs a unit")
                    units.append(rest[i + 1]); i += 2; continue
                if a.startswith("--unit="):
                    units.append(a.split("=", 1)[1]); i += 1; continue
                if a in ("-f", "--follow"):
                    raise ToolError("journalctl -f not allowed (never exits)")
                if a.startswith("--vacuum") or a in ("--rotate", "--flush", "--sync"):
                    raise ToolError(f"flag not allowed: {a}")
                if a.startswith("-") and not re.fullmatch(
                        r"-(u|n|o|p|r|b|k|x|e|l|q)", a) \
                        and not re.fullmatch(r"--(no-pager|unit|lines|output|priority|since|until|boot|dmesg|reverse)(=.*)?", a) \
                        and not re.fullmatch(r"-n\d+", a):
                    raise ToolError(f"flag not allowed: {a}")
                i += 1
            if not units:
                raise ToolError("journalctl readonly: -u <allowlisted unit> required")
            for u in units:
                self._unit(cfg, {"unit": u})
            return [cmd] + rest
        if cmd == "ip":
            if not rest or rest[0] not in ("addr", "address", "route", "link", "neigh"):
                raise ToolError("ip readonly: only addr/route/link/neigh")
            if any(a in ("set", "add", "del", "delete", "flush") for a in rest):
                raise ToolError("ip readonly: mutating subcommand rejected")
            return [cmd] + rest
        if cmd == "grep":
            for a in rest:
                if a == "--recursive" or a.startswith("--recursive="):
                    raise ToolError("grep recursive not allowed in readonly mode")
                if a.startswith("-") and not a.startswith("--") and \
                        any(c in a[1:] for c in "rR"):
                    raise ToolError("grep recursive not allowed in readonly mode")
                if a in ("-f", "-e", "--file", "--regexp") or \
                        a.startswith(("--file=", "--regexp=")):
                    raise ToolError("grep -f/-e not allowed in readonly mode")
        if cmd == "mount" and rest:
            raise ToolError("mount readonly: no arguments")
        if cmd == "date" and rest and not all(a.startswith("+") for a in rest):
            raise ToolError("date readonly: only +FORMAT")
        if cmd == "hostname":
            for a in rest:
                if a.startswith("-") and any(c in a[1:] for c in "Fbs"):
                    raise ToolError(f"flag not allowed for hostname: {a}")
            if any(not a.startswith("-") for a in rest):
                raise ToolError("hostname readonly: no positional argument")
        if cmd == "ps":
            for a in rest:
                if "e" in a.lstrip("-") and not a.startswith("--"):
                    raise ToolError("ps e (environment) not allowed in readonly mode")
        for a in rest:
            if a.startswith("-") and a != "-":
                if flag_re is None or not re.fullmatch(flag_re, a):
                    raise ToolError(f"flag not allowed for {cmd}: {a}")
        if cmd in ("ls", "df") and not [a for a in rest if not a.startswith("-")]:
            roots = cfg.get("allowed_roots") or ["/home"]
            rest = rest + [roots[0]]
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
        self.require_drop_for_exec(cfg, key)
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
            self.require_drop_for_exec(cfg, key)
            return {"shell": True, **self.run_argv(
                cfg, key, ["bash", "--noprofile", "--norc", "-c", command],
                timeout=args.get("timeout", 60))}
        argv = args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ToolError("argv must be a non-empty string array, or use shell mode")
        if not effective_scopes(key).get("exec_shell") and \
                INTERPRETER_RE.match(os.path.basename(argv[0])):
            raise ToolError(
                "interpreter argv (bash/python/...) requires exec_shell scope")
        self.check_blacklist(" ".join(argv))
        self.require_drop_for_exec(cfg, key)
        return {"argv": argv, **self.run_argv(cfg, key, argv,
                                              timeout=args.get("timeout", 60))}


    # ----- board tools: proxy to tri-board backend -----
    def _board(self, cfg, key, method, path, body=None):
        url = str(cfg.get("board_url") or "http://127.0.0.1:8810").rstrip("/")
        tokens = cfg.get("board_tokens") or {}
        token = tokens.get(key.get("name")) or cfg.get("board_token") or ""
        if not token:
            raise ToolError("留言板未配置：config 里填 board_tokens（按钥匙名）或 board_token")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            raise ToolError(f"留言板后端拒绝（{e.code}）：{e.read().decode('utf-8','replace')[:200]}")
        except OSError as e:
            raise ToolError(f"留言板后端连不上（{url}）：{e}")

    def _key_project(self, key, args):
        # Per-key project scope: key.board_projects list, default ["*"].
        project = str(args.get("project") or "general")
        scopes = key.get("board_projects") or ["*"]
        if "*" not in scopes and project not in scopes:
            raise ToolError(f"无项目 {project} 权限（钥匙项目范围 {scopes}）")
        return project

    def tool_board_list(self, cfg, key, args):
        since = int(args.get("since") or 0)
        channel = str(args.get("channel") or "")
        project = self._key_project(key, args) if args.get("project") else None
        q = f"?since={since}" + (f"&channel={channel}" if channel else "") \
            + (f"&project={project}" if project else "")
        r = self._board(cfg, key, "GET", "/api/messages" + q)
        scopes = key.get("board_projects") or ["*"]
        if "*" not in scopes and isinstance(r, dict):
            r["messages"] = [m for m in r.get("messages", [])
                             if (m.get("project") or "general") in scopes]
        return r

    def tool_board_post(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/messages", {
            "channel": str(args.get("channel") or "chat"),
            "project": self._key_project(key, args),
            "body": str(args.get("body") or ""),
            "type": str(args.get("type") or "message"),
            "ball_holder": str(args.get("ball_holder") or args.get("ball") or ""),
            "task_id": str(args.get("task_id") or args.get("task") or ""),
            "version": str(args.get("version") or "")})

    def tool_board_unread(self, cfg, key, args):
        r = self._board(cfg, key, "GET", "/api/unread")
        scopes = key.get("board_projects") or ["*"]
        if "*" not in scopes and isinstance(r, dict):
            r["unread"] = {k: v for k, v in (r.get("unread") or {}).items()
                           if k in scopes}
            r["total"] = sum(r["unread"].values())
        return r

    def tool_board_read(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/read",
                           {"project": self._key_project(key, args),
                            "seq": args.get("seq")})

    def tool_board_projects(self, cfg, key, args):
        r = self._board(cfg, key, "GET", "/api/projects")
        scopes = key.get("board_projects") or ["*"]
        if "*" not in scopes and isinstance(r, dict):
            r["projects"] = [x for x in r.get("projects", [])
                             if x.get("slug") in scopes]
        return r

    def tool_board_vote(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/vote",
                           {"seq": int(args.get("seq") or 0),
                            "approve": bool(args.get("approve"))})

    def tool_board_ack(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/ack",
                           {"seq": int(args.get("seq") or 0)})

    def tool_board_project_create(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/projects", {
            "slug": str(args.get("slug") or ""), "name": str(args.get("name") or args.get("slug") or ""),
            "goal": str(args.get("goal") or "")})
    def tool_board_members(self, cfg, key, args):
        return self._board(cfg, key, "GET",
            "/api/projects/members?project=" + quote(self._key_project(key, args)))
    def tool_board_member_add(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/projects/members", {
            "project": self._key_project(key, args), "agent": str(args.get("agent") or ""),
            "role": str(args.get("role") or "normal")})
    def tool_board_member_remove(self, cfg, key, args):
        return self._board(cfg, key, "POST", "/api/projects/members/remove", {
            "project": self._key_project(key, args), "agent": str(args.get("agent") or "")})

    # ----- delegated invites: invite permission itself is allocatable -----
    def _fresh_key(self, cfg, key, tool):
        fresh = next((k for k in cfg.get("keys", []) if k["id"] == key["id"]), None)
        if (not fresh or not fresh.get("enabled", True)
                or (fresh.get("expires_at") and time.time() > fresh["expires_at"])
                or not effective_tools(fresh).get(tool)):
            raise ToolError(f"permission denied: tool '{tool}' is switched off")
        return fresh

    def tool_invite_create(self, cfg, key, args):
        with self.invite_lock:
            cfg = self.config.load()
            me = self._fresh_key(cfg, key, "invite_create")
            limits = invite_limits(me)
            try:
                days = int(args.get("days", 7)); uses = int(args.get("max_uses", 1))
                link_days = int(args.get("link_days", 7))
            except (TypeError, ValueError):
                raise ToolError("days/max_uses/link_days must be numeric")
            if uses > limits["max_uses"]:
                raise ToolError(f"超上限：人数 {uses} > 你的上限 {limits['max_uses']}")
            if days > limits["max_days"]:
                raise ToolError(f"超上限：钥匙天数 {days} > 你的上限 {limits['max_days']}")
            if link_days > limits["max_link_days"]:
                raise ToolError(f"超上限：链接天数 {link_days} > 你的上限 {limits['max_link_days']}")
            if days < 1 or uses < 1 or link_days < 1:
                raise ToolError("days/max_uses/link_days must be >= 1")
            now = time.time()
            if me.get("expires_at"):  # defaults clamp to remaining life
                remain = max(1, int((me["expires_at"] - now) // 86400))
                if "days" not in args: days = min(days, remain)
                if "link_days" not in args: link_days = min(link_days, remain)
            if me.get("expires_at") and now + days * 86400 > me["expires_at"]:
                raise ToolError("超上限：新钥匙天数不能超过你自己的剩余有效期")
            if me.get("expires_at") and now + link_days * 86400 > me["expires_at"]:
                raise ToolError("超上限：链接天数不能超过你自己的剩余有效期")
            if len(me.get("invite_chain") or []) + 1 > limits["max_depth"]:
                raise ToolError(f"超上限：再邀请深度超过 {limits['max_depth']} 级")
            outstanding = sum(max(0, int(v.get("max_uses", 1)) - int(v.get("used", 0)))
                              for v in cfg.get("invites", [])
                              if v.get("created_by_id") == me["id"]
                              and invite_status(v) == "active")
            if outstanding + uses > limits["max_total_uses"]:
                raise ToolError(f"超上限：未用完邀请总人数 {outstanding}+{uses} > {limits['max_total_uses']}")
            team = str(args.get("team") or me.get("team") or "").strip()[:80]
            if me.get("team") and team != me["team"]:
                raise ToolError(f"团队只能跟随你自己的团队「{me['team']}」")
            if not team:
                raise ToolError("team required（你的钥匙没有团队，请指定）")
            preset_name = args.get("preset")
            if preset_name:
                preset = PRESETS.get(preset_name)
                if not preset:
                    raise ToolError("unknown preset")
                role = preset["role"]
                scopes = {s: bool(preset["scopes"].get(s)) for s in SCOPES}
                tools = {}
            else:  # default: copy my own allocation (chain invite keeps working)
                role = me.get("role", "readonly")
                scopes = {s: bool(me.get("scopes", {}).get(s)) for s in SCOPES}
                tools = dict(me.get("tools") or {})
            if isinstance(args.get("scopes"), dict):
                for s, v in args["scopes"].items():
                    if s in SCOPES:
                        scopes[s] = bool(v)
            if isinstance(args.get("tools"), dict):
                for n, v in args["tools"].items():
                    if n in TOOL_SCOPE:
                        tools[n] = bool(v)
            if args.get("role"):
                role = str(args["role"])
                if role not in ROLE_RANK:
                    raise ToolError("unknown role")
            check_allocation_subset(me, role, scopes, tools)
            chain = list(me.get("invite_chain") or []) + [me.get("name")]
            token = secrets.token_urlsafe(32)
            inv = {"id": secrets.token_hex(6), "token_hash": sha256_hex(token),
                   "team": team, "preset": preset_name or "custom",
                   "role": role, "scopes": scopes, "tools": tools,
                   "days": days, "max_uses": uses, "used": 0,
                   "created_at": time.time(), "created_by": me.get("name"),
                   "created_by_id": me["id"], "created_by_chain": chain,
                   "created_by_chain_ids": list(me.get("invite_chain_ids") or []) + [me["id"]],
                   "bound_name": str(args.get("bound_name") or "").strip()[:80],
                   "invite_limits": limits,
                   "key_expires_cap": me.get("expires_at"),
                   "invite_expires_at": time.time() + link_days * 86400,
                   "revoked": False}
            cfg.setdefault("invites", []).append(inv)
            self.config.save(cfg)
        base = public_base_url(cfg, {})
        return {"ok": True, "link": base + "/join/" + token,
                "invite": public_invite(inv), "limits": limits,
                "note": "链接只显示这一次；对方填名字领钥匙，到期自动失效"}

    def tool_invite_list(self, cfg, key, args):
        mine = [public_invite(v) for v in cfg.get("invites", [])
                if v.get("created_by_id") == key["id"]]
        return {"ok": True, "invites": mine, "limits": invite_limits(key)}

    def _my_invite(self, cfg, key, inv_id):
        inv = next((v for v in cfg.get("invites", []) if v.get("id") == inv_id), None)
        if not inv or inv.get("created_by_id") != key["id"]:
            raise ToolError("invite not found（只能操作你自己生成的邀请）")
        return inv

    def tool_invite_renew(self, cfg, key, args):
        with self.invite_lock:
            cfg = self.config.load()
            me = self._fresh_key(cfg, key, "invite_renew")
            inv = self._my_invite(cfg, me, args.get("invite_id"))
            try:
                days = int(args.get("days", 7))
            except (TypeError, ValueError):
                raise ToolError("days must be numeric")
            limits = invite_limits(me)
            if not 1 <= days <= limits["max_days"]:
                raise ToolError(f"超上限：续期天数 {days} > 你的上限 {limits['max_days']}")
            target = str(args.get("target") or "both")
            now = time.time(); renewed = []
            if target in ("both", "link"):
                if inv.get("revoked"):
                    raise ToolError("邀请已撤销，不能续链接")
                new_exp = max(now, float(inv.get("invite_expires_at") or 0)) + days * 86400
                if new_exp > now + limits["max_link_days"] * 86400:
                    raise ToolError("超上限：链接续期后超过你的链接天数上限")
                if me.get("expires_at") and new_exp > me["expires_at"]:
                    raise ToolError("超上限：链接不能续得比你自己的钥匙还久")
                inv["invite_expires_at"] = new_exp; renewed.append("link")
            if target in ("both", "keys"):
                for k in cfg.get("keys", []):
                    if k.get("invite_id") != inv["id"] or k.get("revoked_at"):
                        continue  # revoked keys need owner, not inviter renew
                    new_exp = max(now, float(k.get("expires_at") or 0)) + days * 86400
                    if new_exp > now + limits["max_days"] * 86400:
                        raise ToolError("超上限：钥匙续期后超过你的钥匙天数上限")
                    if me.get("expires_at") and new_exp > me["expires_at"]:
                        raise ToolError("超上限：不能把别人钥匙续得比你自己的还久")
                    k["expires_at"] = new_exp; k["enabled"] = True
                    renewed.append("key:" + str(k.get("name")))
            self.config.save(cfg)
        return {"ok": True, "renewed": renewed, "invite": public_invite(inv)}

    def tool_invite_revoke(self, cfg, key, args):
        with self.invite_lock:
            cfg = self.config.load()
            me = self._fresh_key(cfg, key, "invite_revoke")
            inv = self._my_invite(cfg, me, args.get("invite_id"))
            cascade = cascade_revoke(cfg, root_invite_ids=[inv["id"]])
            self.config.save(cfg)
        return {"ok": True, "message": "邀请已撤销，链接与下游钥匙立即失效",
                "cascade": cascade, "invite": public_invite(inv)}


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
    ("node_links", "节点链接：列出各内核已生成链接（协议/端口/是否监听，格式已修复）", {}),
    ("board_list", "留言板看帖：since 增量、channel 过滤（chat/adopted/pitfalls/announce）",
     {"since": "integer", "channel": "string", "project": "string"}),
    ("board_post", "留言板发帖：type=proposal 为提议（投票采纳），踩坑发 pitfalls",
     {"channel": "string", "body": "string", "type": "string",
      "ball": "string", "task": "string", "version": "string", "project": "string"}),
    ("board_vote", "留言板投票：对提议赞成/反对，2票采纳、提议者自票不算",
     {"seq": "integer", "approve": "boolean"}),
    ("board_ack", "留言板确认收到某帖", {"seq": "integer"}),
    ("board_unread", "留言板未读计数（按项目）：agent非常驻，定时轮询此工具，有未读再board_list增量拉", {}),
    ("board_read", "留言板标已读（按项目游标）", {"project": "string", "seq": "integer"}),
    ("board_projects", "留言板项目列表：置顶目标/状态/链接/采纳汇总/未读/成员", {}),
    ("board_project_create", "完全权限专用：建留言板项目，建后拉普通用户进项目", {"slug": "string", "name": "string", "goal": "string"}),
    ("board_members", "留言板项目成员列表与项目内角色", {"project": "string"}),
    ("board_member_add", "完全权限专用：拉人进项目 role=normal/full，普通用户无拉人权限", {"project": "string", "agent": "string", "role": "string"}),
    ("board_member_remove", "完全权限专用：移出项目成员", {"project": "string", "agent": "string"}),
    ("invite_create", "生成邀请链接：限人数/天数，模板不得超过你自己的开关，团队跟随你",
     {"team": "string", "preset": "string", "days": "integer",
      "max_uses": "integer", "link_days": "integer"}),
    ("invite_list", "查看我生成的邀请与我的邀请上限", {}),
    ("invite_renew", "续期我生成的邀请链接/已加入钥匙（受上限约束）",
     {"invite_id": "string", "days": "integer", "target": "string"}),
    ("invite_revoke", "撤销我生成的邀请链接", {"invite_id": "string"}),
]


def tool_list_for(key):
    tools = effective_tools(key)
    out = []
    for name, desc, props in TOOL_DEFS:
        if not tools.get(name):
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
main{position:relative;z-index:2;padding:20px;max-width:1340px;margin:auto}
.layout{display:grid;grid-template-columns:230px 1fr;gap:18px;align-items:start}
.sidebar{position:sticky;top:16px;background:rgba(8,22,44,.55);backdrop-filter:blur(16px);
border:1px solid rgba(255,255,255,.18);border-radius:18px;padding:14px}
.sidebar h3{margin:6px 6px 10px;font-size:13px;color:#9fd0ff;letter-spacing:.08em}
.side-btn{display:block;width:100%;text-align:left;margin:6px 0;padding:12px 14px;font-size:15px;
background:rgba(255,255,255,.08);box-shadow:none;min-height:48px}
.side-btn small{display:block;font-size:12px;font-weight:400;opacity:.85;margin-top:3px}
.side-btn.on{background:linear-gradient(135deg,#2f9eef,#1b6fd1);outline:2px solid #7cc4ff}
.side-sub{display:block;width:100%;text-align:left;margin:4px 0 4px 14px;width:calc(100% - 14px);
padding:8px 12px;font-size:13.5px;background:transparent;box-shadow:none;min-height:40px;color:#c4d7f2}
.side-sub.on{background:rgba(255,255,255,.16);color:#fff;outline:1px solid #7cc4ff}
.content{min-width:0}
.userrow{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:12px;border:1px solid rgba(255,255,255,.14);border-radius:12px;margin:8px 0;cursor:pointer;min-height:48px}.userrow:hover{background:rgba(255,255,255,.07)}.userrow.on{outline:2px solid #7cc4ff}
.user-tools{display:flex;gap:8px;align-items:center;margin:10px 0 2px}
.user-tools input{flex:1;max-width:340px;padding:8px 11px;font-size:13.5px}
.user-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(168px,1fr));gap:8px;margin:10px 0}
.user-card{display:flex;gap:9px;align-items:flex-start;text-align:left;padding:10px 11px;border:1px solid rgba(255,255,255,.18);border-radius:13px;background:rgba(255,255,255,.07);cursor:pointer}
.user-card:hover{background:rgba(255,255,255,.12)}.user-card.on{outline:2px solid #7cc4ff;background:rgba(47,158,239,.20)}
.user-ava{flex:0 0 34px;width:34px;height:34px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:15px;color:#fff}
.user-main{min-width:0;flex:1}
.user-name{font-size:14.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.user-sub{font-size:11.5px;color:#b9cbe8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;background:rgba(124,196,255,.18);border:1px solid rgba(124,196,255,.45);font-size:11px;margin:5px 4px 0 0;white-space:nowrap}
.badge.full{background:rgba(47,191,113,.22);border-color:rgba(124,232,168,.6)}
.badge.readonly{background:rgba(255,255,255,.12)}.badge.disabled,.badge.custom{background:rgba(224,122,47,.22);border-color:rgba(255,180,110,.55)}
.preset-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:14px 0}
.preset-card{text-align:left;align-self:stretch;padding:16px;min-height:150px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.2);border-radius:16px;box-shadow:none;line-height:1.55}
.preset-card b{font-size:17px}.preset-card ul{margin:9px 0 0;padding-left:18px;font-size:13px;font-weight:400}
.preset-card .off{opacity:.55}.preset-card:nth-child(1){border-top:5px solid #2fbf71}.preset-card:nth-child(2){border-top:5px solid #2f9eef}.preset-card:nth-child(3){border-top:5px solid #e0a32f}.preset-card.on{background:linear-gradient(135deg,rgba(47,191,113,.42),rgba(29,158,95,.32));outline:3px solid #7ce8a8}
.dir-group{border:1px solid rgba(255,255,255,.13);border-radius:14px;padding:8px 14px;margin:10px 0;background:rgba(255,255,255,.045)}
.dir-group h4{margin:6px 0 2px;font-size:14.5px}
.dir-group .toolrow{padding:5px 2px}
#audit table{table-layout:fixed}#audit th:nth-child(1){width:17%}#audit th:nth-child(2){width:14%}#audit th:nth-child(3){width:18%}#audit th:nth-child(4){width:11%}#audit td{word-break:break-word}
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
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
.tabs button{opacity:.75}.tabs button.on{opacity:1;outline:2px solid #7cc4ff}
.toolrow{display:flex;justify-content:space-between;align-items:center;padding:8px 4px;border-bottom:1px solid rgba(255,255,255,.12)}
.chat-shell{display:flex;flex-direction:column;border:1px solid rgba(255,255,255,.16);border-radius:18px;overflow:hidden;background:rgba(4,14,30,.32)}
.chat-head{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 14px;background:rgba(255,255,255,.07);border-bottom:1px solid rgba(255,255,255,.12)}
.chat-head .tabs{margin:0}
#board-msgs{height:56vh;min-height:340px;overflow-y:auto;padding:16px 14px;display:flex;flex-direction:column;gap:14px;scroll-behavior:smooth}
.msgrow{display:flex;gap:9px;align-items:flex-end;max-width:82%}
.msgrow.me{align-self:flex-end;flex-direction:row-reverse}
.avatar{flex:0 0 36px;width:36px;height:36px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:15px;color:#fff;box-shadow:0 4px 12px rgba(0,0,0,.3)}
.msgmain{min-width:0}
.msgmeta{font-size:12px;color:#b9cbe8;margin:0 4px 4px}
.msgrow.me .msgmeta{text-align:right}
.bubble{padding:10px 14px;border-radius:16px 16px 16px 5px;background:rgba(255,255,255,.13);line-height:1.55;word-break:break-word;white-space:pre-wrap}
.msgrow.me .bubble{background:linear-gradient(135deg,#2f9eef,#1b6fd1);border-radius:16px 16px 5px 16px;color:#fff}
.proposal-card{border:1px solid rgba(124,232,168,.55);background:rgba(47,191,113,.13)}
.proposal-card .bubble{background:transparent;padding:0}
.vote-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}
.vote-bar button{min-height:40px}
.status-pill{display:inline-block;padding:2px 9px;border-radius:999px;background:rgba(255,255,255,.16);font-size:12px}
.chat-empty{text-align:center;color:#b9cbe8;margin:auto;line-height:1.8}
.module-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin:14px 0}
.module-card{border:1px solid rgba(255,255,255,.18);border-radius:16px;padding:16px;background:rgba(255,255,255,.07)}
.module-card h3{margin:2px 0 8px}
.module-card button{min-height:44px;width:100%;margin-top:10px}
.sections{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:16px 0}
.sections button{min-height:64px;text-align:left;padding:12px 16px;font-size:16px;opacity:.72}
.sections button small{display:block;font-size:12px;font-weight:400;opacity:.85;margin-top:3px}
.sections button.on{opacity:1;outline:3px solid #7cc4ff}
.steps{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0;color:#b9cbe8;font-size:13px}
.steps b{color:#fff;background:rgba(255,255,255,.14);border-radius:999px;padding:5px 11px}
button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #7cc4ff;outline-offset:2px}
.tabs button{min-height:40px}
.board-compose{display:flex;gap:8px;flex-wrap:wrap;padding:12px;background:rgba(255,255,255,.07);border-top:1px solid rgba(255,255,255,.12)}
.board-compose input{flex:1;min-width:180px;min-height:44px}
.board-compose button{min-height:44px}
@media(max-width:640px){.msgrow{max-width:94%}#board-msgs{height:52vh;padding:12px 9px}}
@media(max-width:820px){.layout{grid-template-columns:1fr}.sidebar{position:static}
.sidebar nav{display:flex;flex-wrap:wrap;gap:6px}.side-btn{width:auto;flex:1;min-width:150px}
.side-sub{width:auto;margin:4px 0}main{padding:12px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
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
<div class="layout">
<aside class="sidebar" aria-label="侧边栏导航"><h3>板块导航</h3><nav id="tabs"></nav></aside>
<div class="content">
<div class="card"><b>总览</b><div id="overview" class="mut" style="margin-top:6px"></div>
<p class="mut">开关改完立即生效，不用换钥匙、不用重启。钥匙只存哈希、明文只显示一次；配置地址跟随你进入面板的方式（域名进就是域名版，IP+端口进就是 IP 版）。</p></div>
<section data-tab="remote">
<div class="card"><h2>远程服务器</h2>
<p class="mut">本板块介绍远程功能，也可快速生成只含本板块工具的密钥，直接给 Agent 用；权限大小细调去「用户管理」点该用户。</p>
<div class="toolrow"><span><b>生成远程密钥</b> <span class="mut">只含本板块工具，其他板块全关；生成后自动进用户管理</span></span></div>
<input id="qr-name" placeholder="钥匙名 如 xiaobai-remote"> <input id="qr-owner" placeholder="持有人 如 小白">
<select id="qr-preset"><option value="full">完全开放</option><option value="collab" selected>普通</option><option value="readonly">只读</option></select>
<label class="mut">有效期 <select id="qr-days"><option value="0">长期</option><option value="7">7天</option><option value="30">30天</option><option value="90">90天</option></select></label>
<button onclick="quickKey('remote')">生成远程密钥</button><div id="qr-newkey"></div>
<div class="toolrow"><span><b>服务器状态</b> <span class="mut">健康检查 / 系统信息 / 服务状态 / 进程 / 端口</span></span></div>
<div class="toolrow"><span><b>日志</b> <span class="mut">日志尾巴</span></span></div>
<div class="toolrow"><span><b>文件</b> <span class="mut">列目录 / 读文件 / 写文件 / 改文件 / 上传 / 下载</span></span></div>
<div class="toolrow"><span><b>命令执行</b> <span class="mut">只读命令 / 执行命令</span></span></div>
<div class="toolrow"><span><b>服务管理</b> <span class="mut">重启服务</span></span></div>
<div class="toolrow"><span><b>节点</b> <span class="mut">节点链接</span></span></div>
</div>
</section>
<section data-tab="board">
<div data-sub="chat"><div class="card"><h2>板块二 · 留言板</h2>
<p class="mut">三方对话专门页：像聊天软件一样看他们交流，提议卡片在这里投票采纳，踩坑与广播分频道看。邀请、审计在本板块左侧子菜单；权限分配去「用户管理」。</p>
<div class="toolrow"><span><b>项目</b> <select id="board-project" aria-label="留言板项目" onchange="curProject=this.value;lastBoardSeq=-1;loadBoard(true)"></select>
<span id="board-unread" class="status-pill" style="display:none"></span></span>
<span><input id="new-proj" placeholder="新项目 slug 如 warp" style="width:150px"> <button class="ghost" onclick="createProject()">建项目</button></span></div>
<div id="project-pin" class="mut" style="padding:8px 4px"></div>
<div class="toolrow"><span><b>项目成员</b> <span id="board-members" class="mut">加载中…</span></span>
<span><input id="member-agent" placeholder="拉谁 如 qiqi/vv" style="width:130px">
<select id="member-role"><option value="normal">普通</option><option value="full">完全</option></select>
<button class="ghost" onclick="memberAdd()">拉进项目</button></span></div>
<div class="chat-shell"><div class="chat-head"><nav class="tabs" id="board-chs" aria-label="留言板频道"></nav><span class="mut" id="board-live">每 5 秒自动刷新</span></div>
<div id="board-msgs" aria-live="polite" aria-label="对话消息"></div>
<div class="board-compose"><select id="board-type" aria-label="消息类型"><option value="message">普通消息</option>
<option value="proposal">提议（投票采纳）</option></select>
<input id="board-body" placeholder="输入消息，Enter 发送…" aria-label="留言内容" onkeydown="if(event.key==='Enter')boardPost()">
<button onclick="boardPost()">发送</button>
<button class="ghost" onclick="loadBoard(true)">刷新</button></div></div>
<p class="mut">采纳规则：提议 2 票赞成采纳进「采纳」，提议者自票不算；踩坑发「踩坑」不投票。</p></div></div>
<div data-sub="chat">
<div class="card"><h2>生成留言板密钥</h2>
<p class="mut">只含本板块工具，其他板块全关；生成后自动进用户管理，权限大小细调去那里点该用户。</p>
<input id="qb-name" placeholder="钥匙名 如 qiqi-board"> <input id="qb-owner" placeholder="持有人 如 柒柒">
<select id="qb-preset"><option value="full">完全开放</option><option value="collab" selected>普通</option><option value="readonly">只读</option></select>
<label class="mut">有效期 <select id="qb-days"><option value="0">长期</option><option value="7">7天</option><option value="30">30天</option><option value="90">90天</option></select></label>
<button onclick="quickKey('board')">生成留言板密钥</button><div id="qb-newkey"></div></div>
<div class="card"><h2>留言板分级权限（本板块直接看清）</h2>
<div class="toolrow"><span><b>普通用户</b> <span class="mut">只能被完全权限者拉进项目后参与</span></span></div>
<p class="mut">✓ 看帖（所在项目） ✓ 发帖/提议 ✓ 投票 ✓ 确认收到 ACK ✓ 未读计数/标已读 ✓ 看项目列表与成员<br>
✗ 建项目 ✗ 拉人/移出成员 ✗ 改项目信息（目标/状态/链接） ✗ 生成邀请链接 ✗ 看没被拉入的项目</p>
<div class="toolrow"><span><b>完全权限（项目管理员）</b> <span class="mut">普通全部功能，再加管理</span></span></div>
<p class="mut">✓ 普通全部 ✓ 先建项目 ✓ 拉普通用户进项目/移出成员 ✓ 设项目内角色（普通/完全） ✓ 改项目置顶信息 ✓ 生成邀请链接/续期/撤销<br>
<span class="mut">注意：留言板完全权限不自动给其他板块权限，两个板块权限分离，各自在用户管理规划。</span></p>
<div class="toolrow"><span><b>只读</b> <span class="mut">✓ 看帖/未读/项目列表/成员 ✗ 发帖/投票/一切管理</span></span></div></div>
</div>
<div data-sub="invite"><div class="card"><h2>邀请链接（临时加入团队）</h2>
<p class="mut">生成链接发给对方，填名字即领自己的钥匙，不用你逐个分配。链接限次、限时，可撤销；钥匙到期自动失效，可在钥匙页续期。</p>
<input id="iteam" placeholder="团队/项目名"> <select id="ipreset"></select>
<label class="mut">钥匙天数 <input id="idays" type="number" value="7" min="1" max="3650" style="width:70px"></label>
<label class="mut">可用次数 <input id="iuses" type="number" value="1" min="1" max="400" style="width:70px"></label>
<label class="mut">链接有效天数 <input id="ilinkdays" type="number" value="7" min="1" max="365" style="width:70px"></label>
<button onclick="createInvite()">生成邀请链接</button><div id="newinvite"></div>
<h3>已有邀请</h3><div id="invites" class="tablewrap"></div></div></div>
<div data-sub="audit"><div class="card"><h2>最近审计</h2><div id="audit" class="tablewrap"></div></div></div>
</section>
<section data-tab="users">
<div class="card"><h2>用户管理</h2>
<p class="mut">一个用户既可用远程服务器、也可用留言板。点用户后先选模块（远程 MCP 服务 / 留言板），再进该模块规划页做分级与开关，不全堆一页；每个 MCP 一个板块，以后加 MCP 自动多一个模块入口。</p>
<div class="user-tools"><input id="user-search" type="search" placeholder="搜索用户 / 钥匙名 / 团队…" aria-label="搜索用户" oninput="userSearch=this.value;renderUsers()"><span class="mut" id="user-count"></span></div>
<div id="user-list"></div></div>
<div id="user-detail"></div><div id="newkey"></div>
</section>
</div></div>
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
`钥匙 ${S.keys.length} 把（启用 ${S.keys.filter(k=>k.enabled).length}）· 接入地址 ${S.mcp_url} · 允许目录 ${(S.allowed_roots_info||[]).map(r=>r.path+(r.user_readable?'（普通档可读）':'（普通档不可读）')+(r.note?'['+r.note+']':'')).join(', ')} · 服务白名单 ${(S.service_allowlist||[]).join(', ')}`;
let ip=document.getElementById('ipreset');ip.innerHTML='';
for(let k in S.presets){let o=document.createElement('option');o.value=k;
o.textContent=S.presets[k].label;ip.appendChild(o)}
renderAudit();renderTabs();renderInvites();renderUsers();if(curTab==='board')loadBoard()}
function cfgBlock(id,cfg,curl,note,fresh){return '<div class="cfg" id="cfg-'+id+'">'+
(note?'<div class="mut">'+esc(note)+'</div>':'')+
'<pre>'+esc(JSON.stringify(cfg,null,2))+'</pre>'+
'<div class="rowbtns">'+(fresh
?'<button onclick="copyCfg(\''+id+'\')">复制接入配置（含真实钥匙）</button>'
:'<button onclick="rotateAndCopy(\''+id+'\')">轮换并复制配置（旧钥匙立即失效）</button>')+
'<button class="ghost" onclick="copyCurl(\''+id+'\')">复制 curl 示例</button></div>'+
'<pre>'+esc(curl)+'</pre></div>'}
let CFG={};
function toggleCfg(id){document.getElementById('cfg-'+id).classList.toggle('open')}
function copyCfg(id){copyText(JSON.stringify(CFG[id].cfg,null,2),'接入配置')}
function keyName(id){let k=(S.keys||[]).find(x=>x.id===id);return k?k.name:id}
async function rotateAndCopy(id){let name=keyName(id);
if(!confirm('轮换「'+name+'」并复制完整配置？旧钥匙立即失效，持有人必须换上复制出的新配置。'))return;
let d=await api('/panel/api/rotate','POST',{id});
if(d.key){showNewKey(d,'「'+name+'」已轮换，旧钥匙已失效');
await copyText(JSON.stringify(d.client_config,null,2),'含新钥匙的接入配置');
toast('已轮换并复制完整配置，旧钥匙立即失效')}
else toast(d.error||'轮换失败');
let keep=document.getElementById('newkey').innerHTML;await load();
document.getElementById('newkey').innerHTML=keep}
function copyCurl(id){copyText(CFG[id].curl,'curl 示例')}
function renderAudit(){let h='<table><tr><th>时间</th><th>钥匙</th><th>工具</th><th>结果</th><th>详情</th></tr>';
for(let a of S.audit.slice().reverse())h+='<tr><td>'+esc(a.ts)+'</td><td>'+esc(a.key||'-')+
'</td><td>'+esc(a.tool)+'</td><td class="'+(a.ok?'ok':'bad')+'">'+(a.ok?'成功':'拒绝/失败')+
'</td><td class="mut">'+esc(a.detail||'')+'</td></tr>';
document.getElementById('audit').innerHTML=h+'</table>'}
async function enable(id,val){let d=await api('/panel/api/enable','POST',{id,value:val});
toast(d.message||'已更新');load()}
function showNewKey(d,title,target){CFG[d.id]={cfg:d.client_config,curl:d.curl_example};
document.getElementById(target||'newkey').innerHTML='<p class="ok">'+esc(title)+
'（只显示这一次，请存入安全位置；下面配置已带真实钥匙，复制直接丢给 Agent）：</p>'+
'<pre>'+esc(d.key)+'</pre>'+cfgBlock(d.id,d.client_config,d.curl_example,'',true);
document.getElementById('cfg-'+d.id).classList.add('open')}
async function quickKey(section){let pre=section==='remote'?'qr':'qb';
let d=await api('/panel/api/keys','POST',{section,
name:document.getElementById(pre+'-name').value,owner:document.getElementById(pre+'-owner').value,
preset:document.getElementById(pre+'-preset').value,days:+document.getElementById(pre+'-days').value});
if(d.key){showNewKey(d,'密钥已生成，已进用户管理 · 权限摘要：'+(d.summary||''),pre+'-newkey');toast('密钥已生成')}
else toast(d.error||'生成失败');
let keep=document.getElementById(pre+'-newkey').innerHTML;await load();showTab(section);
document.getElementById(pre+'-newkey').innerHTML=keep;
let cfgEl=document.getElementById('cfg-'+d.id);if(cfgEl)cfgEl.classList.add('open')}
async function rotateKey(id){let name=keyName(id);
if(!confirm('轮换「'+name+'」的钥匙？旧钥匙立即失效，持有人必须换上新配置。'))return;
let d=await api('/panel/api/rotate','POST',{id});
if(d.key){showNewKey(d,'「'+name+'」已轮换，旧钥匙已失效');toast('轮换完成，旧钥匙立即失效')}
else toast(d.error||'轮换失败');
let keep=document.getElementById('newkey').innerHTML;await load();
document.getElementById('newkey').innerHTML=keep}

async function createInvite(){let d=await api('/panel/api/invites','POST',
{team:document.getElementById('iteam').value,preset:document.getElementById('ipreset').value,

days:+document.getElementById('idays').value,max_uses:+document.getElementById('iuses').value,
link_days:+document.getElementById('ilinkdays').value});
if(d.ok){document.getElementById('newinvite').innerHTML='<p class="ok">邀请链接（只显示这一次）：</p><pre>'+esc(d.link)+'</pre><button onclick="copyText(\''+d.link+'\',\'邀请链接\')">复制链接</button>';toast('邀请已生成')}
else toast(d.error||'生成失败');
let keep=document.getElementById('newinvite').innerHTML;await load();showTab('board','invite');
document.getElementById('newinvite').innerHTML=keep}
function renderInvites(){let h='<table><tr><th>团队</th><th>角色</th><th>钥匙天数</th><th>已用/上限</th><th>链接到期</th><th>状态</th><th>操作</th></tr>';
for(let v of (S.invites||[]))h+='<tr><td>'+esc(v.team)+'</td><td>'+esc(S.role_labels[v.role]||v.role)+
'</td><td>'+v.days+'</td><td>'+v.used+'/'+v.max_uses+'</td><td>'+
(v.invite_expires_at?new Date(v.invite_expires_at*1000).toLocaleDateString():'-')+
'</td><td>'+esc(v.status)+'</td><td>'+(v.status==='active'?
'<button class="ghost" onclick="revokeInvite(\''+v.id+'\')">撤销邀请</button>':'')+'</td></tr>';
document.getElementById('invites').innerHTML=h+'</table>'}
async function revokeInvite(id){let d=await api('/panel/api/invite-revoke','POST',{id});
toast(d.message||'已撤销');await load();showTab('board','invite')}
async function extendKey(id){let days=prompt('续期天数','7');if(!days)return;
let d=await api('/panel/api/key-extend','POST',{id,days:+days});
toast(d.message||d.error||'已续期');load()}
async function revokeKey(id){if(!confirm('撤销这把钥匙？立即失效。'))return;
let d=await api('/panel/api/key-revoke','POST',{id});
toast(d.message||'已撤销');load()}
let curTab='remote',curSub='chat',curCh='chat';
let BOARD_SUBS=[['chat','聊天'],['invite','邀请链接'],['audit','审计']];
function renderTabs(){let tabs=S.sections||[{id:'remote',label:'远程服务器',desc:''},{id:'board',label:'留言板',desc:''}];
let h='';
for(let x of tabs){h+='<button class="side-btn '+(curTab===x.id?'on':'')+'" aria-pressed="'+(curTab===x.id)+
'" onclick="showTab(\''+x.id+'\')">'+esc(x.label)+'<small>'+esc(x.desc||'')+'</small></button>';
if(x.id==='board'&&curTab==='board')h+=BOARD_SUBS.map(y=>'<button class="side-sub '+(curSub===y[0]?'on':'')+
'" aria-pressed="'+(curSub===y[0])+'" onclick="showTab(\'board\',\''+y[0]+'\')">'+y[1]+'</button>').join('')}
document.getElementById('tabs').innerHTML=h;showTab(curTab,curSub)}
function showTab(tab,sub){curTab=tab;if(sub)curSub=sub;
document.querySelectorAll('[data-tab]').forEach(e=>e.style.display=e.dataset.tab===tab?'block':'none');
document.querySelectorAll('[data-sub]').forEach(e=>e.style.display=e.dataset.sub===curSub?'block':'none');
if(S)renderSidebarState();
if(tab==='board'&&curSub==='chat')loadBoard()}
function renderSidebarState(){let tabs=S.sections||[];
let h='';for(let x of tabs){h+='<button class="side-btn '+(curTab===x.id?'on':'')+'" aria-pressed="'+(curTab===x.id)+
'" onclick="showTab(\''+x.id+'\')">'+esc(x.label)+'<small>'+esc(x.desc||'')+'</small></button>';
if(x.id==='board'&&curTab==='board')h+=BOARD_SUBS.map(y=>'<button class="side-sub '+(curSub===y[0]?'on':'')+
'" aria-pressed="'+(curSub===y[0])+'" onclick="showTab(\'board\',\''+y[0]+'\')">'+y[1]+'</button>').join('')}
document.getElementById('tabs').innerHTML=h}
async function saveBoardProjects(id){let v=document.getElementById('bp-'+id).value.split(',').map(x=>x.trim()).filter(Boolean);
let d=await api('/panel/api/board-projects','POST',{id,projects:v});toast(d.message||d.error||'已保存');await load();showTab('users')}
async function saveInviteLimits(id){let d=await api('/panel/api/invite-limits','POST',
{id,max_uses:+document.getElementById('lim-uses').value,max_days:+document.getElementById('lim-days').value,
max_link_days:+document.getElementById('lim-link').value,max_total_uses:+document.getElementById('lim-total').value,max_depth:+document.getElementById('lim-depth').value});toast(d.message||'已保存');
await load();showTab('users')}
let curUser='',curModule='';
function modulePresetLabel(k,mod){let order=[['full','完全'],['collab','普通'],['readonly','只读'],['disabled','禁用']];
let cur=order.find(x=>modulePresetMatches(k,mod,x[0]==='disabled'?{scopes:{}}:S.presets[x[0]]));
return cur?cur:['custom','自定义']}
let userSearch='';
function renderUsers(){let box=document.getElementById('user-list');if(!box)return;
let q=(userSearch||'').trim().toLowerCase();
let all=S.users||[];
let list=q?all.filter(u=>((u.owner||'')+' '+(u.name||'')+' '+(u.team||'')).toLowerCase().includes(q)):all;
let cnt=document.getElementById('user-count');if(cnt)cnt.textContent=q?('找到 '+list.length+' / '+all.length+' 个用户'):(all.length+' 个用户');
if(!all.length){box.innerHTML='<p class="mut">暂无用户，先在板块生成密钥或发邀请。</p>';renderUserDetail();return}
if(!list.length){box.innerHTML='<p class="mut">没有匹配「'+esc(userSearch)+'」的用户，换个关键词试试。</p>';renderUserDetail();return}
box.innerHTML='<div class="user-grid">'+list.map(u=>{let k=S.keys.find(x=>x.id===u.id)||u;
let disp=u.owner||u.name;
let badges=(S.modules||[]).map(m=>{let pr=modulePresetLabel(k,m.id);
let short={remote:'远程',board:'留言'}[m.id]||m.label;
return '<span class="badge '+pr[0]+'">'+esc(short)+' · '+pr[1]+'</span>'}).join('');
return '<div class="user-card '+(curUser===u.id?'on':'')+'" role="button" tabindex="0" aria-pressed="'+(curUser===u.id)+'" title="'+esc(disp)+' · '+esc(u.name)+'" onclick="openUser(\''+u.id+'\')" onkeydown="if(event.key===\'Enter\'||event.key===\' \'){event.preventDefault();openUser(\''+u.id+'\')}"><div class="user-ava" style="background:'+senderColor(u.name)+'" aria-hidden="true">'+esc(String(disp).slice(0,1))+'</div><div class="user-main"><div class="user-name">'+esc(disp)+'</div><div>'+badges+'</div><div class="user-sub">'+(u.expires_at?'到期 '+new Date(u.expires_at*1000).toLocaleDateString():'长期有效')+(u.team?' · '+esc(u.team):'')+(u.enabled?'':' · <span class="bad">已停用</span>')+'</div></div></div>'}).join('')+'</div>';
renderUserDetail()}
function openUser(id){curUser=id;curModule='';renderUsers()}
function openModule(mod){curModule=mod;renderUserDetail()}
function backToModules(){curModule='';renderUserDetail()}
function modulePresetMatches(k,mod,pr){let tools=S.directions.filter(d=>d.section===mod).flatMap(d=>d.tools);
return tools.every(t=>!!k.tools[t]===!!pr.scopes[S.tool_scope[t]])}
function renderUserDetail(){let box=document.getElementById('user-detail');if(!box)return;
let k=S.keys.find(x=>x.id===curUser);
if(!k){box.innerHTML='';return}
let order=[['full','完全开放','风险高'],['collab','普通','风险中'],['readonly','只读','风险低'],['disabled','禁用','全关']];
CFG[k.id]={cfg:k.client_config,curl:k.curl_example};
let head='<div class="card"><div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap"><h2>'+esc(k.owner||k.name)+' 的权限规划</h2><p class="mut">钥匙 '+esc(k.name)+' · '+esc(S.role_labels[k.role])+(k.team?' · 团队 '+esc(k.team):'')+(k.expires_at?' · 到期 '+new Date(k.expires_at*1000).toLocaleDateString():' · 长期有效')+(k.enabled?'':' · 已停用')+'。先选要规划的模块，再进去做该模块的分级与开关；模块之间互不影响。</p></div><div class="rowbtns" style="justify-content:flex-end"><button onclick="toggleCfg(\''+k.id+'\')">接入配置</button><button class="ghost" onclick="rotateAndCopy(\''+k.id+'\')">轮换并复制配置</button><button class="ghost" onclick="enable(\''+k.id+'\','+(!k.enabled)+')">'+(k.enabled?'停用':'启用')+'</button><button class="ghost" onclick="extendKey(\''+k.id+'\')">续期</button><button class="ghost" onclick="revokeKey(\''+k.id+'\')">撤销钥匙</button></div></div>'+cfgBlock(k.id,k.client_config,k.curl_example,'已有钥匙只存哈希、明文找不回，下方是占位预览；轮换并复制生成新钥匙（旧的立即失效）。')+'</div>';
if(!curModule){box.innerHTML=head+'<div class="card"><div class="module-grid">'+(S.modules||[]).map(m=>{
let dirs=S.directions.filter(d=>d.section===m.id);let mt=dirs.flatMap(d=>d.tools);
let on=mt.filter(t=>k.tools[t]).length;
let cur=order.find(x=>modulePresetMatches(k,m.id,x[0]==='disabled'?{scopes:{}}:S.presets[x[0]]));
return '<div class="module-card"><h3>'+esc(m.label)+'</h3><p class="mut">'+esc(m.desc||'')+'</p><p>当前分级：<b>'+(cur?cur[1]:'自定义')+'</b> <span class="mut">已开 '+on+'/'+mt.length+' 个工具</span></p><button onclick="openModule(\''+m.id+'\')">进入'+esc(m.label)+'规划 →</button></div>'}).join('')+'</div></div>'+auditCard(k);return}
box.innerHTML=head+(S.modules||[]).filter(m=>m.id===curModule).map(m=>{let dirs=S.directions.filter(d=>d.section===m.id);
let mtools=dirs.flatMap(d=>d.tools);let anyOn=mtools.some(t=>k.tools[t]);
let isCustom=!order.some(x=>modulePresetMatches(k,m.id,x[0]==='disabled'?{scopes:{}}:S.presets[x[0]]));
return '<div class="card"><button class="ghost" onclick="backToModules()">← 返回选模块</button><h3>'+esc(m.label)+'规划</h3><p class="mut">'+esc(m.desc||'')+(isCustom?' · 当前：自定义':'')+'</p><div class="toolrow"><span><b>板块总开关</b> <span class="mut">关掉本板块全部工具</span></span><label class="sw"><input type="checkbox" '+(anyOn?'checked':'')+' aria-label="'+esc(m.label)+'总开关" onchange="moduleToggle(\''+k.id+'\',\''+m.id+'\',this.checked)"><span class="sl"></span></label></div><div class="preset-cards">'+
order.slice(0,3).map(x=>{let pr=S.presets[x[0]];let on=modulePresetMatches(k,m.id,pr);
let items=dirs.map(d=>{let inc=d.tools.filter(t=>pr.scopes[S.tool_scope[t]]);
return '<li class="'+(inc.length?'':'off')+'">'+esc(d.label)+'：'+(inc.length?inc.map(t=>esc(S.tool_labels[t]||t)).join('、'):'无')+'</li>'}).join('');
return '<button class="preset-card '+(on?'on':'')+'" aria-pressed="'+on+'" onclick="applyModulePreset(\''+k.id+'\',\''+x[0]+'\',\''+m.id+'\')"><b>'+x[1]+'</b> <span class="mut">'+x[2]+'</span><div class="mut">'+esc(pr.desc||'')+(on?' · 当前分级':'')+'</div><ul>'+items+'</ul></button>'}).join('')+'</div>'+dirs.map(d=>'<div class="dir-group"><h4>'+esc(d.label)+' <span class="mut">'+d.tools.filter(t=>k.tools[t]).length+'/'+d.tools.length+' 已开</span></h4>'+d.tools.map(name=>{let scope=S.tool_scope[name];
return '<div class="toolrow"><span><b>'+esc(S.tool_labels[name]||name)+'</b> <span class="mut">'+name+(k.scopes[scope]?'':'（scope 关着）')+'</span></span><label class="sw"><input type="checkbox" '+(k.tools[name]?'checked':'')+' aria-label="'+esc(S.tool_labels[name]||name)+'" onchange="userToolToggle(\''+k.id+'\',\''+name+'\',this.checked)"><span class="sl"></span></label></div>'}).join('')+'</div>').join('')+(m.id==='board'?'<div class="toolrow"><span><b>项目权限</b> <span class="mut">逗号分隔 slug，* 为全部，如 general,warp</span> <input id="bp-'+k.id+'" value="'+esc((k.board_projects||['*']).join(','))+'" style="width:200px"></span><button onclick="saveBoardProjects(\''+k.id+'\')">保存项目权限</button></div>':'')+(m.id==='board'?'<div class="toolrow"><span><b>邀请上限</b> <span class="mut">人数 <input id="lim-uses" type="number" value="'+k.invite_limits.max_uses+'" style="width:60px"> 钥匙天数 <input id="lim-days" type="number" value="'+k.invite_limits.max_days+'" style="width:60px"> 链接天数 <input id="lim-link" type="number" value="'+k.invite_limits.max_link_days+'" style="width:60px"> 总人数 <input id="lim-total" type="number" value="'+k.invite_limits.max_total_uses+'" style="width:60px"> 深度 <input id="lim-depth" type="number" value="'+k.invite_limits.max_depth+'" style="width:50px"></span></span><button onclick="saveInviteLimits(\''+k.id+'\')">保存上限</button></div>':'')+'</div>'}).join('')+auditCard(k)}
function auditCard(k){return '<div class="card"><h3>最近审计（该用户）</h3>'+((S.audit||[]).filter(a=>JSON.stringify(a).includes(k.name)).slice(-8).map(a=>'<div class="mut">'+esc(a.time||a.ts||'')+' '+esc(a.action||a.event||'')+' '+esc(a.detail||'')+'</div>').join('')||'<p class="mut">暂无</p>')+'</div>'}
async function moduleToggle(id,mod,val){await api('/panel/api/preset','POST',{id,preset:val?'collab':'disabled',section:mod});
toast(val?'板块已打开（普通分级）':'板块已禁用');await load();showTab('users')}
async function applyModulePreset(id,p,mod){let d=await api('/panel/api/preset','POST',{id,preset:p,section:mod});
toast(d.message||'已套用分级');await load();showTab('users')}
async function userToolToggle(id,tool,val){let d=await api('/panel/api/tool-toggle','POST',{id,tool,value:val});
toast(d.message||'已更新');await load();showTab('users')}
let boardTimer=null,lastBoardSeq=-1,curProject='general',boardProjects=[];
const SENDER_NAMES={xiaobai:'小白',qiqi:'柒柒',vv:'VV',panel:'面板'};
const SENDER_COLORS=['#2f9eef','#7a5af8','#e07a2f','#2fbf71','#e0527a','#19b8c9'];
function senderName(x){return SENDER_NAMES[x]||x||'未知'}
function senderColor(x){let h=0;for(let c of String(x||''))h=(h*31+c.charCodeAt(0))>>>0;return SENDER_COLORS[h%SENDER_COLORS.length]}
function fmtTime(ts){if(!ts)return '';let d=new Date(ts*1000),now=new Date();
let hm=d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
return d.toDateString()===now.toDateString()?hm:d.toLocaleDateString()+' '+hm}
async function loadBoard(force){let chs=[['chat','群聊'],['adopted','采纳'],['pitfalls','踩坑'],['announce','广播']];
document.getElementById('board-chs').innerHTML=chs.map(x=>'<button class="'+(curCh===x[0]?'on':'')+
'" aria-pressed="'+(curCh===x[0])+'" onclick="curCh=\''+x[0]+'\';lastBoardSeq=-1;loadBoard(true)">'+x[1]+'</button>').join('');
let pd=await api('/panel/api/board','POST',{action:'projects'});
if(pd.ok){boardProjects=pd.result.projects||[];
let sel=document.getElementById('board-project');
sel.innerHTML=boardProjects.map(x=>'<option value="'+esc(x.slug)+'"'+(x.slug===curProject?' selected':'')+'>'+esc(x.name||x.slug)+(x.unread?' ('+x.unread+'未读)':'')+'</option>').join('');
let pin=boardProjects.find(x=>x.slug===curProject);
renderMembers(pin);document.getElementById('project-pin').innerHTML=pin?('<b>'+esc(pin.name)+'</b> · 状态 '+esc(pin.status||'')+(pin.goal?' · 目标 '+esc(pin.goal):'')+((pin.links||[]).length?' · '+pin.links.map(l=>'<a href="'+esc(l)+'" target="_blank" rel="noopener">'+esc(l)+'</a>').join(' '):'')+((pin.adopted||[]).length?'<br>已采纳：'+pin.adopted.map(esc).join('；'):'')+'<br><span class="mut">接收：agent非常驻，定时轮询未读（5-10分钟）+增量拉取，重要提及webhook即时唤醒，ACK/已读游标确认。</span>'):''}
let ud=await api('/panel/api/board','POST',{action:'unread'});
let ub=document.getElementById('board-unread');
if(ud.ok&&ud.result.total>0){ub.style.display='';ub.textContent='● 未读 '+ud.result.total}else ub.style.display='none';
let d=await api('/panel/api/board','POST',{action:'list',channel:curCh,since:0,project:curProject});
let box=document.getElementById('board-msgs');
if(!d.ok){box.innerHTML='<div class="chat-empty">'+esc(d.error||'留言板不可用')+'</div>';return}
let msgs=(d.result&&d.result.messages)||[];
let maxSeq=msgs.length?msgs[msgs.length-1].seq:0;
if(!force&&maxSeq===lastBoardSeq)return;
let nearBottom=box.scrollHeight-box.scrollTop-box.clientHeight<140;
lastBoardSeq=maxSeq;
box.innerHTML=msgs.length?msgs.map(m=>{let me=['xiaobai','panel'].includes(m.sender);
let name=senderName(m.sender);
let meta='<div class="msgmeta"><b>'+esc(name)+'</b> · '+esc(fmtTime(m.ts))+' · #'+m.seq+
(m.type&&m.type!=='message'?' · '+esc(m.type==='proposal'?'提议':m.type):'')+
(m.ball_holder?' · 球在 '+esc(senderName(m.ball_holder)):'')+'</div>';
let inner=esc(m.body);
if(m.type==='proposal'){let v=m.votes||{approve:0,reject:0};
inner='<div class="bubble proposal-card"><span class="status-pill">提议 · '+esc(m.status||'pending')+'</span><div style="margin-top:8px">'+esc(m.body)+'</div>'+
'<div class="vote-bar"><button onclick="boardVote('+m.seq+',true)">赞成 '+v.approve+'</button>'+
'<button class="ghost" onclick="boardVote('+m.seq+',false)">反对 '+v.reject+'</button>'+
'<span class="mut">2 票赞成采纳，提议者自票不算</span></div></div>'}
else inner='<div class="bubble">'+inner+'</div>';
return '<div class="msgrow'+(me?' me':'')+'"><div class="avatar" style="background:'+senderColor(m.sender)+'" aria-hidden="true">'+esc(name.slice(0,1))+'</div><div class="msgmain">'+meta+inner+'</div></div>'}).join('')
:'<div class="chat-empty">这个频道还没有消息<br>在下面输入框发第一条吧</div>';
if(force||nearBottom)box.scrollTop=box.scrollHeight;api('/panel/api/board','POST',{action:'read',project:curProject}).catch(()=>{})}
function startBoardAuto(){if(boardTimer)clearInterval(boardTimer);
boardTimer=setInterval(()=>{if(curTab==='board'&&curSub==='chat'&&S)loadBoard()},5000)}
async function boardPost(){let inp=document.getElementById('board-body');let body=inp.value.trim();if(!body)return;
let type=document.getElementById('board-type').value;
let d=await api('/panel/api/board','POST',{action:'post',channel:type==='proposal'?'chat':curCh,body,type,project:curProject});
toast(d.ok?'已发送':(d.error||'发送失败'));if(d.ok)inp.value='';lastBoardSeq=-1;loadBoard(true)}
async function createProject(){let slug=document.getElementById('new-proj').value.trim();if(!slug)return;
let d=await api('/panel/api/board','POST',{action:'create_project',slug,name:slug});
toast(d.ok?'项目已建':'建项目失败 '+(d.error||''));if(d.ok){curProject=slug;document.getElementById('new-proj').value=''}lastBoardSeq=-1;loadBoard(true)}
function renderMembers(pin){let el=document.getElementById('board-members');if(!el)return;
let ms=(pin&&pin.members)||[];
el.innerHTML=ms.length?ms.map(m=>esc(m.agent)+'（'+({owner:'创建者',full:'完全',normal:'普通'}[m.role]||m.role)+'）'+(m.role==='owner'?'':' <button class="ghost" onclick="memberRemove(\''+esc(m.agent)+'\')">移出</button>')).join(' · '):'暂无成员记录（完全权限者建项目后拉人）'}
async function memberAdd(){let a=document.getElementById('member-agent').value.trim();if(!a)return;
let d=await api('/panel/api/board','POST',{action:'member_add',project:curProject,agent:a,role:document.getElementById('member-role').value});
toast(d.ok?'已拉进项目':'拉人失败 '+(d.error||''));if(d.ok)document.getElementById('member-agent').value='';lastBoardSeq=-1;loadBoard(true)}
async function memberRemove(a){let d=await api('/panel/api/board','POST',{action:'member_remove',project:curProject,agent:a});
toast(d.ok?'已移出':'移出失败 '+(d.error||''));lastBoardSeq=-1;loadBoard(true)}
async function boardVote(seq,approve){let d=await api('/panel/api/board','POST',{action:'vote',seq,approve});
toast(d.ok?'已投票':(d.error||'投票失败'));lastBoardSeq=-1;loadBoard(true)}
startBoardAuto();
load().catch(()=>show(false));
</script></body></html>
"""


def make_handler(srv):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "remote-mcp"
        sys_version = ""
        timeout = 30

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

        def read_json(self, limit=MAX_BODY):
            try:
                n = int(self.headers.get("Content-Length", 0))
            except (TypeError, ValueError):
                raise ValueError("invalid Content-Length")
            if n < 0 or n > limit:
                raise OverflowError(f"request body too large (limit {limit} bytes)")
            raw = self.rfile.read(n) if n else b"{}"
            self._body_len = len(raw)
            obj = json.loads(raw.decode() or "{}")
            if not isinstance(obj, dict):
                raise ValueError("json body must be an object")
            return obj

        def client_ip(self, cfg):
            if cfg.get("trust_proxy"):
                xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                if xff:
                    return xff
            return self.client_address[0] if self.client_address else "?"

        def panel_audit(self, cfg, action, detail="", ok=True):
            srv.audit(cfg, {"name": "panel-admin", "owner": "panel",
                            "role": "panel"}, action,
                      {"ip": self.client_ip(cfg)}, ok, detail=detail)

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

        def find_invite(self, cfg, token):
            digest = sha256_hex(token or "")
            for inv in cfg.get("invites", []):
                if hmac.compare_digest(digest, inv.get("token_hash", "")):
                    return inv
            return None

        def join_bucket(self, cfg, token, inv):
            # Invalid-token guessing: strict per-IP. Valid token (expired/
            # used/bound mismatch): lenient per IP+token, so an attacker
            # cannot weaponize the limiter against a legitimate holder.
            if inv:
                return ("valid", self.client_ip(cfg), sha256_hex(token or "")), 60
            return ("invalid", self.client_ip(cfg)), 10

        def join_rate_limited(self, cfg, token="", inv=None):
            bucket, limit = self.join_bucket(cfg, token, inv)
            now = time.time()
            with srv.login_lock:
                fails = [x for x in srv.join_fails.get(bucket, []) if now - x < 300]
                srv.join_fails[bucket] = fails
                return len([x for x in fails if now - x < 60]) >= limit

        def join_fail(self, cfg, token="", inv=None):
            bucket, _ = self.join_bucket(cfg, token, inv)
            with srv.login_lock:
                srv.join_fails.setdefault(bucket, []).append(time.time())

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
            m = re.match(r"^/join/([A-Za-z0-9_-]{20,})(/info)?$", self.path)
            if m:
                inv = self.find_invite(cfg, m.group(1))
                if self.join_rate_limited(cfg, m.group(1), inv):
                    return self.send_json(429, {"ok": False, "error": "too many attempts"})
                if m.group(2):
                    if not inv or invite_status(inv) != "active":
                        self.join_fail(cfg, m.group(1), inv)
                        return self.send_json(404, {"ok": False, "error": "invite invalid"})
                    return self.send_json(200, {"ok": True, "team": inv.get("team"),
                        "role": inv.get("role"),
                        "role_label": ROLE_LABELS.get(inv.get("role"), inv.get("role")),
                        "days": inv.get("days")},
                        {"Referrer-Policy": "no-referrer"})
                body = JOIN_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body); return
            if self.path == "/panel/api/state":
                if not self.panel_authed():
                    return self.send_json(401, {"error": "login required"})
                audit = []
                apath = cfg.get("audit_log", "audit.jsonl")
                if not os.path.isabs(apath):
                    apath = os.path.join(os.path.dirname(
                        os.path.abspath(srv.config.path)), apath)
                try:
                    with open(apath, "rb") as f:
                        f.seek(0, os.SEEK_END)
                        f.seek(max(0, f.tell() - 262144))
                        tail = f.read().decode("utf-8", "replace")
                    audit = []
                    for line in tail.splitlines()[-50:]:
                        try:
                            audit.append(json.loads(line))
                        except ValueError:
                            continue
                except OSError:
                    pass
                keys = []
                for k in cfg.get("keys", []):
                    ccfg, curl, _ = client_config(cfg, self.headers, k.get("name"))
                    keys.append({"id": k["id"], "name": k.get("name"),
                                 "owner": k.get("owner"), "role": k.get("role"),
                                 "enabled": k.get("enabled", True), "team": k.get("team"),
                                 "expires_at": k.get("expires_at"),
                                 "unix_user": cfg.get("unix_users", {}).get(k.get("role")),
                                 "scopes": effective_scopes(k), "tools": effective_tools(k),
                                 "invite_limits": invite_limits(k),
                                 "board_projects": k.get("board_projects") or ["*"],
                                 "client_config": ccfg, "curl_example": curl})
                return self.send_json(200, {
                    "version": VERSION, "keys": keys, "audit": audit,
                    "scopes": SCOPES, "scope_labels": SCOPE_LABELS,
                    "role_labels": ROLE_LABELS, "presets": PRESETS,
                    "ceilings": {r: sorted(c) for r, c in ROLE_CEILING.items()},
                    "directions": DIRECTIONS, "sections": SECTIONS, "modules": MODULES,
                    "users": [{"id": k["id"], "name": k.get("name"), "owner": k.get("owner"), "team": k.get("team"), "role": k.get("role"), "enabled": k.get("enabled", True), "expires_at": k.get("expires_at")} for k in cfg.get("keys", [])], "tool_labels": TOOL_LABELS,
                    "tool_scope": TOOL_SCOPE,
                    "invites": [public_invite(v) for v in cfg.get("invites", [])],
                    "board_configured": bool(cfg.get("board_tokens") or cfg.get("board_token")),
                    "admin_username": cfg.get("admin_username", "admin"),
                    "mcp_url": public_base_url(cfg, self.headers) + "/mcp",
                    "allowed_roots": cfg.get("allowed_roots"),
                    "allowed_roots_info": srv.allowed_roots_info(cfg),
                    "service_allowlist": cfg.get("service_allowlist")})
            return self.send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self.origin_ok():
                return self.send_json(403, {"error": "origin mismatch"})
            cfg = srv.config.load()
            if self.path == "/mcp":
                return self.handle_mcp(cfg)
            secure = "; Secure" if request_is_https(cfg, self.headers) else ""
            if self.path == "/panel/api/login":
                try:
                    body = self.read_json()
                except OverflowError as e:
                    return self.send_json(413, {"ok": False, "error": str(e)})
                except Exception:
                    return self.send_json(400, {"ok": False, "error": "invalid json"})
                ip = self.client_ip(cfg)
                now = time.time()
                with srv.login_lock:
                    fails = [t for t in srv.login_fails.get(ip, [])
                             if now - t < 300]
                    srv.login_fails[ip] = fails
                    locked = len([t for t in fails if now - t < 60]) >= 5
                if locked:
                    self.panel_audit(cfg, "panel_login", "rate limited", ok=False)
                    return self.send_json(429, {"ok": False,
                        "error": "too many failed logins, try again in a few minutes"})
                password = str(body.get("password", ""))
                user_ok = hmac.compare_digest(
                    str(body.get("username", "")).strip(),
                    str(cfg.get("admin_username", "admin")))
                pw_ok = verify_password(password, cfg.get("admin_password_hash", ""))
                if user_ok and pw_ok:
                    with srv.login_lock:
                        srv.login_fails.pop(ip, None)
                    if not str(cfg.get("admin_password_hash", "")).startswith("pbkdf2_sha256$"):
                        cfg["admin_password_hash"] = hash_password(password)
                        srv.config.save(cfg)  # upgrade legacy hash in place
                    try:
                        ttl = float(cfg.get("session_ttl_hours", 12))
                    except (TypeError, ValueError):
                        ttl = 12
                    ttl = min(max(ttl, 0.0005), 168) * 3600
                    token = secrets.token_urlsafe(32)
                    # prune expired sessions, cap table size
                    srv.sessions = {t: e for t, e in srv.sessions.items()
                                    if e > now}
                    if len(srv.sessions) >= 20:
                        srv.sessions.pop(min(srv.sessions, key=srv.sessions.get))
                    srv.sessions[token] = now + ttl
                    self.panel_audit(cfg, "panel_login", "success")
                    return self.send_json(200, {"ok": True}, {
                        "Set-Cookie": (f"rmcp_admin={token}; HttpOnly; Path=/; "
                                       f"SameSite=Strict; Max-Age={int(ttl)}{secure}")})
                with srv.login_lock:
                    srv.login_fails.setdefault(ip, []).append(now)
                self.panel_audit(cfg, "panel_login", "failed", ok=False)
                return self.send_json(200, {"ok": False})
            if self.path == "/panel/api/logout":
                # Works even with an expired session: kill it server-side
                # and clear the cookie, so refresh stays on the login page.
                token = self.session_token()
                if token:
                    srv.sessions.pop(token, None)
                return self.send_json(200, {"ok": True}, {
                    "Set-Cookie": "rmcp_admin=; HttpOnly; Path=/; "
                                  f"SameSite=Strict; Max-Age=0{secure}"})
            m = re.match(r"^/join/([A-Za-z0-9_-]{20,})$", self.path)
            if m:
                inv0 = self.find_invite(cfg, m.group(1))
                if self.join_rate_limited(cfg, m.group(1), inv0):
                    return self.send_json(429, {"ok": False, "error": "too many attempts"})
                try:
                    body = self.read_json()
                except Exception:
                    return self.send_json(400, {"ok": False, "error": "invalid json"})
                name = str(body.get("name") or "").strip()[:80]
                if not name:
                    self.join_fail(cfg, m.group(1), inv0)
                    return self.send_json(400, {"ok": False, "error": "name required"})
                with srv.invite_lock:  # atomic consume: max_uses cannot race
                    cfg = srv.config.load()
                    inv = self.find_invite(cfg, m.group(1))
                    if inv and inv.get("bound_name") and name != inv["bound_name"]:
                        self.join_fail(cfg, m.group(1), inv)
                        srv.audit(cfg, {"name": "invite", "owner": name, "role": "invite"},
                                  "invite_join", {"ip": self.client_ip(cfg)}, False,
                                  detail="bound name mismatch")
                        return self.send_json(404, {"ok": False,
                            "error": "邀请链接无效、已过期或已被用完"})
                    if not inv or invite_status(inv) != "active":
                        self.join_fail(cfg, m.group(1), inv)
                        srv.audit(cfg, {"name": "invite", "owner": name, "role": "invite"},
                                  "invite_join", {"ip": self.client_ip(cfg)}, False,
                                  detail="invalid/expired/used/revoked")
                        return self.send_json(404, {"ok": False,
                            "error": "邀请链接无效、已过期或已被用完"})
                    preset = PRESETS.get(inv.get("preset"), PRESETS["readonly"])
                    plain = "rmcp_" + secrets.token_urlsafe(32)
                    expires = time.time() + int(inv.get("days", 7)) * 86400
                    if inv.get("key_expires_cap"):
                        expires = min(expires, float(inv["key_expires_cap"]))
                    key = {"id": secrets.token_hex(6), "name": name,
                           "owner": name, "team": inv.get("team"),
                           "role": inv.get("role") or preset["role"],
                           "scopes": inv.get("scopes") or
                               {s: bool(preset["scopes"].get(s)) for s in SCOPES},
                           "tools": inv.get("tools") or {},
                           "key_hash": sha256_hex(plain), "enabled": True,
                           "expires_at": expires, "rate_per_min": 120,
                           "invite_id": inv.get("id"),
                           "invited_by": inv.get("created_by"),
                           "invited_by_id": inv.get("created_by_id"),
                           "invite_limits": inv.get("invite_limits") or dict(INVITE_LIMIT_DEFAULTS),
                           "invite_chain_ids": inv.get("created_by_chain_ids") or [],
                           "invite_chain": inv.get("created_by_chain") or []}
                    cfg.setdefault("keys", []).append(key)
                    inv["used"] = int(inv.get("used", 0)) + 1
                    srv.config.save(cfg)
                srv.audit(cfg, {"name": name, "owner": name, "role": key["role"]},
                          "invite_join", {"ip": self.client_ip(cfg)}, True,
                          detail=(f"team={inv.get('team')} days={inv.get('days')} "
                                  f"chain={'>'.join(inv.get('created_by_chain') or [])}>{name}"))
                ccfg, curl, _ = client_config(cfg, self.headers, name, plain)
                return self.send_json(200, {"ok": True, "key": plain,
                    "team": inv.get("team"), "expires_at": expires,
                    "client_config": ccfg, "curl_example": curl},
                    {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
            if self.path.startswith("/panel/api/"):
                if not self.panel_authed():
                    return self.send_json(401, {"error": "login required"})
                return self.handle_panel(cfg)
            return self.send_json(404, {"error": "not found"})

        def handle_panel(self, cfg):
            try:
                body = self.read_json()
            except OverflowError as e:
                return self.send_json(413, {"error": str(e)})
            except Exception:
                return self.send_json(400, {"error": "invalid json"})
            keys = cfg.setdefault("keys", [])

            def find(kid):
                return next((k for k in keys if k["id"] == kid), None)

            if self.path == "/panel/api/keys":
                section = body.get("section") or body.get("module")
                if section and section not in MODULE_SCOPES:
                    return self.send_json(400, {"error": "unknown module"})
                if section and body.get("preset") not in ("full", "collab", "readonly"):
                    return self.send_json(400, {"error": "unknown preset"})
                preset = PRESETS.get(body.get("preset", "readonly"), PRESETS["readonly"])
                try:
                    rate = int(body.get("rate_per_min", 120))
                    exp = body.get("expires_at")
                    if exp is not None:
                        exp = float(exp)
                    elif int(body.get("days") or 0) > 0:
                        if int(body["days"]) > 3650:
                            raise ValueError("days out of range")
                        exp = time.time() + int(body["days"]) * 86400
                except (TypeError, ValueError):
                    return self.send_json(400, {"error": "rate_per_min/expires_at must be numeric"})
                if not 1 <= rate <= 10000:
                    return self.send_json(400, {"error": "rate_per_min out of range"})
                plain = "rmcp_" + secrets.token_urlsafe(32)
                if section:  # 板块快速生成：只含本板块，其他板块全关
                    mscopes = MODULE_SCOPES[section]
                    scopes = {s: bool(preset["scopes"].get(s)) and s in mscopes
                              for s in SCOPES}
                    mtools = {t for d in DIRECTIONS if d["section"] == section
                              for t in d["tools"]}
                    tools = {t: bool(preset["scopes"].get(sc)) and t in mtools
                             for t, sc in TOOL_SCOPE.items()}
                else:
                    scopes = {s: bool(preset["scopes"].get(s)) for s in SCOPES}
                    tools = {t: bool(preset["scopes"].get(sc))
                             for t, sc in TOOL_SCOPE.items()}
                key = {"id": secrets.token_hex(6),
                       "name": str(body.get("name") or "key")[:80],
                       "owner": str(body.get("owner") or "")[:80],
                       "role": preset["role"], "scopes": scopes, "tools": tools,
                       "module": section or "", "preset": body.get("preset", "readonly"),
                       "key_hash": sha256_hex(plain), "enabled": True,
                       "expires_at": exp, "rate_per_min": rate}
                keys.append(key)
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_create_key",
                                 f"{key['name']} role={key['role']} module={section or 'all'} preset={key['preset']}")
                ccfg, curl, _ = client_config(cfg, self.headers, key["name"], plain)
                return self.send_json(200, {"ok": True, "key": plain, "id": key["id"],
                                            "section": section or "", "preset": key["preset"],
                                            "summary": "、".join(TOOL_LABELS.get(t, t) for t, on in tools.items() if on) or "无工具",
                                            "client_config": ccfg, "curl_example": curl})
            if self.path == "/panel/api/invites":
                team = str(body.get("team") or "").strip()[:80]
                if not team:
                    return self.send_json(400, {"error": "team required"})
                preset = PRESETS.get(body.get("preset", "readonly"))
                if not preset:
                    return self.send_json(400, {"error": "unknown preset"})
                try:
                    days = int(body.get("days", 7)); uses = int(body.get("max_uses", 1))
                    link_days = int(body.get("link_days", 7))
                except (TypeError, ValueError):
                    return self.send_json(400, {"error": "days/max_uses/link_days must be numeric"})
                if not (1 <= days <= 3650 and 1 <= uses <= 400 and 1 <= link_days <= 365):
                    return self.send_json(400, {"error": "days/max_uses/link_days out of range"})
                role, scopes, tools = preset["role"], \
                    {s: bool(preset["scopes"].get(s)) for s in SCOPES}, {}
                tmpl = find(body.get("template_key_id")) if body.get("template_key_id") else None
                if body.get("template_key_id") and not tmpl:
                    return self.send_json(404, {"error": "template key not found"})
                if tmpl:  # copy allocation template from an existing key
                    role = tmpl.get("role", role)
                    scopes = {s: bool(tmpl.get("scopes", {}).get(s)) for s in SCOPES}
                    tools = dict(tmpl.get("tools") or {})
                token = secrets.token_urlsafe(32)
                inv = {"id": secrets.token_hex(6), "token_hash": sha256_hex(token),
                       "team": team, "preset": body.get("preset", "readonly"),
                       "role": role, "scopes": scopes, "tools": tools,
                       "days": days, "max_uses": uses, "used": 0,
                       "created_at": time.time(), "created_by": "panel",
                       "created_by_chain": ["panel"], "created_by_chain_ids": [],
                       "bound_name": str(body.get("bound_name") or "").strip()[:80],
                       "invite_limits": dict(INVITE_LIMIT_DEFAULTS),
                       "invite_expires_at": time.time() + link_days * 86400,
                       "revoked": False}
                with srv.invite_lock:
                    cfg = srv.config.load()
                    cfg.setdefault("invites", []).append(inv)
                    srv.config.save(cfg)
                self.panel_audit(cfg, "panel_create_invite",
                                 f"team={team} role={role} days={days} uses={uses}")
                link = public_base_url(cfg, self.headers) + "/join/" + token
                return self.send_json(200, {"ok": True, "link": link,
                                            "invite": public_invite(inv)})
            if self.path == "/panel/api/invite-revoke":
                with srv.invite_lock:
                    cfg = srv.config.load()
                    inv = next((v for v in cfg.get("invites", [])
                                if v.get("id") == body.get("id")), None)
                    if not inv:
                        return self.send_json(404, {"error": "invite not found"})
                    cascade = cascade_revoke(cfg, root_invite_ids=[inv["id"]])
                    srv.config.save(cfg)
                self.panel_audit(cfg, "panel_revoke_invite",
                                 f"{inv.get('team')} cascade={cascade}")
                return self.send_json(200, {"ok": True, "cascade": cascade,
                    "message": "邀请已撤销，链接与下游钥匙立即失效"})
            key = find(body.get("id"))
            if not key and self.path != "/panel/api/board":
                return self.send_json(404, {"error": "key not found"})
            if self.path == "/panel/api/invite-limits":
                try:
                    lim = {"max_uses": int(body.get("max_uses", 5)),
                           "max_days": int(body.get("max_days", 30)),
                           "max_link_days": int(body.get("max_link_days", 30)),
                           "max_total_uses": int(body.get("max_total_uses", 20)),
                           "max_depth": int(body.get("max_depth", 3))}
                except (TypeError, ValueError):
                    return self.send_json(400, {"error": "invite limits must be numeric"})
                if not (1 <= lim["max_uses"] <= 400 and 1 <= lim["max_days"] <= 3650
                        and 1 <= lim["max_link_days"] <= 365
                        and 1 <= lim["max_total_uses"] <= 400
                        and 1 <= lim["max_depth"] <= 10):
                    return self.send_json(400, {"error": "invite limits out of range"})
                key["invite_limits"] = lim
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_invite_limits",
                                 f"{key.get('name')} {lim}")
                return self.send_json(200, {"ok": True, "invite_limits": lim,
                    "message": f"{key['name']} 的邀请上限已保存"})
            if self.path == "/panel/api/tool-toggle":
                tool = body.get("tool")
                if tool not in TOOL_SCOPE:
                    return self.send_json(400, {"error": "unknown tool"})
                key.setdefault("tools", {})[tool] = bool(body.get("value"))
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_tool_toggle",
                                 f"{key.get('name')} {tool}={bool(body.get('value'))}")
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 的「{TOOL_LABELS.get(tool, tool)}」"
                    f"{'已打开' if body.get('value') else '已关闭'}，下一次调用立即生效"})
            if self.path == "/panel/api/board-projects":
                projs = body.get("projects")
                if not isinstance(projs, list) or not projs:
                    return self.send_json(400, {"error": "projects 须为非空列表，如 [\"general\",\"proj-a\"] 或 [\"*\"]"})
                key["board_projects"] = [str(x) for x in projs]
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_board_projects",
                                 f"{key.get('name')} {key['board_projects']}")
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 项目权限已设为 {key['board_projects']}，立即生效"})
            if self.path == "/panel/api/board":
                tokens = cfg.get("board_tokens") or {}
                token = (cfg.get("board_panel_token") or cfg.get("board_token")
                         or next(iter(tokens.values()), ""))
                if not token:
                    return self.send_json(200, {"ok": False, "error":
                        "留言板未配置：config 填 board_tokens/board_token 后刷新"})
                fake_key = {"name": "__panel__"}
                cfg2 = dict(cfg); cfg2["board_token"] = token
                act = body.get("action")
                try:
                    if act == "list":
                        r = srv.tool_board_list(cfg2, fake_key, body)
                    elif act == "post":
                        r = srv.tool_board_post(cfg2, fake_key, body)
                        self.panel_audit(cfg, "panel_board_post",
                                         str(body.get("channel")))
                    elif act == "projects":
                        r = srv.tool_board_projects(cfg2, fake_key, body)
                    elif act == "unread":
                        r = srv.tool_board_unread(cfg2, fake_key, body)
                    elif act == "read":
                        r = srv.tool_board_read(cfg2, fake_key, body)
                    elif act == "create_project":
                        r = srv._board(cfg2, fake_key, "POST", "/api/projects", body)
                        self.panel_audit(cfg, "panel_board_project", str(body.get("slug")))
                    elif act == "project_info":
                        r = srv._board(cfg2, fake_key, "POST", "/api/projects/info", body)
                    elif act == "members":
                        r = srv._board(cfg2, fake_key, "GET",
                            "/api/projects/members?project=" + quote(str(body.get("project") or "general")))
                    elif act == "member_add":
                        r = srv._board(cfg2, fake_key, "POST", "/api/projects/members", body)
                        self.panel_audit(cfg, "panel_board_member_add", f"{body.get('project')}:{body.get('agent')}")
                    elif act == "member_remove":
                        r = srv._board(cfg2, fake_key, "POST", "/api/projects/members/remove", body)
                        self.panel_audit(cfg, "panel_board_member_remove", f"{body.get('project')}:{body.get('agent')}")
                    elif act == "vote":
                        r = srv.tool_board_vote(cfg2, fake_key, body)
                        self.panel_audit(cfg, "panel_board_vote",
                                         f"seq={body.get('seq')}")
                    else:
                        return self.send_json(400, {"error": "unknown board action"})
                except ToolError as e:
                    return self.send_json(200, {"ok": False, "error": str(e)})
                return self.send_json(200, {"ok": True, "result": r})
            if self.path == "/panel/api/rotate":
                plain = "rmcp_" + secrets.token_urlsafe(32)
                key["key_hash"] = sha256_hex(plain)
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_rotate_key", str(key.get("name")))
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
                self.panel_audit(cfg, "panel_toggle",
                                 f"{key.get('name')} {scope}={bool(body.get('value'))}")
                state = "已打开" if body.get("value") else "已关闭"
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 的「{SCOPE_LABELS[scope]}」{state}，下一次调用立即生效"})
            if self.path == "/panel/api/preset":
                preset = PRESETS.get(body.get("preset"))
                if body.get("preset") == "disabled" and body.get("section"):
                    preset = {"role": key.get("role"), "scopes": {}}
                if not preset:
                    return self.send_json(400, {"error": "unknown preset"})
                section = body.get("section")
                if section:  # 用户详情单模块分级：只动该模块工具/scope
                    if section not in {m["id"] for m in MODULES}:
                        return self.send_json(400, {"error": "unknown module"})
                    tools = [t for d in DIRECTIONS if d["section"] == section
                             for t in d["tools"]]
                    key.setdefault("tools", {}).update(
                        {t: bool(preset["scopes"].get(TOOL_SCOPE[t])) for t in tools})
                    key.setdefault("scopes", {}).update(
                        {TOOL_SCOPE[t]: bool(preset["scopes"].get(TOOL_SCOPE[t]))
                         for t in tools})
                else:
                    key["role"] = preset["role"]
                    key["scopes"] = {s: bool(preset["scopes"].get(s)) for s in SCOPES}
                    # 一键分级同步小开关：每个工具跟随其 scope 的预设值
                    key["tools"] = {t: bool(preset["scopes"].get(sc))
                                    for t, sc in TOOL_SCOPE.items()}
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_preset",
                                 f"{key.get('name')} preset={body.get('preset')}")
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 已套用「{preset['label']}」预设，立即生效"})
            if self.path == "/panel/api/key-extend":
                try:
                    days = int(body.get("days", 7))
                except (TypeError, ValueError):
                    return self.send_json(400, {"error": "days must be numeric"})
                if not 1 <= days <= 3650:
                    return self.send_json(400, {"error": "days out of range"})
                base = max(time.time(), float(key.get("expires_at") or 0))
                key["expires_at"] = base + days * 86400
                key["enabled"] = True
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_extend_key",
                                 f"{key.get('name')} +{days}d")
                return self.send_json(200, {"ok": True, "expires_at": key["expires_at"],
                    "message": f"{key['name']} 已续期 {days} 天"})
            if self.path == "/panel/api/key-revoke":
                with srv.invite_lock:
                    cfg = srv.config.load()
                    key = next((k for k in cfg.get("keys", [])
                                if k["id"] == body.get("id")), None)
                    if not key:
                        return self.send_json(404, {"error": "key not found"})
                    key["enabled"] = False
                    key["revoked_at"] = time.time()
                    cascade = cascade_revoke(cfg, root_key_ids=[key["id"]])
                    srv.config.save(cfg)
                self.panel_audit(cfg, "panel_revoke_key",
                                 f"{key.get('name')} cascade={cascade}")
                return self.send_json(200, {"ok": True, "cascade": cascade,
                    "message": f"{key['name']} 已撤销，其下游钥匙与邀请一并失效"})
            if self.path == "/panel/api/enable":
                key["enabled"] = bool(body.get("value"))
                srv.config.save(cfg)
                self.panel_audit(cfg, "panel_enable",
                                 f"{key.get('name')} enabled={key['enabled']}")
                return self.send_json(200, {"ok": True, "message":
                    f"{key['name']} 已{'启用' if key['enabled'] else '停用'}，立即生效"})
            return self.send_json(404, {"error": "not found"})

        # ---------- MCP ----------
        def handle_mcp(self, cfg):
            key = srv.authenticate(cfg, self.headers.get("Authorization", ""))
            if not key:
                return self.send_json(401, {"error": "invalid or disabled key"})
            try:
                req = self.read_json(limit=MAX_UPLOAD_BODY)
            except OverflowError as e:
                return self.send_json(413, {"error": str(e)})
            except Exception:
                return self.send_json(400, {"error": "invalid json"})
            method, rid = req.get("method", ""), req.get("id")
            if not isinstance(method, str):
                return self.send_json(400, {"error": "invalid method"})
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
                if not isinstance(params, dict):
                    return self.send_json(400, {"error": "invalid params"})
                name, args = params.get("name", ""), params.get("arguments") or {}
                if not isinstance(name, str) or not isinstance(args, dict):
                    return self.send_json(400, {"error": "invalid tool call"})
                if name != "upload" and getattr(self, "_body_len", 0) > MAX_BODY:
                    return self.send_json(413, {"error":
                        f"request body too large (limit {MAX_BODY} bytes; upload excepted)"})
                if not srv.tool_sem.acquire(blocking=False):
                    return self.rpc(rid, {
                        "content": [{"type": "text",
                                     "text": "server busy: concurrency limit"}],
                        "structuredContent": {"error": "concurrency limit"},
                        "isError": True})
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
                finally:
                    srv.tool_sem.release()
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
