#!/usr/bin/env python3
"""remote-mcp 终端面板（本地 CLI）— T-082

SSH 进服务器后一条命令操作：查看状态、重置面板 admin 密码、列钥匙、
轮换钥匙、开关钥匙功能。仅本地文件操作，不开端口、不连网络。
config 原子写 + 时间戳备份，操作写审计日志（与面板同一 audit.jsonl 格式）。
未知命令退出码 2。简体中文菜单 + 非交互参数双模式。

用法：
  rmcp_cli.py [--config 路径]            进入中文菜单
  rmcp_cli.py status                     版本/监听/服务状态
  rmcp_cli.py passwd                     交互重置 admin 密码
  rmcp_cli.py keys                       列钥匙（掩码，不回显明文）
  rmcp_cli.py rotate <钥匙名或id>        轮换钥匙（新明文只显示一次）
  rmcp_cli.py toggle <钥匙名或id> <scope> on|off
"""
import base64
import getpass
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time

VERSION = "2.2.1"  # 与 bin/remote_mcp.py 对齐；部署时以现网版本为准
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
    "sensitive_view": "看敏感配置", "board_read": "留言板看帖",
    "board_write": "留言板发帖", "board_vote": "留言板投票",
    "board_admin": "留言板完全权限", "invite_create": "邀请生成链接",
    "invite_list": "邀请查看", "invite_renew": "邀请续期",
    "invite_revoke": "邀请撤销",
}
ROLE_LABELS = {"root": "root 管理员", "user": "普通用户", "readonly": "只读观察"}


def sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def hash_password(password):
    """与 remote_mcp.py 完全一致：pbkdf2_sha256$200000$salt$dk。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return "pbkdf2_sha256$200000$%s$%s" % (
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def find_config(explicit=None):
    cands = []
    if explicit:
        cands.append(explicit)
    if os.environ.get("REMOTE_MCP_CONFIG"):
        cands.append(os.environ["REMOTE_MCP_CONFIG"])
    here = os.path.dirname(os.path.abspath(__file__))
    cands += [os.path.join(here, "config.json"),
              os.path.join(here, "..", "config.json"),
              "/root/catmi/remote-mcp/config.json"]
    for c in cands:
        if c and os.path.exists(c):
            return os.path.abspath(c)
    return os.path.abspath(cands[0]) if cands else None


def load_cfg(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_cfg(path, cfg):
    """时间戳备份 + 原子写（0600），与面板 Config.save 同口径。"""
    if os.path.exists(path):
        bak = "%s.bak-%s-%06d" % (path, time.strftime("%Y%m%d-%H%M%S"),
                                  int((time.time() % 1) * 1_000_000))
        shutil.copy2(path, bak)
        os.chmod(bak, 0o600)
    else:
        bak = None
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return bak


def audit(path, cfg, action, detail="", ok=True):
    """写同一 audit.jsonl，格式与面板 panel_audit 一致。"""
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
             "key": "terminal-cli", "owner": "local", "role": "panel",
             "tool": action, "params": {}, "ok": ok,
             "detail": str(detail)[:300], "exit_code": None, "ms": 0}
    apath = cfg.get("audit_log", "audit.jsonl")
    if not os.path.isabs(apath):
        apath = os.path.join(os.path.dirname(os.path.abspath(path)), apath)
    try:
        fd = os.open(apath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def find_key(cfg, ident):
    keys = cfg.get("keys", [])
    for k in keys:
        if k.get("id") == ident or k.get("name") == ident:
            return k
    return None


def fmt_exp(ts):
    if not ts:
        return "永不过期"
    left = int(ts - time.time())
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    return "%s（%s）" % (when, "已过期" if left < 0 else "剩 %d 天" % (left // 86400))


def cmd_status(path, cfg):
    print("remote-mcp 终端面板")
    print("  版本（CLI 对齐）: %s" % VERSION)
    print("  配置文件: %s" % path)
    print("  监听: %s:%s" % (cfg.get("bind", "127.0.0.1"), cfg.get("port", 8798)))
    print("  面板账号: %s" % cfg.get("admin_username", "admin"))
    keys = cfg.get("keys", [])
    print("  钥匙: %d 把（启用 %d）" % (len(keys), sum(1 for k in keys if k.get("enabled", True))))
    svc = os.environ.get("REMOTE_MCP_SERVICE", "remote-mcp")
    try:
        r = subprocess.run(["systemctl", "is-active", svc],
                           capture_output=True, text=True, timeout=5)
        print("  服务 %s: %s" % (svc, r.stdout.strip() or "未知"))
    except Exception:
        print("  服务 %s: 无法查询（无 systemctl）" % svc)
    return 0


def cmd_passwd(path, cfg, new_password=None):
    if new_password is None:
        new_password = getpass.getpass("输入新 admin 密码: ")
        again = getpass.getpass("再输一次确认: ")
        if new_password != again:
            print("两次输入不一致，未修改。", file=sys.stderr)
            return 1
    if len(new_password) < 8:
        print("密码至少 8 位，未修改。", file=sys.stderr)
        return 1
    cfg["admin_password_hash"] = hash_password(new_password)
    bak = save_cfg(path, cfg)
    audit(path, cfg, "terminal_passwd", "admin password reset via terminal cli")
    print("admin 密码已重置，备份: %s" % bak)
    print("面板下一次登录即用新密码（config 每请求重读，无需重启）。")
    return 0


def cmd_keys(path, cfg):
    keys = cfg.get("keys", [])
    if not keys:
        print("（无钥匙）")
        return 0
    for k in keys:
        on = [s for s in SCOPES if k.get("scopes", {}).get(s)]
        print("- %s (id=%s) 角色=%s 状态=%s 到期=%s" % (
            k.get("name"), k.get("id"),
            ROLE_LABELS.get(k.get("role"), k.get("role")),
            "启用" if k.get("enabled", True) else "停用",
            fmt_exp(k.get("expires_at"))))
        print("    权限(%d): %s" % (len(on), "、".join(
            SCOPE_LABELS.get(s, s) for s in on) or "无"))
        print("    钥匙哈希: %s…（明文不可见）" % str(k.get("key_hash", ""))[:12])
    return 0


def cmd_rotate(path, cfg, ident):
    key = find_key(cfg, ident)
    if not key:
        print("找不到钥匙: %s" % ident, file=sys.stderr)
        return 1
    plain = "rmcp_" + secrets.token_urlsafe(32)
    key["key_hash"] = sha256_hex(plain)
    bak = save_cfg(path, cfg)
    audit(path, cfg, "terminal_rotate_key", str(key.get("name")))
    print("%s 已轮换，旧钥匙立即失效。备份: %s" % (key.get("name"), bak))
    print("新钥匙（只显示一次，请立即保存）: %s" % plain)
    return 0


def cmd_toggle(path, cfg, ident, scope, value):
    if scope not in SCOPES:
        print("未知功能: %s（可选: %s）" % (scope, ", ".join(SCOPES)), file=sys.stderr)
        return 2
    if value not in ("on", "off"):
        print("开关值须为 on 或 off", file=sys.stderr)
        return 2
    key = find_key(cfg, ident)
    if not key:
        print("找不到钥匙: %s" % ident, file=sys.stderr)
        return 1
    key.setdefault("scopes", {})[scope] = (value == "on")
    bak = save_cfg(path, cfg)
    audit(path, cfg, "terminal_toggle",
          "%s %s=%s" % (key.get("name"), scope, value == "on"))
    print("%s 的「%s」已%s，下一次调用立即生效。备份: %s" % (
        key.get("name"), SCOPE_LABELS[scope],
        "打开" if value == "on" else "关闭", bak))
    return 0


def menu(path, cfg):
    while True:
        print("\n=== remote-mcp 终端面板 ===")
        print("1) 查看状态  2) 重置 admin 密码  3) 列钥匙")
        print("4) 轮换钥匙  5) 开关钥匙功能    0) 退出")
        try:
            choice = input("请选择: ").strip()
        except EOFError:
            return 0
        if choice == "0":
            return 0
        elif choice == "1":
            cmd_status(path, cfg)
        elif choice == "2":
            cmd_passwd(path, cfg)
            cfg = load_cfg(path)
        elif choice == "3":
            cmd_keys(path, cfg)
        elif choice == "4":
            cmd_rotate(path, cfg, input("钥匙名或 id: ").strip())
            cfg = load_cfg(path)
        elif choice == "5":
            ident = input("钥匙名或 id: ").strip()
            scope = input("功能 scope（如 exec）: ").strip()
            value = input("on/off: ").strip()
            cmd_toggle(path, cfg, ident, scope, value)
            cfg = load_cfg(path)
        else:
            print("无效选择")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    explicit = None
    if argv[:1] == ["--config"]:
        if len(argv) < 2:
            print("--config 缺路径", file=sys.stderr)
            return 2
        explicit, argv = argv[1], argv[2:]
    path = find_config(explicit)
    if not path or not os.path.exists(path):
        print("找不到 config.json（可用 --config 指定）: %s" % path, file=sys.stderr)
        return 2
    cfg = load_cfg(path)
    if not argv:
        return menu(path, cfg)
    cmd, rest = argv[0], argv[1:]
    if cmd == "status" and not rest:
        return cmd_status(path, cfg)
    if cmd == "passwd" and not rest:
        return cmd_passwd(path, cfg)
    if cmd == "keys" and not rest:
        return cmd_keys(path, cfg)
    if cmd == "rotate" and len(rest) == 1:
        return cmd_rotate(path, cfg, rest[0])
    if cmd == "toggle" and len(rest) == 3:
        return cmd_toggle(path, cfg, rest[0], rest[1], rest[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
