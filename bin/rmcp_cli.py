#!/usr/bin/env python3
"""remote-mcp 终端面板（本地 CLI）— T-082

SSH 进服务器后一条命令操作：查看状态、重置面板 admin 密码、列钥匙、
轮换钥匙、开关钥匙功能。仅本地文件操作，不开端口、不连网络。
config 原子写 + 时间戳备份，操作写审计日志（与面板同一 audit.jsonl 格式）。
未知命令退出码 2。简体中文菜单 + 非交互参数双模式。

用法：
  rmcp_cli.py [--config 路径]            进入中文菜单
  rmcp_cli.py status                     版本/监听/服务状态
  rmcp_cli.py passwd                     重置密码（Y/N确认，生成/自设）
  rmcp_cli.py username [新账号]          查看/修改管理员账号（网页面板同步）
  rmcp_cli.py keys                       列钥匙（掩码，不回显明文）
  rmcp_cli.py rotate <钥匙名或id>        轮换钥匙（新明文只显示一次）
  rmcp_cli.py toggle <钥匙名或id> <scope> on|off
"""
import base64
import getpass
import hashlib
import json
import os
import re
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

# ---- catmi 面板风格（sing-box-core 式）----
_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
def _c(code, t): return ("\033[%sm%s\033[0m" % (code, t)) if _TTY else t
def green(t): return _c("32", t)
def red(t): return _c("31", t)
def yellow(t): return _c("33", t)
def bold(t): return _c("1", t)
def banner(title="remote-mcp 终端面板"):
    if _TTY: print("\033[2J\033[H", end="")
    print(green("  catmi.remote-mcp"))
    print(bold("  " + title))
    print(green("  " + "-" * 52))
def pause():
    try: input("按回车键返回...")
    except EOFError: pass
def ask_yn(prompt, default=False):
    hint = "(Y/n, 回车=Y)" if default else "(y/N, 回车=N)"
    while True:
        try: v = input("%s %s: " % (prompt, hint)).strip().lower()
        except EOFError: return False
        if v == "": return default
        if v in ("y", "yes"): return True
        if v in ("n", "no"): return False
        print(red("输入无效，请输入 y 或 n。"))
def ask_choice(prompt, lo, hi):
    while True:
        try: v = input("%s [%d-%d]: " % (prompt, lo, hi)).strip()
        except EOFError: return 0
        if v.isdigit() and lo <= int(v) <= hi: return int(v)
        print(red("输入无效：%s，请输入 %d-%d 的编号。" % (v, lo, hi)))
def svc_state():
    svc = os.environ.get("REMOTE_MCP_SERVICE", "remote-mcp")
    try:
        r = subprocess.run(["systemctl","is-active",svc],capture_output=True,text=True,timeout=5)
        return svc, (r.stdout.strip() or "未知")
    except Exception:
        return svc, "无法查询"
def status_block(path, cfg):
    svc, st = svc_state()
    keys = cfg.get("keys", [])
    ext = str(cfg.get("public_base_url") or "").strip() or "未设置（用域名/IP 反代入口）"
    rows = [("服务状态", green(st) if st=="active" else red(st)),
            ("面板版本", VERSION),
            ("监听地址", "%s:%s" % (cfg.get("bind","127.0.0.1"), cfg.get("port",8798))),
            ("外部入口", ext),
            ("管理员账号", cfg.get("admin_username","admin")),
            ("钥匙数量", "%d 把（启用 %d）" % (len(keys), sum(1 for k in keys if k.get("enabled",True)))),
            ("配置文件", path)]
    for k,v in rows: print("  %-10s %s" % (k, v))
    print(green("  " + "-" * 52))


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
    banner("查看状态")
    status_block(path, cfg)
    print("  说明: 密码以哈希保存，不可查看明文；忘记请在「账号管理」重置。")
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



def cmd_username(path, cfg, new_name=None):
    cur = cfg.get("admin_username", "admin")
    print("当前管理员账号: %s" % cur)
    if new_name is None:
        try: new_name = input("输入新账号（回车=取消，0=返回）: ").strip()
        except EOFError: return 0
        if new_name in ("", "0"):
            print("已取消，未修改。"); return 0
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", new_name):
        print(red("账号须为 2-32 位字母/数字/._-，未修改。"), file=sys.stderr); return 1
    if new_name == cur:
        print("账号未变化。"); return 0
    if not ask_yn("确认把账号 %s 改为 %s？网页面板下次登录用新账号" % (cur, new_name)):
        print("已取消，未修改。"); return 0
    cfg["admin_username"] = new_name
    bak = save_cfg(path, cfg)
    audit(path, cfg, "terminal_username", "admin username changed via terminal cli")
    print(green("账号已改为 %s，备份: %s" % (new_name, bak)))
    print("网页面板下一次登录即用新账号（config 每请求重读，无需重启）。")
    return 0

def cmd_passwd_menu(path, cfg):
    print(yellow("密码以哈希（pbkdf2）保存，无法查看明文，进服务器也看不到原密码。"))
    print("只能重置：重置后旧密码立即失效。")
    if not ask_yn("确认重置管理员密码？"):
        print("已取消，未修改。"); return 0
    print(green("  1)") + " 系统生成随机密码（明文只显示一次）")
    print(green("  2)") + " 自己设置密码")
    print(green("  0)") + " 返回")
    c = ask_choice("请选择", 0, 2)
    if c == 0: return 0
    if c == 1:
        pw = secrets.token_urlsafe(12)
        rc = cmd_passwd(path, cfg, pw)
        if rc == 0:
            print(bold("新密码（只显示一次，请立即保存）: %s" % pw))
            print("账号: %s" % cfg.get("admin_username","admin"))
        return rc
    return cmd_passwd(path, cfg)

def account_menu(path, cfg):
    while True:
        banner("账号管理")
        print("  管理员账号: %s" % cfg.get("admin_username","admin"))
        print("  密码状态: 已设置（哈希保存，不可查看明文）" if cfg.get("admin_password_hash") else red("  密码状态: 未设置"))
        print(green("  " + "-" * 52))
        print(green("  1)") + " 修改管理员账号")
        print(green("  2)") + " 重置管理员密码（生成/自设）")
        print(green("  0)") + " 返回")
        c = ask_choice("请输入选项", 0, 2)
        if c == 0: return cfg
        if c == 1: cmd_username(path, cfg)
        elif c == 2: cmd_passwd_menu(path, cfg)
        cfg = load_cfg(path); pause()

def cmd_keys(path, cfg):
    keys = cfg.get("keys", [])
    banner("钥匙列表")
    if not keys:
        print("  （无钥匙）"); return 0
    print("  %-4s %-16s %-12s %-6s %s" % ("编号","名称","角色","状态","到期"))
    print(green("  " + "-" * 52))
    for i,k in enumerate(keys,1):
        st = green("启用") if k.get("enabled",True) else red("停用")
        print("  %-4d %-16s %-12s %-6s %s" % (i, str(k.get("name"))[:16],
              ROLE_LABELS.get(k.get("role"), k.get("role")), st, fmt_exp(k.get("expires_at"))))
        on=[s for s in SCOPES if k.get("scopes",{}).get(s)]
        print("       权限(%d): %s" % (len(on), "、".join(SCOPE_LABELS.get(s,s) for s in on) or "无"))
    print("  共 %d 把。钥匙明文不可见，轮换后新明文只显示一次。" % len(keys))
    return 0

def pick_key(path, cfg, title):
    keys = cfg.get("keys", [])
    if not keys:
        print(yellow("（无钥匙）")); return None
    cmd_keys(path, cfg)
    n = ask_choice("选择钥匙编号（0=返回）", 0, len(keys))
    return None if n == 0 else keys[n-1]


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
        banner()
        status_block(path, cfg)
        print(green("  1)") + " 查看状态（入口/端口/版本）")
        print(green("  2)") + " 账号管理（改账号/重置密码）")
        print(green("  3)") + " 钥匙列表")
        print(green("  4)") + " 轮换钥匙（编号选择）")
        print(green("  5)") + " 开关钥匙功能（编号选择）")
        print(green("  0)") + " 退出")
        c = ask_choice("请输入选项", 0, 5)
        if c == 0: return 0
        elif c == 1: cmd_status(path, cfg); pause()
        elif c == 2: cfg = account_menu(path, cfg)
        elif c == 3: cmd_keys(path, cfg); pause()
        elif c == 4:
            k = pick_key(path, cfg, "轮换钥匙")
            if k and ask_yn("确认轮换「%s」？旧钥匙立即失效" % k.get("name")):
                cmd_rotate(path, cfg, k.get("id") or k.get("name")); cfg = load_cfg(path)
            pause()
        elif c == 5:
            k = pick_key(path, cfg, "开关功能")
            if k:
                for i,sc in enumerate(SCOPES,1):
                    on = k.get("scopes",{}).get(sc)
                    print("  %s %-14s %s" % (green("%2d)"%i), SCOPE_LABELS[sc], green("开") if on else red("关")))
                n = ask_choice("选择功能编号（0=返回）", 0, len(SCOPES))
                if n:
                    sc = SCOPES[n-1]; cur = bool(k.get("scopes",{}).get(sc))
                    if ask_yn("把「%s」的%s改为%s？" % (k.get("name"), SCOPE_LABELS[sc], "关" if cur else "开")):
                        cmd_toggle(path, cfg, k.get("id") or k.get("name"), sc, "off" if cur else "on")
                        cfg = load_cfg(path)
            pause()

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
        return cmd_passwd_menu(path, cfg)
    if cmd == "username" and len(rest) <= 1:
        return cmd_username(path, cfg, rest[0] if rest else None)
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
