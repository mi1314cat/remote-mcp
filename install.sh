#!/usr/bin/env bash
# remote-mcp 一键安装 / 管理（版本 1.0.4）
# 一键安装（复制粘贴一条命令）:
#   bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/remote-mcp/main/install.sh)
# 首次安装会让用户选择监听方式：仅本机 127.0.0.1（推荐，反代域名/隧道接入）
# 或全部网卡 0.0.0.0（公网直连）。统一入口：无参运行时未安装则自动安装、
# 安装完成直接进面板；已安装则识别后直接进面板，不再先问安装。
# 非交互: bash install.sh --install|--update|--status|--uninstall|--purge --yes
# 可覆盖环境变量:
#   REMOTE_MCP_DIR=/root/catmi/remote-mcp   安装目录
#   REMOTE_MCP_PORT=8798                    端口
#   REMOTE_MCP_BIND=127.0.0.1               监听地址（设了就跳过安装时选择）
#   REMOTE_MCP_SERVICE=remote-mcp           systemd 服务名
#   REMOTE_MCP_REPO_RAW=...                 源码 raw 地址（默认 GitHub main）
# 未知命令退出码 2；任何一步失败立即停，不假成功。
# 更新/重装永不覆盖 config.json（钥匙/密码）与 audit.jsonl（审计）。
set -u

INSTALL_DIR="${REMOTE_MCP_DIR:-/root/catmi/remote-mcp}"
PORT="${REMOTE_MCP_PORT:-8798}"
BIND="${REMOTE_MCP_BIND:-127.0.0.1}"
BIND_SET="${REMOTE_MCP_BIND:+1}"
SERVICE="${REMOTE_MCP_SERVICE:-remote-mcp}"
REPO_RAW="${REMOTE_MCP_REPO_RAW:-https://raw.githubusercontent.com/mi1314cat/remote-mcp/main}"
# bin 代码完整性：发布时回填 bin/remote_mcp.py 的 sha256，拉取后强制校验
BIN_SHA256="c818475fbc6cd70d0d8ad31a846f09ef2aff5189d2e497b798097db7dbc5efe8"
YES=0
CMD=""

die() { echo "❌ $*" >&2; exit 1; }
usage() {
  echo "用法: bash install.sh [--install|--update|--status|--uninstall|--purge] [--yes]"
  echo "不带参数: 未安装则一键安装后直接进面板，已安装则直接进面板。"
}

for arg in "$@"; do
  case "$arg" in
    --install|--update|--status|--uninstall|--purge)
      [ -z "$CMD" ] || { usage; exit 2; }; CMD="$arg" ;;
    --yes|-y) YES=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

need_root() { [ "$(id -u)" = "0" ] || die "请用 root 运行（sudo bash ...）"; }

PYTHON_BIN=""
check_env() {
  command -v python3 >/dev/null 2>&1 || die "没找到 python3，请先安装（apt install -y python3）"
  PYTHON_BIN="$(command -v python3)"
  command -v systemctl >/dev/null 2>&1 || die "没找到 systemctl，本脚本需要 systemd 系统"
  command -v curl >/dev/null 2>&1 || die "没找到 curl，请先安装（apt install -y curl）"
  "$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info>=(3,8) else 1)' \
    || die "python3 版本太低，需要 3.8+"
}

# purge/删除前路径护栏: 安装目录解析为真实路径后，拒绝根目录、系统目录、
# 共享目录（如 /root/catmi 含其他项目）与过浅路径，防 rm -rf 误删。
guard_install_dir() {
  local real
  real="$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$INSTALL_DIR" 2>/dev/null)" \
    || die "安装目录路径无法解析: ${INSTALL_DIR}"
  case "$real" in
    /|/root|/root/catmi|/home|/etc|/usr|/usr/local|/var|/var/lib|/opt|/bin|/sbin|/lib|/lib64|/boot|/dev|/proc|/sys|/tmp|/srv|/mnt|/media)
      die "拒绝操作危险安装目录: ${real}（请把 REMOTE_MCP_DIR 设为专用子目录，如 /root/catmi/remote-mcp）" ;;
    /etc/*|/usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/boot/*|/dev/*|/proc/*|/sys/*)
      die "拒绝操作系统目录下的安装目录: ${real}（请设为专用子目录，如 /root/catmi/remote-mcp 或 /opt/remote-mcp）" ;;
  esac
  # 至少两级深度（/a/b），一级目录一律拒绝
  case "${real#/}" in
    */*) : ;;
    *) die "拒绝操作过浅的安装目录: ${real}（请设为专用子目录）" ;;
  esac
  INSTALL_DIR="$real"
}

# 健康检查探测地址: BIND 为通配地址时探回环，具体 IP 时探该 IP
probe_host() {
  case "$BIND" in
    0.0.0.0|::|"") echo "127.0.0.1" ;;
    *) echo "$BIND" ;;
  esac
}

cfg_get() {  # cfg_get <键> <默认值>
  python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get(sys.argv[2],sys.argv[3]))" \
    "${INSTALL_DIR}/config.json" "$1" "$2" 2>/dev/null || echo "$2"
}

# 端口占用预检: 已被占用且不是本服务在跑时直接拒绝，
# 防同端口旧实例让健康检查误判成功。
port_precheck() {
  if python3 -c 'import socket,sys
s=socket.socket(); s.settimeout(1)
sys.exit(0 if s.connect_ex((sys.argv[1],int(sys.argv[2])))==0 else 1)' \
      "$(probe_host)" "$PORT" 2>/dev/null; then
    if systemctl is-active --quiet "${SERVICE}" 2>/dev/null; then
      echo "端口 ${PORT} 已有本服务 ${SERVICE} 在跑，将重启接续。"
    else
      die "端口 ${PORT} 已被其他程序占用，请换端口（REMOTE_MCP_PORT=其他）或先停掉占用者"
    fi
  fi
}

# 源码来源: 脚本同目录有 bin/ 时用本地文件（克隆仓库时），
# 否则从 GitHub raw 下载（一键命令走这条）。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)"
fetch() {  # fetch <相对路径> <目标文件>
  local rel="$1" dst="$2"
  mkdir -p "$(dirname "$dst")"
  if [ -f "${SCRIPT_DIR}/${rel}" ]; then
    cp "${SCRIPT_DIR}/${rel}" "$dst" || die "复制 ${rel} 失败"
  else
    curl -fsSL "${REPO_RAW}/${rel}" -o "$dst" || die "下载 ${rel} 失败（检查网络/GitHub 连通）"
  fi
  [ -s "$dst" ] || die "${rel} 为空，安装中止"
}

# 素材清单: 文件名 -> "分片数 解码后sha256"（分片数 0 = 单个 .b64）
# 下载/解码后强制校验，截断或损坏直接中止，绝不假成功。
asset_meta() {
  case "$1" in
    whale.jpg)  echo "0 821fb383a71fed908b2f01ca6ff5fd6fa56385631362d50906824e0848a5e744" ;;
    dragon.jpg) echo "0 8c2a5ada6113f2fa7065b38ab88f878c4f2e3075655b64660b38a56c0a206a3f" ;;
    whale.mp4)  echo "6 0a6d59cb724b8dac035f098b7b6810a17340fb107c19458f35aa8588a1516ac4" ;;
    dragon.mp4) echo "7 0685b13c6cacc0d800f7686c26edc7ba19d9be02287536a81acfc16b72c8e39d" ;;
    *) die "未知素材 $1" ;;
  esac
}

verify_asset() {  # verify_asset <文件> <期望sha256> <素材名>
  local got
  got="$(python3 -c 'import hashlib,sys
h=hashlib.sha256()
with open(sys.argv[1],"rb") as fh:
    for chunk in iter(lambda: fh.read(1<<20), b""): h.update(chunk)
print(h.hexdigest())' "$1" 2>/dev/null)" || die "素材 $3 校验失败（无法读取）"
  [ "$got" = "$2" ] || die "素材 $3 完整性校验失败（下载截断或损坏），安装中止，请重试"
}

fetch_asset() {  # 高清素材: 本地二进制优先，GitHub 上以 base64 文本存放、下载后解码
  local f="$1" dst="${INSTALL_DIR}/assets/$1"
  local meta parts sha
  meta="$(asset_meta "$f")"; parts="${meta%% *}"; sha="${meta##* }"
  mkdir -p "$(dirname "$dst")"
  if [ -f "${SCRIPT_DIR}/assets/${f}" ]; then
    cp "${SCRIPT_DIR}/assets/${f}" "$dst" || die "复制素材 ${f} 失败"
  elif [ "$parts" -gt 0 ] && [ -f "${SCRIPT_DIR}/assets-b64/${f}.b64.part01" ]; then
    # 本地分片: 必须恰好清单片数，缺片/多片都中止
    local i part
    : > "${dst}.b64tmp"
    i=1
    while [ "$i" -le "$parts" ]; do
      part=$(printf '%s/assets-b64/%s.b64.part%02d' "$SCRIPT_DIR" "$f" "$i")
      [ -f "$part" ] || { rm -f "${dst}.b64tmp"; die "素材 ${f} 本地分片缺失 part${i}，安装中止"; }
      cat "$part" >> "${dst}.b64tmp" || { rm -f "${dst}.b64tmp"; die "读取素材分片失败"; }
      i=$((i+1))
    done
    base64 -d "${dst}.b64tmp" > "$dst" || { rm -f "${dst}.b64tmp"; die "解码素材 ${f} 失败"; }
    rm -f "${dst}.b64tmp"
  elif [ -f "${SCRIPT_DIR}/assets-b64/${f}.b64" ]; then
    base64 -d "${SCRIPT_DIR}/assets-b64/${f}.b64" > "$dst" || die "解码素材 ${f} 失败"
  elif [ "$parts" -gt 0 ]; then
    # 远程分片: 按清单片数逐片下载，任一片失败即中止（不靠失败判结束）
    local tmp="${dst}.b64tmp" i=1 part
    : > "$tmp"
    while [ "$i" -le "$parts" ]; do
      part=$(printf '%s.b64.part%02d' "$f" "$i")
      curl -fsSL "${REPO_RAW}/assets-b64/${part}" >> "$tmp" \
        || { rm -f "$tmp"; die "下载素材 ${f} 分片 ${i}/${parts} 失败，安装中止（检查网络后重试）"; }
      i=$((i+1))
    done
    base64 -d "$tmp" > "$dst" || { rm -f "$tmp"; die "解码素材 ${f} 失败"; }
    rm -f "$tmp"
  else
    curl -fsSL "${REPO_RAW}/assets-b64/${f}.b64" | base64 -d > "$dst" \
      || die "下载素材 ${f} 失败（检查网络/GitHub 连通）"
  fi
  [ -s "$dst" ] || die "素材 ${f} 为空，安装中止"
  verify_asset "$dst" "$sha" "$f"
}

sync_program() {
  fetch "bin/remote_mcp.py" "${INSTALL_DIR}/bin/remote_mcp.py"
  if [ -n "$BIN_SHA256" ]; then
    verify_asset "${INSTALL_DIR}/bin/remote_mcp.py" "$BIN_SHA256" "bin/remote_mcp.py"
  elif [ -f "${SCRIPT_DIR}/bin/remote_mcp.py" ]; then
    echo "⚠️ BIN_SHA256 未回填，本地源安装跳过代码校验（发布版必须回填）"
  else
    die "BIN_SHA256 未回填，远程拉取拒绝安装未校验代码"
  fi
  chmod +x "${INSTALL_DIR}/bin/remote_mcp.py"
  fetch "bin/rmcp_cli.py" "${INSTALL_DIR}/bin/rmcp_cli.py"
  chmod +x "${INSTALL_DIR}/bin/rmcp_cli.py"
  ln -sf "${INSTALL_DIR}/bin/rmcp_cli.py" /usr/local/bin/rmcp-panel 2>/dev/null || true
  # 高清登录素材原样同步，禁止二次压缩（压小全屏会糊）
  for f in whale.jpg dragon.jpg whale.mp4 dragon.mp4; do
    fetch_asset "$f"
  done
}

ensure_users() {
  # 只读档 = 真实 Unix 用户 mcp-ro（无 sudo、无登录 shell）
  id mcp-ro >/dev/null 2>&1 || useradd --system --no-create-home \
    --shell /usr/sbin/nologin mcp-ro || die "创建 mcp-ro 用户失败"
  # 普通用户档 = muse（不存在才建，不动已有账号）
  id muse >/dev/null 2>&1 || useradd --create-home \
    --shell /usr/sbin/nologin muse || die "创建 muse 用户失败"
  # sudo 降权配置: 服务以 root 运行，exec 按角色降到 muse/mcp-ro
  USE_SUDO=0
  if command -v sudo >/dev/null 2>&1; then
    USE_SUDO=1
    printf 'root ALL=(muse,mcp-ro) NOPASSWD: ALL\n' \
      > /etc/sudoers.d/remote-mcp
    chmod 440 /etc/sudoers.d/remote-mcp
    if command -v visudo >/dev/null 2>&1; then
      visudo -cf /etc/sudoers.d/remote-mcp >/dev/null \
        || { rm -f /etc/sudoers.d/remote-mcp; die "sudoers 配置校验失败，已撤销"; }
    fi
  else
    if [ "${REMOTE_MCP_ALLOW_NO_SUDO:-}" = "1" ]; then
      echo "⚠️ 没找到 sudo 且已显式允许：exec 对非 root 档将被禁用（fail-closed），文件工具非 root 档写操作拒绝"
    else
      die "没找到 sudo：分档降权依赖 sudo，请先安装（apt install -y sudo）后重试；确需无 sudo 运行请设 REMOTE_MCP_ALLOW_NO_SUDO=1（exec 非 root 档禁用）"
    fi
  fi
}
USE_SUDO=0

# systemd unit 值转义: % 是 specifier 须写 %%，引号/反斜杠转义，路径含空格靠引号
unit_q() {
  local s="$1"
  s="${s//%/%%}"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}

write_unit() {
  [ -n "$PYTHON_BIN" ] || PYTHON_BIN="$(command -v python3)"
  cat > "/etc/systemd/system/${SERVICE}.service" <<EOF
[Unit]
Description=remote-mcp (MCP remote operations + permission panel)
After=network.target

[Service]
ExecStart=$(unit_q "$PYTHON_BIN") $(unit_q "${INSTALL_DIR}/bin/remote_mcp.py") --config $(unit_q "${INSTALL_DIR}/config.json")
Restart=always
RestartSec=3
MemoryMax=256M
CPUQuota=50%
# NoNewPrivileges 必须为 false：exec/文件工具靠 sudo 降权到 muse/mcp-ro
NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=$(unit_q "${INSTALL_DIR}") /home
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload || die "systemctl daemon-reload 失败"
}

health_check() {
  local i host
  host="$(probe_host)"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS "http://${host}:${PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

public_ip() {
  curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null \
    || hostname -I 2>/dev/null | awk '{print $1}'
}

cfg_port() { cfg_get port "$PORT"; }
cfg_bind() { cfg_get bind "$BIND"; }

# 首次安装选监听方式：环境变量已指定、--yes 非交互、已有 config 时不问。
# bash <(curl ...) 时 stdin 是终端；curl | bash 时改从 /dev/tty 读。
choose_bind() {
  [ -n "$BIND_SET" ] && return 0
  [ "$YES" = "1" ] && return 0
  [ -f "${INSTALL_DIR}/config.json" ] && return 0
  local tty_in=""
  if [ -t 0 ]; then tty_in="/dev/stdin"
  elif (exec 3</dev/tty) 2>/dev/null; then tty_in="/dev/tty"
  else return 0; fi
  local ans=""
  while true; do
    echo "请选择监听方式（端口 ${PORT}）:"
    echo "  1) 仅本机 127.0.0.1（推荐：反代域名/隧道接入，端口不开公网）"
    echo "  2) 全部网卡 0.0.0.0（公网 IP:端口直连，明文 HTTP，仅测试）"
    printf "请输入 1 或 2 [1]: "
    IFS= read -r ans < "$tty_in" || ans=""
    case "$ans" in
      ""|1) BIND="127.0.0.1"; break ;;
      2) BIND="0.0.0.0"; break ;;
      *) echo "输入无效，请输入 1 或 2。" ;;
    esac
  done
  echo "已选择监听 ${BIND}:${PORT}"
}

do_install() {
  need_root; check_env; guard_install_dir
  echo "== remote-mcp 一键安装 =="
  choose_bind
  echo "安装目录 ${INSTALL_DIR}，端口 ${PORT}，监听 ${BIND}"
  # 已有 config 时以 config 的端口/监听为准再做占用预检
  if [ -f "${INSTALL_DIR}/config.json" ]; then
    PORT="$(cfg_port)"; BIND="$(cfg_bind)"
  fi
  port_precheck
  mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/assets" || die "创建安装目录失败"
  sync_program
  ensure_users
  local init_out="" admin_pw="" first_key=""
  if [ ! -f "${INSTALL_DIR}/config.json" ]; then
    init_out="$(python3 "${INSTALL_DIR}/bin/remote_mcp.py" \
      --config "${INSTALL_DIR}/config.json" --init)" \
      || die "生成初始配置失败"
    REMOTE_MCP_CFG="${INSTALL_DIR}/config.json" \
    REMOTE_MCP_PORT_V="${PORT}" REMOTE_MCP_BIND_V="${BIND}" \
    REMOTE_MCP_SUDO_V="${USE_SUDO}" \
    REMOTE_MCP_SERVICE_V="${SERVICE}" python3 - <<'PY' || die "写入安装配置失败"
import json, os
p = os.environ["REMOTE_MCP_CFG"]
cfg = json.load(open(p))
cfg["port"] = int(os.environ["REMOTE_MCP_PORT_V"])
cfg["bind"] = os.environ["REMOTE_MCP_BIND_V"]
cfg["use_sudo"] = os.environ.get("REMOTE_MCP_SUDO_V") == "1"
cfg["allowed_roots"] = ["/home"]
cfg["service_allowlist"] = [os.environ["REMOTE_MCP_SERVICE_V"]]
json.dump(cfg, open(p, "w"), ensure_ascii=False, indent=2)
os.chmod(p, 0o600)
PY
    admin_pw="$(printf '%s\n' "$init_out" | sed -n 's|.*admin panel login: admin / \([^ ]*\).*|\1|p')"
    first_key="$(printf '%s\n' "$init_out" | sed -n 's|.*shown once): \(rmcp_[^ ]*\).*|\1|p')"
    [ -n "$admin_pw" ] && [ -n "$first_key" ] || die "初始密码/钥匙生成异常，安装中止（config 已生成勿重复 --init）"
  else
    echo "已有 config.json，保留原钥匙与密码（不覆盖）。"
    PORT="$(cfg_port)"
  fi
  write_unit
  systemctl enable "${SERVICE}" >/dev/null 2>&1 || die "服务 enable 失败"
  systemctl restart "${SERVICE}" \
    || die "服务启动失败，看日志: journalctl -u ${SERVICE} -n 50"
  health_check || die "健康检查失败，看日志: journalctl -u ${SERVICE} -n 50"
  local ip; ip="$(public_ip)"
  local panel_url="http://${ip}:${PORT}/" mcp_url="http://${ip}:${PORT}/mcp"
  if [ "$BIND" = "127.0.0.1" ]; then
    panel_url="http://127.0.0.1:${PORT}/（仅本机，请用反代域名/隧道访问）"
    mcp_url="https://你的域名/mcp"
  fi
  echo
  echo "✅ remote-mcp 安装完成并已启动"
  echo "面板地址: ${panel_url}"
  if [ -n "$admin_pw" ]; then
    echo "面板账号: admin"
    echo "面板密码: ${admin_pw}   ← 只显示这一次，立刻保存"
    echo "首把钥匙（root 全权）: ${first_key}   ← 只显示这一次，立刻保存"
    echo
    echo "接入配置（复制丢给 Agent）:"
    cat <<EOF
{
  "mcpServers": {
    "remote-mcp-xiaobai": {
      "url": "${mcp_url}",
      "headers": { "Authorization": "Bearer ${first_key}" }
    }
  }
}
EOF
  fi
  echo
  echo "下一步: 打开面板登录 → 按需新建钥匙（协同/只读预设）→ 面板里复制接入配置发给对应 Agent。"
  if [ "$BIND" = "127.0.0.1" ]; then
    echo "提醒: 当前仅监听本机，把域名反代/隧道指向 http://127.0.0.1:${PORT} 后，用 https://你的域名/ 打开面板；接入配置里的「你的域名」换成实际域名。"
  else
    echo "提醒: 现在是明文 HTTP 且公网可达，正式长期用请绑域名走隧道/HTTPS，不要裸公网长期暴露。"
  fi
}

do_update() {
  need_root; check_env; guard_install_dir
  [ -f "${INSTALL_DIR}/config.json" ] || die "没检测到已有安装（${INSTALL_DIR}），先 --install"
  PORT="$(cfg_port)"; BIND="$(cfg_bind)"
  REMOTE_MCP_DIR_V="$INSTALL_DIR" python3 -c '
import json, os
d = os.environ["REMOTE_MCP_DIR_V"]
try:
    roots = json.load(open(os.path.join(d, "config.json"))).get("allowed_roots", [])
except Exception:
    roots = []
for r in roots:
    rr = os.path.realpath(r)
    if d == rr or d.startswith(rr.rstrip("/") + "/"):
        print("⚠️ allowed_roots 中的 %s 覆盖安装目录：新版已硬拒绝访问安装目录，仍建议收窄 allowed_roots" % r)
' || true
  local bak="${INSTALL_DIR}.bak-$(date +%Y%m%d%H%M%S)"
  cp -a "${INSTALL_DIR}" "$bak" || die "备份失败，更新中止"
  echo "已备份到 ${bak}"
  # 任一步失败自动回滚到备份并重启旧版，不留半更新状态
  if ! ( ensure_users && sync_program && write_unit \
         && systemctl restart "${SERVICE}" && health_check ); then
    echo "⚠️ 更新失败，自动回滚到备份 ${bak} ..." >&2
    cp -a "${bak}/." "${INSTALL_DIR}/" \
      && systemctl restart "${SERVICE}" \
      && health_check \
      && die "更新失败，已回滚旧版并恢复运行（备份保留在 ${bak}）"
    die "更新失败且自动回滚未完全成功，手动恢复: cp -a ${bak}/. ${INSTALL_DIR}/ 后 systemctl restart ${SERVICE}"
  fi
  ls -dt "${INSTALL_DIR}".bak-* 2>/dev/null | tail -n +4 | while read -r old; do rm -rf "$old"; done
  echo "✅ 更新完成，config/钥匙/审计原样保留（备份 ${bak}，仅保留最近 3 份）"
}

do_status() {
  local rc=0
  systemctl status "${SERVICE}" --no-pager || rc=1
  if [ -f "${INSTALL_DIR}/config.json" ]; then
    PORT="$(cfg_port)"; BIND="$(cfg_bind)"
  fi
  if curl -fsS "http://$(probe_host):${PORT}/healthz"; then
    echo " <- healthz ok"
  else
    echo "healthz FAILED（端口 ${PORT}）" >&2
    rc=1
  fi
  return "$rc"
}

do_uninstall() {
  need_root
  local fail=0
  systemctl disable --now "${SERVICE}" >/dev/null 2>&1 || fail=1
  rm -f "/etc/systemd/system/${SERVICE}.service" || fail=1
  [ ! -e "/etc/systemd/system/${SERVICE}.service" ] || fail=1
  systemctl daemon-reload || fail=1
  [ "$fail" = 0 ] || die "卸载未完全成功（服务停止/unit 删除/daemon-reload 有失败），请检查 systemctl status ${SERVICE}"
  echo "✅ 已卸载服务；${INSTALL_DIR} 保留（config/钥匙/审计都在，重装可接续）"
}

do_purge() {
  guard_install_dir
  need_root
  if [ "$YES" != "1" ]; then
    [ -t 0 ] || die "purge 需要交互确认；非交互请加 --yes"
    echo "⚠️ purge 将删除 ${INSTALL_DIR} 全部数据，所有钥匙立即失效，不可恢复。"
    read -rp "确认全删请输入 PURGE: " ans
    [ "$ans" = "PURGE" ] || { echo "已取消"; exit 0; }
  fi
  local fail=0
  systemctl disable --now "${SERVICE}" >/dev/null 2>&1 || fail=1
  rm -f "/etc/systemd/system/${SERVICE}.service" /etc/sudoers.d/remote-mcp || fail=1
  systemctl daemon-reload || fail=1
  rm -rf "${INSTALL_DIR}" || fail=1
  rm -rf "${INSTALL_DIR}".bak-* || fail=1
  [ ! -e "${INSTALL_DIR}" ] || fail=1
  [ "$fail" = 0 ] || die "purge 未完全成功，请手动检查 ${INSTALL_DIR} 与 systemctl status ${SERVICE}"
  echo "✅ 已 purge：服务、配置、钥匙、审计及更新备份全删（mcp-ro/muse 系统用户保留，未删）"
}

do_restart() {
  need_root; check_env
  if [ -f "${INSTALL_DIR}/config.json" ]; then
    PORT="$(cfg_port)"; BIND="$(cfg_bind)"
  fi
  systemctl restart "${SERVICE}" || die "重启失败，看日志: journalctl -u ${SERVICE} -n 50"
  health_check || die "重启后健康检查失败，看日志: journalctl -u ${SERVICE} -n 50"
  echo "✅ 已重启并健康"
}

# 面板入口（统一入口核心）：终端面板 + 管理菜单循环。
# stdin 是终端直接读；curl | bash 时改从 /dev/tty 读；无终端不挂起等待。
panel_tty() {
  if [ -t 0 ]; then echo "/dev/stdin"
  elif (exec 3</dev/tty) 2>/dev/null; then echo "/dev/tty"
  else echo ""; fi
}

do_terminal_panel() {
  [ -f "${INSTALL_DIR}/bin/rmcp_cli.py" ] \
    || die "终端面板文件缺失（${INSTALL_DIR}/bin/rmcp_cli.py），请先 --update 修复"
  python3 "${INSTALL_DIR}/bin/rmcp_cli.py" \
    --config "${INSTALL_DIR}/config.json"
}

do_panel_menu() {
  need_root
  local tty_in; tty_in="$(panel_tty)"
  if [ -z "$tty_in" ]; then
    echo "面板需要交互终端；非交互请用 --install/--update/--status/--uninstall/--purge --yes" >&2
    return 2
  fi
  local G="" R="" Y="" B="" N=""
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; B=$'\033[1m'; N=$'\033[0m'
  fi
  local choice="" yn=""
  while true; do
    [ -t 1 ] && clear 2>/dev/null || true
    echo "${G}  catmi.remote-mcp${N}"
    echo "${B}  remote-mcp 管理面板${N}"
    echo "${G}  ----------------------------------------------------${N}"
    local st="未知"
    st="$(systemctl is-active "$SERVICE" 2>/dev/null || echo 未运行)"
    if [ "$st" = "active" ]; then echo "  服务状态   ${G}${st}${N}"; else echo "  服务状态   ${R}${st}${N}"; fi
    echo "  安装目录   ${INSTALL_DIR}"
    echo "  监听端口   ${PORT}（以 config.json 为准）"
    echo "${G}  ----------------------------------------------------${N}"
    echo "${G}  1)${N} 终端面板（状态/账号/改密码/钥匙管理）"
    echo "${G}  2)${N} 更新（保留 config/钥匙/审计）"
    echo "${G}  3)${N} 查看状态"
    echo "${G}  4)${N} 重新启动服务"
    echo "${G}  5)${N} 卸载（保留数据）"
    echo "${G}  6)${N} purge 全删（二次确认）"
    echo "${G}  0)${N} 退出"
    printf "请输入选项 [0-6]: "
    IFS= read -r choice < "$tty_in" || return 0
    case "$choice" in
      1) do_terminal_panel ;;
      2) do_update ;;
      3) do_status || true
         printf "按回车键返回主菜单..."; IFS= read -r _ < "$tty_in" || return 0 ;;
      4) printf "确认重启服务？(y/N, 回车=N): "
         IFS= read -r yn < "$tty_in" || return 0
         case "$yn" in y|Y|yes) do_restart ;; *) echo "已取消。" ;; esac ;;
      5) printf "确认卸载（保留数据）？(y/N, 回车=N): "
         IFS= read -r yn < "$tty_in" || return 0
         case "$yn" in y|Y|yes) do_uninstall; return 0 ;; *) echo "已取消。" ;; esac ;;
      6) do_purge; return 0 ;;
      0) return 0 ;;
      "") echo "${R}输入无效，请输入 0-6 的编号。${N}" ;;
      *) echo "${R}输入无效：${choice}，请输入 0-6 的编号。${N}" ;;
    esac
  done
}

if [ -n "$CMD" ]; then
  case "$CMD" in
    --install) do_install ;;
    --update) do_update ;;
    --status) do_status ;;
    --uninstall) do_uninstall ;;
    --purge) do_purge ;;
  esac
  exit $?
fi

# 无参统一入口：未安装→自动安装→直接进面板；已安装→直接进面板。
# --yes 或无交互终端时只安装不进面板（大脚本非交互调用不挂起）。
if [ ! -f "${INSTALL_DIR}/config.json" ]; then
  do_install || exit $?
  if [ "$YES" = "1" ] || [ -z "$(panel_tty)" ]; then
    echo "安装完成。进面板: 重跑本脚本（无参）或 rmcp-panel"
    exit 0
  fi
  echo "安装完成，直接进入面板。"
fi
do_panel_menu
exit $?
