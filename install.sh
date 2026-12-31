#!/usr/bin/env bash
# remote-mcp 一键安装 / 管理
# 一键安装（复制粘贴一条命令）:
#   bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/remote-mcp/main/install.sh)
# 已安装时再跑同一条命令进管理菜单（更新/状态/卸载保留/purge 全删）。
# 非交互: bash install.sh --install|--update|--status|--uninstall|--purge --yes
# 可覆盖环境变量:
#   REMOTE_MCP_DIR=/root/catmi/remote-mcp   安装目录
#   REMOTE_MCP_PORT=8798                    端口
#   REMOTE_MCP_BIND=0.0.0.0                 监听地址（只走隧道时改 127.0.0.1）
#   REMOTE_MCP_SERVICE=remote-mcp           systemd 服务名
#   REMOTE_MCP_REPO_RAW=...                 源码 raw 地址（默认 GitHub main）
# 未知命令退出码 2；任何一步失败立即停，不假成功。
# 更新/重装永不覆盖 config.json（钥匙/密码）与 audit.jsonl（审计）。
set -u

INSTALL_DIR="${REMOTE_MCP_DIR:-/root/catmi/remote-mcp}"
PORT="${REMOTE_MCP_PORT:-8798}"
BIND="${REMOTE_MCP_BIND:-0.0.0.0}"
SERVICE="${REMOTE_MCP_SERVICE:-remote-mcp}"
REPO_RAW="${REMOTE_MCP_REPO_RAW:-https://raw.githubusercontent.com/mi1314cat/remote-mcp/main}"
YES=0
CMD=""

die() { echo "❌ $*" >&2; exit 1; }
usage() {
  echo "用法: bash install.sh [--install|--update|--status|--uninstall|--purge] [--yes]"
  echo "不带参数: 未安装则一键安装，已安装则进管理菜单。"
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

check_env() {
  command -v python3 >/dev/null 2>&1 || die "没找到 python3，请先安装（apt install -y python3）"
  command -v systemctl >/dev/null 2>&1 || die "没找到 systemctl，本脚本需要 systemd 系统"
  command -v curl >/dev/null 2>&1 || die "没找到 curl，请先安装（apt install -y curl）"
  python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,8) else 1)' \
    || die "python3 版本太低，需要 3.8+"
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

fetch_asset() {  # 高清素材: 本地二进制优先，GitHub 上以 base64 文本存放、下载后解码
  local f="$1" dst="${INSTALL_DIR}/assets/$1"
  mkdir -p "$(dirname "$dst")"
  if [ -f "${SCRIPT_DIR}/assets/${f}" ]; then
    cp "${SCRIPT_DIR}/assets/${f}" "$dst" || die "复制素材 ${f} 失败"
  elif [ -f "${SCRIPT_DIR}/assets-b64/${f}.b64" ]; then
    base64 -d "${SCRIPT_DIR}/assets-b64/${f}.b64" > "$dst" || die "解码素材 ${f} 失败"
  elif [ -f "${SCRIPT_DIR}/assets-b64/${f}.b64.part01" ]; then
    cat "${SCRIPT_DIR}/assets-b64/${f}.b64".part* | base64 -d > "$dst" \
      || die "解码素材 ${f} 失败"
  else
    # 大素材在 GitHub 上分片存放（.b64.part01 起），逐片下载拼接解码
    local tmp="${dst}.b64tmp" i=1 part got=0
    : > "$tmp"
    while :; do
      part=$(printf '%s.b64.part%02d' "$f" "$i")
      if curl -fsSL "${REPO_RAW}/assets-b64/${part}" >> "$tmp" 2>/dev/null; then
        got=1; i=$((i+1))
      else
        break
      fi
    done
    if [ "$got" = 1 ]; then
      base64 -d "$tmp" > "$dst" || { rm -f "$tmp"; die "解码素材 ${f} 失败"; }
      rm -f "$tmp"
    else
      rm -f "$tmp"
      curl -fsSL "${REPO_RAW}/assets-b64/${f}.b64" | base64 -d > "$dst" \
        || die "下载素材 ${f} 失败（检查网络/GitHub 连通）"
    fi
  fi
  [ -s "$dst" ] || die "素材 ${f} 为空，安装中止"
}

sync_program() {
  fetch "bin/remote_mcp.py" "${INSTALL_DIR}/bin/remote_mcp.py"
  chmod +x "${INSTALL_DIR}/bin/remote_mcp.py"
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
  if command -v sudo >/dev/null 2>&1; then
    printf 'root ALL=(muse,mcp-ro) NOPASSWD: ALL\n' \
      > /etc/sudoers.d/remote-mcp
    chmod 440 /etc/sudoers.d/remote-mcp
    if command -v visudo >/dev/null 2>&1; then
      visudo -cf /etc/sudoers.d/remote-mcp >/dev/null \
        || { rm -f /etc/sudoers.d/remote-mcp; die "sudoers 配置校验失败，已撤销"; }
    fi
  else
    echo "⚠️ 没找到 sudo，exec 降权不可用（只读档仍靠工具白名单）"
  fi
}

write_unit() {
  cat > "/etc/systemd/system/${SERVICE}.service" <<EOF
[Unit]
Description=remote-mcp (MCP remote operations + permission panel)
After=network.target

[Service]
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/bin/remote_mcp.py --config ${INSTALL_DIR}/config.json
Restart=always
RestartSec=3
MemoryMax=256M
CPUQuota=50%
NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR} /root/catmi /home
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload || die "systemctl daemon-reload 失败"
}

health_check() {
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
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

cfg_port() {
  python3 -c "import json;print(json.load(open('${INSTALL_DIR}/config.json')).get('port',${PORT}))" 2>/dev/null || echo "$PORT"
}

do_install() {
  need_root; check_env
  echo "== remote-mcp 一键安装 =="
  echo "安装目录 ${INSTALL_DIR}，端口 ${PORT}，监听 ${BIND}"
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
    REMOTE_MCP_SERVICE_V="${SERVICE}" python3 - <<'PY' || die "写入安装配置失败"
import json, os
p = os.environ["REMOTE_MCP_CFG"]
cfg = json.load(open(p))
cfg["port"] = int(os.environ["REMOTE_MCP_PORT_V"])
cfg["bind"] = os.environ["REMOTE_MCP_BIND_V"]
cfg["use_sudo"] = True
cfg["allowed_roots"] = ["/root/catmi", "/home"]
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
  systemctl enable --now "${SERVICE}" >/dev/null 2>&1 \
    || die "服务启动失败，看日志: journalctl -u ${SERVICE} -n 50"
  health_check || die "健康检查失败，看日志: journalctl -u ${SERVICE} -n 50"
  local ip; ip="$(public_ip)"
  echo
  echo "✅ remote-mcp 安装完成并已启动"
  echo "面板地址: http://${ip}:${PORT}/"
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
      "url": "http://${ip}:${PORT}/mcp",
      "headers": { "Authorization": "Bearer ${first_key}" }
    }
  }
}
EOF
  fi
  echo
  echo "下一步: 打开面板登录 → 按需新建钥匙（协同/只读预设）→ 面板里复制接入配置发给对应 Agent。"
  echo "提醒: 现在是明文 HTTP，正式长期用请绑域名走隧道/HTTPS，不要裸公网长期暴露。"
}

do_update() {
  need_root; check_env
  [ -f "${INSTALL_DIR}/config.json" ] || die "没检测到已有安装（${INSTALL_DIR}），先 --install"
  local bak="${INSTALL_DIR}.bak-$(date +%Y%m%d%H%M%S)"
  cp -a "${INSTALL_DIR}" "$bak" || die "备份失败，更新中止"
  echo "已备份到 ${bak}"
  sync_program
  write_unit
  systemctl restart "${SERVICE}" || die "重启失败，从备份恢复: cp -a ${bak}/. ${INSTALL_DIR}/"
  PORT="$(cfg_port)"
  health_check || die "更新后健康检查失败，从备份恢复: cp -a ${bak}/. ${INSTALL_DIR}/ 后 systemctl restart ${SERVICE}"
  echo "✅ 更新完成，config/钥匙/审计原样保留"
}

do_status() {
  systemctl status "${SERVICE}" --no-pager || true
  [ -f "${INSTALL_DIR}/config.json" ] && PORT="$(cfg_port)"
  curl -fsS "http://127.0.0.1:${PORT}/healthz" && echo " <- healthz ok" \
    || echo "healthz FAILED（端口 ${PORT}）"
}

do_uninstall() {
  need_root
  systemctl disable --now "${SERVICE}" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/${SERVICE}.service"
  systemctl daemon-reload || true
  echo "✅ 已卸载服务；${INSTALL_DIR} 保留（config/钥匙/审计都在，重装可接续）"
}

do_purge() {
  need_root
  if [ "$YES" != "1" ]; then
    echo "⚠️ purge 将删除 ${INSTALL_DIR} 全部数据，所有钥匙立即失效，不可恢复。"
    read -rp "确认全删请输入 PURGE: " ans
    [ "$ans" = "PURGE" ] || { echo "已取消"; exit 0; }
  fi
  systemctl disable --now "${SERVICE}" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/${SERVICE}.service" /etc/sudoers.d/remote-mcp
  systemctl daemon-reload || true
  rm -rf "${INSTALL_DIR}"
  echo "✅ 已 purge：服务、配置、钥匙、审计全删（mcp-ro/muse 系统用户保留，未删）"
}

if [ -n "$CMD" ]; then
  case "$CMD" in
    --install) do_install ;;
    --update) do_update ;;
    --status) do_status ;;
    --uninstall) do_uninstall ;;
    --purge) do_purge ;;
  esac
  exit 0
fi

if [ ! -f "${INSTALL_DIR}/config.json" ]; then
  do_install
  exit 0
fi
echo "remote-mcp 已安装（${INSTALL_DIR}）"
echo "1) 更新（保留 config/钥匙/审计）"
echo "2) 查看状态"
echo "3) 重新启动服务"
echo "4) 卸载（保留数据）"
echo "5) purge 全删（二次确认）"
echo "0) 退出"
read -rp "选择: " choice
case "$choice" in
  1) do_update ;;
  2) do_status ;;
  3) need_root; systemctl restart "${SERVICE}" && echo "✅ 已重启" ;;
  4) do_uninstall ;;
  5) do_purge ;;
  0) exit 0 ;;
  *) usage; exit 2 ;;
esac
