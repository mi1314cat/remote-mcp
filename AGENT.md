# remote-mcp 接口契约（AGENT.md）

## 一键安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/remote-mcp/main/install.sh)
```

未安装自动装好并打印面板地址/账号密码/首把钥匙接入 JSON；
已安装进菜单（更新保留 config/钥匙/审计、状态、重启、卸载保留、
purge 全删二次确认）。未知命令退出 2。
环境变量覆盖：`REMOTE_MCP_DIR/PORT/BIND/SERVICE/REPO_RAW`，
默认 `/root/catmi/remote-mcp`、8798、`remote-mcp`；监听首次安装交互选择（仅本机 127.0.0.1 推荐/全部网卡 0.0.0.0）。

## 入口

- MCP：`POST /mcp`，Streamable HTTP，`Authorization: Bearer <钥匙>`。
  每把钥匙是一个 Agent 身份；权限每次调用实时读取，面板开关立即生效。
- 面板：`GET /`，管理员账号+密码登录（Cookie 会话，默认 12h），
  与 Agent 钥匙分离；右上角退出登录。
- 探活：`GET /healthz` 无鉴权，只回 `{ok, version}`。
- 监听安装时选择：仅本机 `127.0.0.1:8798`（推荐，反代/隧道接入）或全部网卡 `0.0.0.0:8798`（公网直连）；config 可改。

## 协议

JSON-RPC 2.0。`initialize` 协商 protocolVersion（基线 2025-03-26，
容忍 2025-06-18 / 2025-11-25）、`ping`、`tools/list`（只列本钥匙
有权工具，带 inputSchema 与 annotations）、`tools/call`
（structuredContent + text 双份，失败 `isError:true` 且 text 为人话
原因）、`notifications/*` 回 202、`GET /mcp` 回 405、Origin 与
Host 不一致回 403、错钥匙/停用/过期回 401。

## 权限契约

角色天花板：root 全部；user 除 `sensitive_view` 外全部；
readonly 仅 `view/logs/fs_read/exec_readonly`。有效权限 = 开关 ∩
天花板。工具→开关映射见服务端 `TOOL_SCOPE`。Agent 动手前先调
`security_rules` 自查边界；被拒时不要重试绕行，报告缺哪个开关。

## 工具契约（要点）

- `exec_readonly {argv:[...]}`：无 shell，命令+flag 双白名单，
  路径参数须在 allowed_roots 内；注入字符直接拒绝。
- `exec {argv:[...]}` 或 `{shell:"..."}`：shell 需 `exec_shell` 开关；
  改 sshd/防火墙/网络/用户管理黑名单对所有角色硬拦。
- `fs_read/fs_write/fs_edit/upload/download`：路径白名单 + realpath
  防穿越与 symlink 逃逸；敏感路径需 `sensitive_view`；读默认脱敏；
  写原子落盘，可带 sha256 校验；单文件上限 10MB。
- `service_status/journal_tail/service_restart`：unit 必须在
  `service_allowlist` 内；ssh/sshd 永不重启。
- 超时上限 exec 120s；输出截断 200KB 并标 `truncated`。

## 配置契约（config.json，0600）

`bind/port/admin_username/admin_password_hash/session_ttl_hours/
public_base_url/allowed_roots/service_allowlist/unix_users/use_sudo/
audit_log/keys[]`。keys 只存 `key_hash`（SHA-256），含
`name/owner/role/scopes/enabled/expires_at/rate_per_min`。
更新/重装不得覆盖 config.json；`--init` 已存在时拒绝覆盖。
一键安装默认：allowed_roots=`/home`（安装目录硬拒绝）、
service_allowlist=`[服务名]`、use_sudo=true、
unix_users=root/muse/mcp-ro（安装脚本建 muse 与 mcp-ro 并配
/etc/sudoers.d/remote-mcp 降权）。

## 审计契约

每次 tools/call 追加一行 JSONL：ts/key/owner/role/tool/params 摘要
（脱敏、大内容只记长度）/ok/detail/exit_code/ms。
永不记钥匙明文与文件内容。

## 素材契约

`assets/` 高清原图原视频禁止二次压缩；install.sh 安装/更新原样同步，
不覆盖 config/钥匙/审计。桌面海报主画面、手机视频淡入为既定行为，
改动须先实测清晰度。

1.0.4：nodes_view 开关（默认关）控制 node_links 工具，服务端扫描 config.node_link_dirs（默认 /root/catmi）下 links/share/node 的 .txt，只返回修复格式的节点链接与监听标注，审计不记链接内容；journal_tail 服务身份只读 service_allowlist 日志。

## 终端面板契约

bin/rmcp_cli.py 为本地终端面板（软链 rmcp-panel）：status/passwd/keys/rotate/toggle，
仅本地文件、不开端口，写操作备份 config+审计，永不回显钥匙明文（轮换只显示一次）。
