# remote-mcp

让 AI Agent 经 MCP 远程操作服务器，带可视化权限面板与动态权限。
Python 标准库零依赖，单文件服务，面向 1 核 1GB 小机。

## 一键安装

在服务器上复制粘贴这一条（root 运行），自动配置好一切：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/remote-mcp/main/install.sh)
```

脚本自动完成：检测 python3/systemd/curl → 下载程序与高清登录素材 →
安装到 `/root/catmi/remote-mcp` → 建只读用户 `mcp-ro` 与普通用户 `muse`
并配 sudo 降权 → 生成面板管理员密码与首把 root 钥匙（只显示一次）→
写 systemd 服务并启动 → 健康检查 → 打印面板地址、账号密码与可直接
复制给 Agent 的 `mcpServers` 接入 JSON。

装完只需：保存密码与钥匙 → 打开面板登录 → 按需新建钥匙 → 面板里
复制接入配置发给对应 Agent。

已安装时再跑同一条命令进管理菜单：更新（保留 config/钥匙/审计）/
查看状态/重启/卸载（保留数据）/purge 全删（二次确认）。
非交互：`bash install.sh --install|--update|--status|--uninstall|--purge --yes`；
未知命令退出码 2，失败立即停不假成功。

可覆盖（环境变量，全部可改不硬编码）：
`REMOTE_MCP_DIR` 安装目录、`REMOTE_MCP_PORT` 端口（默认 8798）、
`REMOTE_MCP_BIND` 监听（首次安装交互选择：仅本机 127.0.0.1 推荐/全部网卡 0.0.0.0；设了环境变量或 --yes 则跳过选择）、
`REMOTE_MCP_SERVICE` 服务名。

> 提醒：默认明文 HTTP。正式长期用请绑域名走隧道/HTTPS，
> 不要裸公网长期暴露面板与 MCP 端点。

## 定位

不是又一个 SSH MCP：服务端在目标机上走 HTTPS 提供工具，绕开云端
Agent 出站 SSH 被重置的问题。核心卖点是**钥匙 = Agent 身份，权限
动态开关**：面板上关掉某把钥匙的「执行命令」，下一次调用立即被拒，
但查看/只读功能照常，钥匙不失效、不用换、服务不用重启。

## 权限模型

角色三档，映射真实 Unix 身份（`config.json` 的 `unix_users` 可改）：

| 角色 | Unix 身份 | 能做什么 |
|---|---|---|
| root 管理员 | root | 全部，含看敏感配置、Shell 模式、重启服务 |
| 普通用户 | muse | 执行命令（argv）、读写文件、上传下载；不能看敏感配置 |
| 只读观察 | mcp-ro（无 sudo、无登录 shell） | 只能看：状态/日志/读文件（脱敏）/只读命令 |

每把钥匙：名称、持有人、角色、11 个功能开关（查看状态/看日志/
读文件/写文件/只读命令/执行命令/Shell模式/重启服务/上传/下载/
看敏感配置）、有效期、限流、启用状态。钥匙只存 SHA-256 哈希，
明文只在创建时显示一次。角色是天花板：只读角色即使把「写文件」
开关打开也无效。预设一键套：全权 / 协同开发 / 只读观察 / 仅查看。

只读是真只读，三层设防：结构化只读工具优先（无命令注入面、
配置脱敏）；`exec_readonly` 命令+flag 双白名单、无 shell、路径限
`allowed_roots`；部署层 `use_sudo=true` 时 exec 按角色 `sudo -u`
降到对应 Unix 用户。硬红线：改 sshd/防火墙/网络/用户管理类命令
黑名单硬拦，root 档也拦，防把 SSH 锁死。全部调用写审计 JSONL，
不记 token 明文。

## 工具面

只读：`health` `sys_info` `security_rules` `service_status`
`journal_tail` `proc_list` `net_listen` `fs_list` `fs_read`
`exec_readonly`
写：`exec`（argv 默认，shell 需单独开关）`fs_write` `fs_edit`
`upload` `download` `service_restart`（白名单 unit）

`tools/list` 只列当前钥匙有权用的工具。协议 Streamable HTTP
单端点 `/mcp`，initialize 协商 2025-03-26 基线。

## 面板

同进程轻量 Web 面板（中文，看板娘登录页）：管理员账号+密码登录，
与 Agent 钥匙完全分离。总览、新建钥匙、权限开关矩阵、套预设、
停用/启用、轮换钥匙、最近审计、退出登录（会话默认 12 小时过期）。

每把钥匙带「复制接入配置」：标准 `mcpServers` JSON 加 curl 示例。
配置里的 url 跟随进入面板的方式（域名进→域名版、IP:端口进→IP 版），
`public_base_url` 仅作显式覆盖、默认不写死。

登录页素材为高清原图原视频外置于 `assets/`（海报 1200×1792、
视频 1080×1440，禁止二次压缩——压小全屏会糊）；宽屏桌面主媒体
按竖版原生比例锚定右侧、左侧模糊氛围填充，桌面以高清海报为主
不播视频（视频帧偏软），窄屏全屏 cover+视频淡入。

## 本地运行 / 测试

```bash
python3 bin/remote_mcp.py --config config.json --init
python3 bin/remote_mcp.py --config config.json
python3 -m unittest discover -s tests -v
```

## 已知边界

- 长任务会话未做，exec 超时上限 120s。
- 文件工具与 exec 均按角色降权（root/muse/mcp-ro）；安装目录/config/审计/程序文件对所有档硬拒绝，allowed_roots 默认仅 /home。无 sudo 时安装拒绝（或显式允许后非 root 档 exec/写文件禁用）。root 钥匙按整机 root 对待，黑名单只防误操作。已有钥匙复制配置走「轮换并复制」（旧钥匙立即失效），明文只显示一次。
- OAuth 未做（ChatGPT 网页版直连需要），现为静态 Bearer 钥匙。
- 审计无轮转；限流为内存计数，重启清零。

版本 1.0.4：普通档可用性（nodes_view 开关+node_links 专用取链接工具，格式修复与监听标注；journal_tail 服务身份只读白名单日志；allowed_roots 标注普通档实际可读性）。
版本 1.0.3：安全审计修复（安装目录硬拒绝、文件工具降权、无 sudo fail-closed、登录限流、审计去明文、shell 开关真生效、请求上限、非交互默认回环、代码 sha256 校验、轮换并复制配置）。
版本 1.0.2：首次安装交互选择监听方式（仅本机/全部网卡），回环模式下装完提示反代域名且接入配置用域名占位。
版本 1.0.1：安装脚本健壮性修复（purge 路径护栏、素材分片 sha256 完整性校验、端口占用预检、更新失败自动回滚、--status 失败非零退出、健康检查按 BIND 探测、use_sudo 按 sudo 存在写）。
版本 1.0.0：由内部原型 2.1.4（无缝视差版）正式化。
