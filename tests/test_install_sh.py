#!/usr/bin/env python3
"""install.sh 护栏用例（1.0.1 审查采纳项）。

只跑不触碰系统的路径：语法检查、未知命令、purge 路径护栏、
素材清单与本地素材 sha256 一致。真装验证走隔离环境人工/子任务。
"""
import hashlib
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(ROOT, "install.sh")


def run_install(args, env_extra=None):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", INSTALL] + args,
        capture_output=True, text=True, timeout=30, env=env,
    )


class InstallShGuardTest(unittest.TestCase):
    def test_bash_syntax_valid(self):
        r = subprocess.run(["bash", "-n", INSTALL],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_unknown_command_exit_2(self):
        r = run_install(["--bogus"])
        self.assertEqual(r.returncode, 2)

    def test_purge_guard_rejects_dangerous_dirs(self):
        for d in ["/", "/root", "/root/catmi", "/etc", "/etc/foo",
                  "/usr/local/bin", "/home", "/opt"]:
            r = run_install(["--purge", "--yes"],
                            {"REMOTE_MCP_DIR": d})
            self.assertNotEqual(r.returncode, 0, d)
            self.assertIn("拒绝", r.stderr + r.stdout, d)

    def test_bin_sha256_matches_local_bin(self):
        # 防复发：bin 更新后 BIN_SHA256 未回填，一键安装必 die（2027-01-02 实测）
        src = open(INSTALL, encoding="utf-8").read()
        m = re.search(r'BIN_SHA256="([0-9a-f]{64})"', src)
        self.assertIsNotNone(m, "BIN_SHA256 未回填")
        digest = hashlib.sha256(
            open(os.path.join(ROOT, "bin", "remote_mcp.py"), "rb").read()
        ).hexdigest()
        self.assertEqual(digest, m.group(1), "BIN_SHA256 与 bin 不一致")

    def test_asset_manifest_matches_local_assets(self):
        src = open(INSTALL, encoding="utf-8").read()
        entries = re.findall(
            r'(\w+\.(?:jpg|mp4))\)\s+echo "(\d+) ([0-9a-f]{64})"', src)
        self.assertEqual(len(entries), 4, entries)
        for name, parts, sha in entries:
            path = os.path.join(ROOT, "assets", name)
            if not os.path.exists(path):
                self.skipTest(f"本地素材缺失 {name}")
            digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
            self.assertEqual(digest, sha, name)
            if int(parts) > 0:
                for i in range(1, int(parts) + 1):
                    part = os.path.join(
                        ROOT, "assets-b64", f"{name}.b64.part{i:02d}")
                    self.assertTrue(os.path.exists(part), part)


class UnifiedEntryTest(unittest.TestCase):
    def test_no_arg_entry_logic(self):
        src = open(INSTALL, encoding="utf-8").read()
        # 未装→安装→进面板；已装→直进面板
        self.assertIn('if [ ! -f "${INSTALL_DIR}/config.json" ]; then\n  do_install', src)
        self.assertIn("安装完成，直接进入面板", src)
        self.assertIn("do_panel_menu\n", src)
        # 面板含终端面板入口
        self.assertIn("终端面板（状态/账号/改密码/钥匙管理）", src)
        self.assertIn("catmi.remote-mcp", src)  # catmi 面板风格 banner
        self.assertIn("(y/N, 回车=N)", src)
        self.assertIn("rmcp_cli.py", src)
        # 非交互不挂起：--yes/无终端只安装
        self.assertIn('[ "$YES" = "1" ] || [ -z "$(panel_tty)" ]', src)
        # 显式命令保持
        for cmd in ["--install", "--update", "--status",
                    "--uninstall", "--purge"]:
            self.assertIn(cmd + ") do_", src)


if __name__ == "__main__":
    unittest.main()


class ChooseBindTest(unittest.TestCase):
    def test_interactive_bind_choice_present(self):
        src = open(INSTALL, encoding="utf-8").read()
        self.assertIn("请选择监听方式", src)
        self.assertIn("仅本机 127.0.0.1（推荐", src)
        self.assertIn("全部网卡 0.0.0.0", src)
        # 环境变量已指定 / --yes / 已有 config 时不提问
        self.assertIn('[ -n "$BIND_SET" ] && return 0', src)
        self.assertIn('[ "$YES" = "1" ] && return 0', src)
