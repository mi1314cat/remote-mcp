#!/usr/bin/env python3
"""T-036: direction tabs + per-key tool switches + board module."""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
BOARD = os.path.expanduser("~/workspace/tri-board/tri_board.py")
KEY = "rmcp_test_alloc_key_0001"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p


class AllocBoardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-alloc-")
        cls.board_port, cls.port = free_port(), free_port()
        bcfg = {"host": "127.0.0.1", "port": cls.board_port,
                "db": os.path.join(cls.tmp, "board.db"),
                "agents": {"xiaobai": "btok-x", "qiqi": "btok-q", "vv": "btok-v"}}
        bp = os.path.join(cls.tmp, "board.json")
        json.dump(bcfg, open(bp, "w"))
        cls.board = subprocess.Popen([sys.executable, BOARD, "--config", bp],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        scopes = {s: True for s in
                  ["view", "logs", "fs_read", "fs_write", "exec_readonly",
                   "exec", "exec_shell", "service_restart", "upload",
                   "download", "nodes_view", "sensitive_view",
                   "board_read", "board_write", "board_vote"]}
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": "", "allowed_roots": [cls.tmp],
               "service_allowlist": ["remote-mcp"], "use_sudo": False,
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "audit_log": "audit.jsonl",
               "board_url": f"http://127.0.0.1:{cls.board_port}",
               "board_tokens": {"xiaobai": "btok-x"},
               "keys": [{"id": "k1", "name": "xiaobai", "owner": "小白",
                         "role": "root", "scopes": scopes,
                         "key_hash": sha(KEY), "enabled": True,
                         "expires_at": None, "rate_per_min": 240}]}
        # admin pw hash via server module
        sys.path.insert(0, os.path.join(ROOT, "bin"))
        import remote_mcp
        cfg["admin_password_hash"] = remote_mcp.hash_password("pw-test")
        cls.cfg_path = os.path.join(cls.tmp, "config.json")
        json.dump(cfg, open(cls.cfg_path, "w"))
        cls.srv = subprocess.Popen([sys.executable, SERVER, "--config", cls.cfg_path],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                cls.http("/healthz"); break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate(); cls.board.terminate()

    @classmethod
    def http(cls, path, body=None, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{cls.port}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode()

    def rpc(self, method, params=None):
        _, _, body = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
                                        "method": method, "params": params or {}},
                               {"Authorization": "Bearer " + KEY})
        return json.loads(body)

    def login(self):
        _, h, body = self.http("/panel/api/login",
                               {"username": "admin", "password": "pw-test"})
        self.assertTrue(json.loads(body)["ok"])
        return {"Cookie": h["Set-Cookie"].split(";")[0]}

    def test_board_tools_and_switch(self):
        names = [t["name"] for t in self.rpc("tools/list")["result"]["tools"]]
        for n in ("board_list", "board_post", "board_vote", "board_ack"):
            self.assertIn(n, names)
        r = self.rpc("tools/call", {"name": "board_post", "arguments":
                     {"channel": "chat", "body": "hi", "type": "proposal"}})
        self.assertFalse(r["result"]["isError"], r)
        seq = r["result"]["structuredContent"]["seq"]
        r = self.rpc("tools/call", {"name": "board_list",
                                    "arguments": {"channel": "chat"}})
        self.assertEqual(r["result"]["structuredContent"]["messages"][-1]["sender"],
                         "xiaobai")
        # panel: state has directions; toggle board_post off -> list+call denied
        ck = self.login()
        _, _, body = self.http("/panel/api/state", headers=ck)
        st = json.loads(body)
        self.assertIn("board", [d["id"] for d in st["directions"]])
        self.assertEqual([x["id"] for x in st["sections"]],
                         ["remote", "board", "users"])
        sec = {d["id"]: d["section"] for d in st["directions"]}
        self.assertEqual(sec["server"], "remote")
        self.assertEqual(sec["board"], "board")
        self.assertEqual(sec["invite"], "board")
        self.assertTrue(st["keys"][0]["tools"]["board_post"])
        self.http("/panel/api/tool-toggle",
                  {"id": "k1", "tool": "board_post", "value": False}, ck)
        names = [t["name"] for t in self.rpc("tools/list")["result"]["tools"]]
        self.assertNotIn("board_post", names)
        self.assertIn("board_list", names)
        r = self.rpc("tools/call", {"name": "board_post",
                                    "arguments": {"body": "x"}})
        self.assertTrue(r["result"]["isError"])
        self.http("/panel/api/tool-toggle",
                  {"id": "k1", "tool": "board_post", "value": True}, ck)
        names = [t["name"] for t in self.rpc("tools/list")["result"]["tools"]]
        self.assertIn("board_post", names)
        # panel board proxy
        _, _, body = self.http("/panel/api/board",
                               {"action": "list", "channel": "chat"}, ck)
        self.assertTrue(json.loads(body)["ok"])

    def test_preset_syncs_tool_switches(self):
        ck = self.login()
        self.http("/panel/api/preset", {"id": "k1", "preset": "readonly"}, ck)
        _, _, body = self.http("/panel/api/state", headers=ck)
        k = json.loads(body)["keys"][0]
        self.assertEqual(k["role"], "readonly")
        self.assertFalse(k["tools"]["exec"])
        self.assertFalse(k["tools"]["board_post"])
        self.assertTrue(k["tools"]["board_list"])
        names = [t["name"] for t in self.rpc("tools/list")["result"]["tools"]]
        self.assertNotIn("exec", names)
        self.http("/panel/api/preset", {"id": "k1", "preset": "collab"}, ck)
        _, _, body = self.http("/panel/api/state", headers=ck)
        k = json.loads(body)["keys"][0]
        self.assertEqual(k["role"], "user")
        self.assertTrue(k["tools"]["exec"])
        self.assertFalse(k["tools"]["service_restart"])
        self.assertFalse(k["tools"]["invite_create"])
        self.http("/panel/api/preset", {"id": "k1", "preset": "full"}, ck)
        _, _, body = self.http("/panel/api/state", headers=ck)
        k = json.loads(body)["keys"][0]
        self.assertEqual(k["role"], "root")
        self.assertTrue(all(k["tools"].values()))

    def test_users_module_preset(self):
        ck = self.login()
        _, _, body = self.http("/panel/api/state", headers=ck)
        st = json.loads(body)
        self.assertEqual([m["id"] for m in st["modules"]], ["remote", "board"])
        self.assertEqual(st["users"][0]["id"], "k1")
        # 单模块分级：留言板只读只动留言板，远程 exec 不受影响
        self.http("/panel/api/preset",
                  {"id": "k1", "preset": "readonly", "section": "board"}, ck)
        _, _, body = self.http("/panel/api/state", headers=ck)
        k = json.loads(body)["keys"][0]
        self.assertFalse(k["tools"]["board_post"])
        self.assertTrue(k["tools"]["board_list"])
        self.assertTrue(k["tools"]["exec"])

    def test_panel_html_tabs(self):
        _, _, html = self.http("/")
        for s in ("远程服务器", "留言板", "侧边栏导航", "board-chs",
                  "生成远程密钥", "生成留言板密钥", "quickKey",
                  "用户管理", "user-list", "user-detail",
                  "先选模块", "进入", "规划", "chat-shell", "msgrow", "bubble",
                  "avatar", "proposal-card", "board-live", "权限分配去「用户管理」"):
            self.assertIn(s, html)
        # 板块不交叉：远程板块无留言/邀请/分配，留言板块无远程工具/分配
        remote = html.split('data-tab="remote"')[1].split('data-tab="board"')[0]
        for bad in ("留言", "board_", "invite", "alloc", "工具分配", "presetbar"):
            self.assertNotIn(bad, remote)
        board = html.split('data-tab="board"')[1].split('data-tab="users"')[0]
        for bad in ("远程", "exec", "fs_", "alloc", "工具分配", "presetbar",
                    "钥匙与权限开关", "itemplate"):
            self.assertNotIn(bad, board)
        users = html.split('data-tab="users"')[1]
        # 大表已删：用户卡片+分级大卡，不再横向开关表
        self.assertNotIn("钥匙与权限开关", html)
        self.assertNotIn("renderKeys", html)
        for s2 in ("user-grid", "user-card", "badge", "preset-cards",
                   "preset-card", "dir-group", "当前分级",
                   # 紧凑网格：小卡多列+头像首字+搜索过滤+选中高亮
                   "user-search", "userSearch", "user-ava", "user-name",
                   "minmax(168px", "搜索用户"):
            self.assertIn(s2, html)
        # 留言板聊天优先：聊天在生成密钥/分级说明之前，邀请/审计子页不重复前置块
        board = html.split('data-tab="board"')[1].split('data-tab="users"')[0]
        self.assertLess(board.index("chat-shell"), board.index("生成留言板密钥"))
        invite = board.split('data-sub="invite"')[1].split('data-sub="audit"')[0]
        self.assertNotIn("生成留言板密钥", invite)
        self.assertNotIn("留言板分级权限", invite)

    def test_quick_section_keys(self):
        ck = self.login()
        # 远程普通密钥：只含远程，留言板全关，自动进用户管理
        _, _, body = self.http("/panel/api/keys",
            {"section": "remote", "name": "r-only", "owner": "小白",
             "preset": "collab", "days": 7}, ck)
        d = json.loads(body); self.assertTrue(d["key"]); self.assertIn("执行命令", d["summary"])
        self.assertNotIn("发帖", d["summary"])
        _, _, body = self.http("/panel/api/state", headers=ck)
        st = json.loads(body)
        self.assertIn("r-only", [u["name"] for u in st["users"]])
        k = [x for x in st["keys"] if x["name"] == "r-only"][0]
        self.assertTrue(k["tools"]["exec"]); self.assertFalse(k["tools"]["board_post"])
        self.assertFalse(k["scopes"]["board_write"]); self.assertIsNotNone(k["expires_at"])
        # 留言板只读密钥：只含看帖，远程全关
        _, _, body = self.http("/panel/api/keys",
            {"section": "board", "name": "b-only", "owner": "柒柒",
             "preset": "readonly"}, ck)
        d = json.loads(body); self.assertIn("看帖", d["summary"])
        _, _, body = self.http("/panel/api/state", headers=ck)
        k = [x for x in json.loads(body)["keys"] if x["name"] == "b-only"][0]
        self.assertTrue(k["tools"]["board_list"]); self.assertFalse(k["tools"]["exec"])
        self.assertFalse(k["scopes"]["exec"])
        # 非法板块/分级拒绝
        try:
            self.http("/panel/api/keys", {"section": "nope", "preset": "collab"}, ck)
            self.fail("unknown module should 400")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)


if __name__ == "__main__":
    unittest.main()
