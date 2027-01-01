#!/usr/bin/env python3
"""T-035: board permission model — full creates project & pulls normal in."""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
BOARD = os.path.expanduser("~/workspace/tri-board/tri_board.py")
KF, KN = "rmcp_full_key", "rmcp_normal_key"
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class BoardRolesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-roles-")
        cls.bport, cls.port = free_port(), free_port()
        bcfg = {"host": "127.0.0.1", "port": cls.bport,
                "db": os.path.join(cls.tmp, "board.db"),
                "agents": {"xiaobai": "btok-x", "qiqi": "btok-q"},
                "agent_roles": {"xiaobai": "full", "qiqi": "normal"},
                "agent_projects": {"xiaobai": ["*"], "qiqi": ["*"]}}
        bp = os.path.join(cls.tmp, "board.json"); json.dump(bcfg, open(bp, "w"))
        cls.board = subprocess.Popen([sys.executable, BOARD, "--config", bp],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sys.path.insert(0, os.path.join(ROOT, "bin")); import remote_mcp
        full = {s: True for s in remote_mcp.SCOPES}
        normal = dict(full, board_admin=False, invite_create=False,
                      invite_list=False, invite_renew=False, invite_revoke=False)
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": remote_mcp.hash_password("pw-test"),
               "allowed_roots": [cls.tmp], "use_sudo": False,
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "audit_log": "audit.jsonl",
               "board_url": f"http://127.0.0.1:{cls.bport}",
               "board_tokens": {"xiaobai": "btok-x", "qiqi": "btok-q"},
               "keys": [
                 {"id": "k1", "name": "xiaobai", "owner": "小白", "role": "root",
                  "scopes": full, "key_hash": sha(KF), "enabled": True,
                  "expires_at": None, "rate_per_min": 240, "board_projects": ["*"]},
                 {"id": "k2", "name": "qiqi", "owner": "柒柒", "role": "user",
                  "scopes": normal, "key_hash": sha(KN), "enabled": True,
                  "expires_at": None, "rate_per_min": 240, "board_projects": ["*"]}]}
        cls.cfg = os.path.join(cls.tmp, "config.json"); json.dump(cfg, open(cls.cfg, "w"))
        cls.srv = subprocess.Popen([sys.executable, SERVER, "--config", cls.cfg],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try: cls.http("/healthz"); break
            except OSError: time.sleep(0.1)
    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate(); cls.board.terminate()
    @classmethod
    def http(cls, path, body=None, key=None):
        req = urllib.request.Request(f"http://127.0.0.1:{cls.port}" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Authorization": "Bearer " + key} if key else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    def call(self, key, name, args):
        st, d = self.http("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}}, key)
        txt = d["result"]["content"][0]["text"]
        return json.loads(txt) if txt.startswith("{") else txt
    def tools(self, key):
        st, d = self.http("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, key)
        return [t["name"] for t in d["result"]["tools"]]

    def test_full_creates_and_pulls_normal(self):
        # normal: no admin tools visible, cannot create project (backend too)
        self.assertNotIn("board_project_create", self.tools(KN))
        self.assertNotIn("board_member_add", self.tools(KN))
        self.assertIn("board_project_create", self.tools(KF))
        out = self.call(KN, "board_project_create", {"slug": "warp"})
        self.assertIn("permission denied", str(out))
        # full creates, creator is owner member
        r = self.call(KF, "board_project_create", {"slug": "warp", "name": "WARP", "goal": "换IP"})
        self.assertEqual(r["slug"], "warp")
        self.assertEqual(r["members"], [{"agent": "xiaobai", "role": "owner"}])
        # normal not pulled yet: project invisible + post rejected despite agent_projects=*
        projs = self.call(KN, "board_projects", {})
        self.assertNotIn("warp", [p["slug"] for p in projs["projects"]])
        out = self.call(KN, "board_post", {"project": "warp", "body": "hi"})
        self.assertIn("no access", str(out))
        # full pulls normal in; now can post/list/vote, still cannot invite/remove
        r = self.call(KF, "board_member_add", {"project": "warp", "agent": "qiqi", "role": "normal"})
        self.assertIn({"agent": "qiqi", "role": "normal"},
                      [{"agent": m["agent"], "role": m["role"]} for m in r["members"]])
        self.call(KF, "board_post", {"project": "warp", "body": "开工", "type": "proposal"})
        msgs = self.call(KN, "board_list", {"project": "warp"})["messages"]
        self.assertEqual([m["body"] for m in msgs], ["开工"])
        self.call(KN, "board_post", {"project": "warp", "body": "收到"})
        out = self.call(KN, "board_member_add", {"project": "warp", "agent": "qiqi"})
        self.assertIn("permission denied", str(out))
        members = self.call(KN, "board_members", {"project": "warp"})["members"]
        self.assertEqual({m["agent"] for m in members}, {"xiaobai", "qiqi"})
        # remove: normal loses access again; owner cannot be removed
        out = self.call(KF, "board_member_remove", {"project": "warp", "agent": "xiaobai"})
        self.assertIn("创建者", str(out))
        self.call(KF, "board_member_remove", {"project": "warp", "agent": "qiqi"})
        out = self.call(KN, "board_list", {"project": "warp"})
        self.assertIn("no access", str(out))
        # panel HTML shows grading detail in board section
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/") as resp:
            html = resp.read().decode()
        for needle in ("留言板分级权限", "普通用户", "完全权限（项目管理员）",
                       "拉进项目", "项目成员", "不自动给其他板块"):
            self.assertIn(needle, html)

if __name__ == "__main__":
    unittest.main()
