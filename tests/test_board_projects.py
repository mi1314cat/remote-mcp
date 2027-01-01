#!/usr/bin/env python3
"""T-035: board projects isolation + unread/read cursor via remote-mcp."""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
BOARD = os.path.expanduser("~/workspace/tri-board/tri_board.py")
KEY_A, KEY_B = "rmcp_proj_a_key", "rmcp_proj_b_key"
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class BoardProjectsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-proj-")
        cls.bport, cls.port = free_port(), free_port()
        bcfg = {"host": "127.0.0.1", "port": cls.bport,
                "db": os.path.join(cls.tmp, "board.db"),
                "agents": {"xiaobai": "btok-x", "qiqi": "btok-q"},
                "agent_projects": {"xiaobai": ["*"], "qiqi": ["general", "proj-a"]}}
        bp = os.path.join(cls.tmp, "board.json"); json.dump(bcfg, open(bp, "w"))
        cls.board = subprocess.Popen([sys.executable, BOARD, "--config", bp],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        scopes = {s: True for s in ["view", "board_read", "board_write", "board_vote"]}
        sys.path.insert(0, os.path.join(ROOT, "bin")); import remote_mcp
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": remote_mcp.hash_password("pw-test"),
               "allowed_roots": [cls.tmp], "use_sudo": False,
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "audit_log": "audit.jsonl",
               "board_url": f"http://127.0.0.1:{cls.bport}",
               "board_tokens": {"xiaobai": "btok-x", "limited": "btok-x"},
               "keys": [
                 {"id": "k1", "name": "xiaobai", "owner": "小白", "role": "root",
                  "scopes": scopes, "key_hash": sha(KEY_A), "enabled": True,
                  "expires_at": None, "rate_per_min": 240, "board_projects": ["*"]},
                 {"id": "k2", "name": "limited", "owner": "受限", "role": "user",
                  "scopes": scopes, "key_hash": sha(KEY_B), "enabled": True,
                  "expires_at": None, "rate_per_min": 240,
                  "board_projects": ["general"]}]}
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

    def test_project_isolation_and_unread(self):
        # create project via backend tool path: panel action covered separately;
        # here direct backend create through board_projects is read-only, so
        # create via tri-board HTTP using xiaobai token
        req = urllib.request.Request(f"http://127.0.0.1:{self.bport}/api/projects",
            data=json.dumps({"slug": "proj-a", "name": "项目A", "goal": "优化A"}).encode(),
            headers={"Authorization": "Bearer btok-x", "Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r: self.assertEqual(r.status, 201)
        self.call(KEY_A, "board_post", {"project": "proj-a", "body": "A secret"})
        # limited key: cannot list/post proj-a, projects filtered, unread filtered
        out = self.call(KEY_B, "board_list", {"project": "proj-a"})
        self.assertIn("无项目", str(out))
        out = self.call(KEY_B, "board_post", {"project": "proj-a", "body": "x"})
        self.assertIn("无项目", str(out))
        projs = self.call(KEY_B, "board_projects", {})
        self.assertEqual([p["slug"] for p in projs["projects"]], ["general"])
        self.assertEqual(self.call(KEY_B, "board_unread", {})["total"], 0)
        # full key sees project + pinned info
        projs = self.call(KEY_A, "board_projects", {})
        pa = [p for p in projs["projects"] if p["slug"] == "proj-a"][0]
        self.assertEqual(pa["goal"], "优化A")
        msgs = self.call(KEY_A, "board_list", {"project": "proj-a"})["messages"]
        self.assertEqual([m["body"] for m in msgs], ["A secret"])
        # unread cursor: qiqi-side via backend token is separate agent;
        # xiaobai own post not unread for self; mark read works
        self.assertEqual(self.call(KEY_A, "board_unread", {})["total"], 0)
        r = self.call(KEY_A, "board_read", {"project": "proj-a"})
        self.assertEqual(r["project"], "proj-a")

if __name__ == "__main__":
    unittest.main()
