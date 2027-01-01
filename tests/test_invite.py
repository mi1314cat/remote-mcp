#!/usr/bin/env python3
"""Invite links: create/join/expire/extend/revoke, hash-only storage."""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
OLD_KEY = "rmcp_test_old_key_0001"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p


class InviteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-invite-")
        cls.port = free_port()
        sys.path.insert(0, os.path.join(ROOT, "bin"))
        import remote_mcp
        scopes = {s: True for s in remote_mcp.SCOPES}
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": remote_mcp.hash_password("pw-test"),
               "allowed_roots": [cls.tmp], "service_allowlist": ["remote-mcp"],
               "use_sudo": False,
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "audit_log": "audit.jsonl",
               "keys": [{"id": "k1", "name": "old", "owner": "old",
                         "role": "root", "scopes": scopes,
                         "tools": {"board_post": False},
                         "key_hash": sha(OLD_KEY), "enabled": True,
                         "rate_per_min": 240}]}  # no expires_at: legacy compat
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
        cls.srv.terminate()

    @classmethod
    def http(cls, path, body=None, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{cls.port}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.headers, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def rpc(self, key, method="tools/list", params=None):
        code, _, body = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
            "method": method, "params": params or {}},
            {"Authorization": "Bearer " + key})
        return code, json.loads(body)

    def login(self):
        _, h, body = self.http("/panel/api/login",
                               {"username": "admin", "password": "pw-test"})
        self.assertTrue(json.loads(body)["ok"])
        return {"Cookie": h["Set-Cookie"].split(";")[0]}

    def make_invite(self, ck, **kw):
        payload = {"team": "proj-a", "preset": "collab", "days": 7,
                   "max_uses": 1, "link_days": 7, **kw}
        _, _, body = self.http("/panel/api/invites", payload, ck)
        d = json.loads(body)
        self.assertTrue(d["ok"], d)
        return d

    def test_invite_flow(self):
        # legacy key without expires_at still works
        code, r = self.rpc(OLD_KEY)
        self.assertEqual(code, 200)
        ck = self.login()
        d = self.make_invite(ck, template_key_id="k1")
        token = d["link"].rsplit("/", 1)[-1]
        self.assertGreaterEqual(len(token), 32)
        # hash-only storage: plain token nowhere in config
        raw = open(self.cfg_path).read()
        self.assertNotIn(token, raw)
        self.assertIn(sha(token), raw)
        # join page + info
        code, h, html = self.http("/join/" + token)
        self.assertEqual(code, 200)
        self.assertEqual(h.get("Referrer-Policy"), "no-referrer")
        code, _, body = self.http(f"/join/{token}/info")
        info = json.loads(body)
        self.assertEqual((info["team"], info["days"]), ("proj-a", 7))
        # join -> key with team/expires/template tools
        code, _, body = self.http("/join/" + token, {"name": "newbie"})
        j = json.loads(body)
        self.assertTrue(j["ok"], j)
        self.assertAlmostEqual(j["expires_at"], time.time() + 7 * 86400, delta=120)
        code, r = self.rpc(j["key"])
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertIn("health", names)
        self.assertNotIn("board_post", names)  # copied template switch
        # one-time: second join rejected generically
        code, _, body = self.http("/join/" + token, {"name": "second"})
        self.assertEqual(code, 404)
        self.assertFalse(json.loads(body)["ok"])
        # bogus token same generic rejection (anti-enumeration)
        code, _, _ = self.http("/join/" + "A" * 43, {"name": "x"})
        self.assertEqual(code, 404)
        # state shows invite used_up, key team/expires
        _, _, body = self.http("/panel/api/state", headers=ck)
        st = json.loads(body)
        self.assertEqual(st["invites"][0]["status"], "used_up")
        nk = [k for k in st["keys"] if k["name"] == "newbie"][0]
        self.assertEqual(nk["team"], "proj-a")
        self.assertTrue(nk["expires_at"])
        # expiry: force past -> tools/list + call rejected; extend revives
        cfg = json.load(open(self.cfg_path))
        for k in cfg["keys"]:
            if k["name"] == "newbie":
                k["expires_at"] = time.time() - 10
        json.dump(cfg, open(self.cfg_path, "w"))
        code, _ = self.rpc(j["key"])
        self.assertEqual(code, 401)
        code, _ = self.rpc(j["key"], "tools/call",
                           {"name": "health", "arguments": {}})
        self.assertEqual(code, 401)
        _, _, body = self.http("/panel/api/key-extend",
                               {"id": nk["id"], "days": 3}, ck)
        self.assertTrue(json.loads(body)["ok"])
        code, _ = self.rpc(j["key"])
        self.assertEqual(code, 200)
        # revoke key -> immediate 401
        self.http("/panel/api/key-revoke", {"id": nk["id"]}, ck)
        code, _ = self.rpc(j["key"])
        self.assertEqual(code, 401)
        # audit trail
        audit = open(os.path.join(self.tmp, "audit.jsonl")).read()
        for a in ("panel_create_invite", "invite_join",
                  "panel_extend_key", "panel_revoke_key"):
            self.assertIn(a, audit)
        self.assertNotIn(token, audit)

    def test_revoke_and_expired_invite(self):
        ck = self.login()
        d = self.make_invite(ck, team="proj-b", max_uses=5)
        token = d["link"].rsplit("/", 1)[-1]
        self.http("/panel/api/invite-revoke", {"id": d["invite"]["id"]}, ck)
        code, _, _ = self.http("/join/" + token, {"name": "late"})
        self.assertEqual(code, 404)
        # expired link
        d2 = self.make_invite(ck, team="proj-c")
        token2 = d2["link"].rsplit("/", 1)[-1]
        cfg = json.load(open(self.cfg_path))
        for v in cfg["invites"]:
            if v["id"] == d2["invite"]["id"]:
                v["invite_expires_at"] = time.time() - 10
        json.dump(cfg, open(self.cfg_path, "w"))
        code, _, _ = self.http("/join/" + token2, {"name": "late2"})
        self.assertEqual(code, 404)
        _, _, body = self.http("/panel/api/state", headers=ck)
        statuses = {v["team"]: v["status"] for v in json.loads(body)["invites"]}
        self.assertEqual(statuses["proj-b"], "revoked")
        self.assertEqual(statuses["proj-c"], "expired")

    def test_panel_html_invite_tab(self):
        _, _, html = self.http("/")
        for s in ("邀请链接", "iteam", "createInvite", "renderInvites"):
            self.assertIn(s, html)


if __name__ == "__main__":
    unittest.main()
