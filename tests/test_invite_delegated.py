#!/usr/bin/env python3
"""Delegated invites: invite permission is allocatable per key.

Owner grants invite_* switches to a key (xiaobai); that key generates a
link for qiqi, qiqi (inheriting the switches) generates one for vv.
Caps (uses/days), anti-amplification (template subset of creator),
team follow, created_by chain, renew/revoke own invites only.
"""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
XB = "rmcp_test_xiaobai_key_01"   # has invite permission, team proj-a
NOINV = "rmcp_test_noinvite_key1"  # no invite permission


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p


class DelegatedInviteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-dinv-")
        cls.port = free_port()
        sys.path.insert(0, os.path.join(ROOT, "bin"))
        import remote_mcp
        collab = {s: bool(remote_mcp.PRESETS["collab"]["scopes"].get(s))
                  for s in remote_mcp.SCOPES}
        xb_scopes = dict(collab, invite_create=True, invite_list=True,
                         invite_renew=True, invite_revoke=True)
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": remote_mcp.hash_password("pw-test"),
               "public_base_url": f"http://127.0.0.1:{cls.port}",
               "allowed_roots": [cls.tmp], "service_allowlist": ["remote-mcp"],
               "use_sudo": False,
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "audit_log": "audit.jsonl",
               "keys": [
                   {"id": "kxb", "name": "xiaobai", "owner": "xiaobai",
                    "role": "user", "team": "proj-a", "scopes": xb_scopes,
                    "tools": {"exec": False},  # own switch off: cannot grant
                    "invite_limits": {"max_uses": 2, "max_days": 10,
                                      "max_link_days": 10},
                    "key_hash": sha(XB), "enabled": True, "rate_per_min": 240},
                   {"id": "kno", "name": "noinv", "owner": "noinv",
                    "role": "user", "team": "proj-a", "scopes": collab,
                    "tools": {}, "key_hash": sha(NOINV), "enabled": True,
                    "rate_per_min": 240}]}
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

    def call(self, key, name, args=None):
        _, _, body = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args or {}}},
            {"Authorization": "Bearer " + key})
        r = json.loads(body)["result"]
        return r["isError"], r.get("structuredContent") or r["content"][0]["text"]

    def tools(self, key):
        _, _, body = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
            "method": "tools/list"}, {"Authorization": "Bearer " + key})
        return [t["name"] for t in json.loads(body)["result"]["tools"]]

    def join(self, link, name):
        token = link.rsplit("/", 1)[-1]
        code, _, body = self.http("/join/" + token, {"name": name})
        self.assertEqual(code, 200, body)
        return json.loads(body)

    def test_delegated_chain_and_caps(self):
        # no invite permission: tool hidden + call denied
        self.assertNotIn("invite_create", self.tools(NOINV))
        err, msg = self.call(NOINV, "invite_create", {"days": 3})
        self.assertTrue(err); self.assertIn("permission denied", str(msg))
        # xiaobai has the switches
        for n in ("invite_create", "invite_list", "invite_renew", "invite_revoke"):
            self.assertIn(n, self.tools(XB))
        # caps: uses / days / link_days over limit rejected
        for args in ({"max_uses": 3}, {"days": 11}, {"link_days": 11}):
            err, msg = self.call(XB, "invite_create", args)
            self.assertTrue(err, args); self.assertIn("超上限", str(msg))
        # anti-amplification: full preset (root+sensitive), exec tool grant,
        # other team all rejected
        err, msg = self.call(XB, "invite_create", {"preset": "full", "days": 3})
        self.assertTrue(err); self.assertIn("越权", str(msg))
        err, msg = self.call(XB, "invite_create",
                             {"days": 3, "tools": {"exec": True}})
        self.assertTrue(err); self.assertIn("越权", str(msg))
        err, msg = self.call(XB, "invite_create", {"days": 3, "team": "other"})
        self.assertTrue(err); self.assertIn("团队", str(msg))
        # chain: xiaobai -> qiqi (default copy allocation, team follows)
        err, r = self.call(XB, "invite_create",
                           {"days": 5, "max_uses": 2, "link_days": 5})
        self.assertFalse(err, r)
        self.assertEqual(r["invite"]["team"], "proj-a")
        self.assertEqual(r["invite"]["created_by"], "xiaobai")
        self.assertEqual(r["invite"]["created_by_chain"], ["xiaobai"])
        qiqi = self.join(r["link"], "qiqi")
        self.assertIn("invite_create", self.tools(qiqi["key"]))  # inherited
        self.assertNotIn("exec", self.tools(qiqi["key"]))  # switch copied
        # qiqi -> vv
        err, r2 = self.call(qiqi["key"], "invite_create", {"days": 3})
        self.assertFalse(err, r2)
        self.assertEqual(r2["invite"]["created_by_chain"], ["xiaobai", "qiqi"])
        vv = self.join(r2["link"], "vv")
        self.assertIn("health", self.tools(vv["key"]))
        cfg = json.load(open(self.cfg_path))
        vk = [k for k in cfg["keys"] if k["name"] == "vv"][0]
        self.assertEqual(vk["invite_chain"], ["xiaobai", "qiqi"])
        self.assertEqual(vk["invited_by"], "qiqi")
        # list: only own invites
        err, lst = self.call(XB, "invite_list")
        self.assertFalse(err)
        self.assertEqual([i["created_by"] for i in lst["invites"]], ["xiaobai"])
        self.assertEqual(lst["limits"]["max_uses"], 2)
        # renew own invite keys + link; over-cap renew rejected
        inv_id = r["invite"]["id"]
        err, rn = self.call(XB, "invite_renew", {"invite_id": inv_id, "days": 2})
        self.assertFalse(err, rn)
        self.assertIn("link", rn["renewed"])
        self.assertIn("key:qiqi", rn["renewed"])
        err, msg = self.call(XB, "invite_renew", {"invite_id": inv_id, "days": 11})
        self.assertTrue(err); self.assertIn("超上限", str(msg))
        # cannot renew/revoke someone else's invite
        err, _ = self.call(qiqi["key"], "invite_revoke", {"invite_id": inv_id})
        self.assertTrue(err)
        # revoke own -> link dead
        err, rv = self.call(XB, "invite_revoke", {"invite_id": inv_id})
        self.assertFalse(err, rv)
        token = r["link"].rsplit("/", 1)[-1]
        code, _, _ = self.http("/join/" + token, {"name": "late"})
        self.assertEqual(code, 404)

    def test_panel_alloc_invite_direction_and_limits(self):
        _, h, body = self.http("/panel/api/login",
                               {"username": "admin", "password": "pw-test"})
        self.assertTrue(json.loads(body)["ok"])
        ck = {"Cookie": h["Set-Cookie"].split(";")[0]}
        _, _, body = self.http("/panel/api/state", headers=ck)
        st = json.loads(body)
        self.assertIn("invite", [d["id"] for d in st["directions"]])
        xb = [k for k in st["keys"] if k["name"] == "xiaobai"][0]
        self.assertEqual(xb["invite_limits"]["max_days"], 10)
        self.assertTrue(xb["tools"]["invite_create"])
        # owner tightens limit -> delegated create respects it immediately
        _, _, body = self.http("/panel/api/invite-limits",
                               {"id": "kxb", "max_uses": 1, "max_days": 3,
                                "max_link_days": 3}, ck)
        self.assertTrue(json.loads(body)["ok"], body)
        err, msg = self.call(XB, "invite_create", {"days": 5})
        self.assertTrue(err); self.assertIn("超上限", str(msg))
        _, _, html = self.http("/")
        self.assertIn("saveInviteLimits", html)
        self.assertIn("邀请上限", html)


if __name__ == "__main__":
    unittest.main()
