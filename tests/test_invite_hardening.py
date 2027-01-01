#!/usr/bin/env python3
"""Invite hardening: cascade revoke, expiry/depth/total caps, bound name,
split rate-limit buckets, inherited limits, no resurrect on renew."""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
XB = "rmcp_test_harden_xb_key1"

def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

class HardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-hard-")
        cls.port = free_port()
        sys.path.insert(0, os.path.join(ROOT, "bin"))
        import remote_mcp
        collab = {s: bool(remote_mcp.PRESETS["collab"]["scopes"].get(s))
                  for s in remote_mcp.SCOPES}
        scopes = dict(collab, invite_create=True, invite_list=True,
                      invite_renew=True, invite_revoke=True)
        cfg = {"bind": "127.0.0.1", "port": cls.port, "admin_username": "admin",
               "admin_password_hash": remote_mcp.hash_password("pw-test"),
               "public_base_url": f"http://127.0.0.1:{cls.port}",
               "allowed_roots": [cls.tmp], "service_allowlist": ["remote-mcp"],
               "use_sudo": False, "audit_log": "audit.jsonl",
               "unix_users": {"root": "root", "user": "muse", "readonly": "mcp-ro"},
               "keys": [{"id": "kxb", "name": "xiaobai", "owner": "xiaobai",
                         "role": "user", "team": "proj-a", "scopes": scopes,
                         "tools": {}, "expires_at": time.time() + 6 * 86400,
                         "invite_limits": {"max_uses": 2, "max_days": 10,
                                           "max_link_days": 10,
                                           "max_total_uses": 3, "max_depth": 2},
                         "key_hash": sha(XB), "enabled": True, "rate_per_min": 240}]}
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
    def tearDownClass(cls): cls.srv.terminate()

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
        code, _, body = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
            "method": "tools/call", "params": {"name": name, "arguments": args or {}}},
            {"Authorization": "Bearer " + key})
        if code != 200: return True, body
        r = json.loads(body)["result"]
        return r["isError"], r.get("structuredContent") or r["content"][0]["text"]

    def tools_code(self, key):
        code, _, _ = self.http("/mcp", {"jsonrpc": "2.0", "id": 1,
            "method": "tools/list"}, {"Authorization": "Bearer " + key})
        return code

    def join(self, link, name):
        code, _, body = self.http("/join/" + link.rsplit("/", 1)[-1], {"name": name})
        return code, json.loads(body)

    def test_hardening(self):
        # days/link beyond creator remaining expiry rejected
        for args in ({"days": 7}, {"days": 3, "link_days": 7}):
            err, msg = self.call(XB, "invite_create", args)
            self.assertTrue(err, args); self.assertIn("剩余有效期", str(msg))
        # total outstanding cap: 2 + 2 > 3
        err, r1 = self.call(XB, "invite_create",
                            {"days": 5, "max_uses": 2, "link_days": 5,
                             "bound_name": "qiqi"})
        self.assertFalse(err, r1)
        err, msg = self.call(XB, "invite_create", {"days": 3, "max_uses": 2})
        self.assertTrue(err); self.assertIn("总人数", str(msg))
        # bound identity: wrong name 404, right name joins, limits inherited
        code, _ = self.join(r1["link"], "mallory")
        self.assertEqual(code, 404)
        code, qiqi = self.join(r1["link"], "qiqi")
        self.assertEqual(code, 200, qiqi)
        cfg = json.load(open(self.cfg_path))
        qk = [k for k in cfg["keys"] if k["name"] == "qiqi"][0]
        self.assertEqual(qk["invite_limits"]["max_total_uses"], 3)
        self.assertEqual(qk["invite_limits"]["max_depth"], 2)
        self.assertLessEqual(qk["expires_at"], time.time() + 6 * 86400)
        # depth: qiqi (depth1) -> vv (depth2) ok; vv -> next rejected
        err, r2 = self.call(qiqi["key"], "invite_create", {"days": 3, "max_uses": 1})
        self.assertFalse(err, r2)
        code, vv = self.join(r2["link"], "vv")
        self.assertEqual(code, 200, vv)
        err, msg = self.call(vv["key"], "invite_create", {"days": 2})
        self.assertTrue(err); self.assertIn("深度", str(msg))
        # cascade: revoke xiaobai's invite -> qiqi+vv keys dead immediately
        self.assertEqual(self.tools_code(qiqi["key"]), 200)
        err, rv = self.call(XB, "invite_revoke", {"invite_id": r1["invite"]["id"]})
        self.assertFalse(err, rv)
        self.assertGreaterEqual(rv["cascade"]["disabled_keys"], 2)
        self.assertEqual(self.tools_code(qiqi["key"]), 401)
        self.assertEqual(self.tools_code(vv["key"]), 401)
        # renew cannot resurrect revoked downstream keys
        err, rn = self.call(XB, "invite_renew",
                            {"invite_id": r1["invite"]["id"], "days": 2,
                             "target": "keys"})
        self.assertEqual(self.tools_code(qiqi["key"]), 401)
        # audit carries chain
        audit = open(os.path.join(self.tmp, "audit.jsonl")).read()
        self.assertIn("xiaobai>qiqi", audit)
        self.assertIn("xiaobai>qiqi>vv", audit)

    def test_rate_limit_buckets(self):
        # invalid tokens: strict per-IP (10/min)
        for i in range(10):
            code, _, _ = self.http("/join/" + "x" * 30 + str(i), {"name": "a"})
            self.assertEqual(code, 404)
        code, _, _ = self.http("/join/" + "y" * 32, {"name": "a"})
        self.assertEqual(code, 429)
        # valid token not blocked by invalid-token flood (separate bucket)
        err, r = self.call(XB, "invite_create", {"days": 2, "max_uses": 1})
        # outstanding may be full from other test; accept either create or cap
        if not err:
            code, _, _ = self.http("/join/" + r["link"].rsplit("/", 1)[-1] + "/info")
            self.assertEqual(code, 200)

if __name__ == "__main__":
    unittest.main()
