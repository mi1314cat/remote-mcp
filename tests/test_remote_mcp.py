#!/usr/bin/env python3
"""Integration tests: real server subprocess + HTTP, no mocks."""
import hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
ADMIN_PW = "test-admin-pw"
FULL_KEY = "rmcp_test_full_key_0001"
RO_KEY = "rmcp_test_readonly_key_0002"
COLLAB_KEY = "rmcp_test_collab_key_0003"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class RemoteMcpV2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rmcp-v2-test-")
        cls.work = os.path.join(cls.tmp, "work")
        os.makedirs(os.path.join(cls.work, "sub"))
        with open(os.path.join(cls.work, "app.conf"), "w") as f:
            f.write("port=8788\npassword=hunter2secret\ntoken=abc123token\n")
        os.symlink("/etc", os.path.join(cls.work, "escape"))
        scopes_ro = {"view": 1, "logs": 1, "fs_read": 1, "exec_readonly": 1}
        scopes_collab = {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 1,
                         "exec_readonly": 1, "exec": 1, "upload": 1, "download": 1}
        all_scopes = ["view", "logs", "fs_read", "fs_write", "exec_readonly",
                      "exec", "exec_shell", "service_restart", "upload",
                      "download", "sensitive_view"]
        cfg = {
            "bind": "127.0.0.1", "port": free_port(),
            "admin_username": "boss",
            "admin_password_hash": sha(ADMIN_PW),
            "allowed_roots": [cls.work],
            "service_allowlist": ["demo-service"],
            "unix_users": {"root": "root", "user": "root", "readonly": "root"},
            "use_sudo": True, "trust_proxy": True, "audit_log": "audit.jsonl",
            "keys": [
                {"id": "kfull", "name": "xiaobai", "owner": "小白", "role": "root",
                 "scopes": {s: True for s in all_scopes},
                 "key_hash": sha(FULL_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "kro", "name": "observer", "owner": "观察者", "role": "readonly",
                 "scopes": scopes_ro, "key_hash": sha(RO_KEY),
                 "enabled": True, "rate_per_min": 600},
                {"id": "kcol", "name": "qiqi", "owner": "柒柒", "role": "user",
                 "scopes": scopes_collab, "key_hash": sha(COLLAB_KEY),
                 "enabled": True, "rate_per_min": 600},
            ],
        }
        cls.port = cfg["port"]
        cls.cfg_path = os.path.join(cls.tmp, "config.json")
        with open(cls.cfg_path, "w") as f:
            json.dump(cfg, f)
        cls.proc = subprocess.Popen(
            [sys.executable, SERVER, "--config", cls.cfg_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cls.base = f"http://127.0.0.1:{cls.port}"
        for _ in range(50):
            try:
                cls.http("GET", "/healthz")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start: " + cls.proc.stdout.read())

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)

    @classmethod
    def http(cls, method, path, body=None, key=None, cookie=None, headers=None):
        req = urllib.request.Request(cls.base + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("Authorization", "Bearer " + key)
        if cookie:
            req.add_header("Cookie", cookie)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, data=data, timeout=10) as r:
                raw = r.read().decode()
                return r.status, dict(r.headers), json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, dict(e.headers), json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return e.code, dict(e.headers), {"raw": raw}

    def rpc(self, method, params=None, key=FULL_KEY):
        return self.http("POST", "/mcp",
                         {"jsonrpc": "2.0", "id": 1, "method": method,
                          "params": params or {}}, key=key)

    def call(self, name, args=None, key=FULL_KEY):
        status, _, body = self.rpc("tools/call", {"name": name, "arguments": args or {}}, key)
        self.assertEqual(status, 200, body)
        return body["result"]

    # --- protocol ---
    def test_initialize_and_list(self):
        status, _, body = self.rpc("initialize", {"protocolVersion": "2025-03-26"})
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["protocolVersion"], "2025-03-26")
        status, _, body = self.rpc("tools/list", key=RO_KEY)
        names = [t["name"] for t in body["result"]["tools"]]
        self.assertIn("exec_readonly", names)
        self.assertNotIn("exec", names)       # readonly key never sees write tools
        self.assertNotIn("fs_write", names)
        ro = next(t for t in body["result"]["tools"] if t["name"] == "fs_read")
        self.assertTrue(ro["annotations"]["readOnlyHint"])

    def test_notifications_202_and_get_405_and_origin(self):
        status, _, _ = self.http("POST", "/mcp",
                                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                 key=FULL_KEY)
        self.assertEqual(status, 202)
        status, _, _ = self.http("GET", "/mcp", key=FULL_KEY)
        self.assertEqual(status, 405)
        status, _, _ = self.http("POST", "/mcp",
                                 {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                 key=FULL_KEY, headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    def test_wrong_key_401(self):
        status, _, _ = self.rpc("ping", key="rmcp_wrong")
        self.assertEqual(status, 401)
        status, _, _ = self.http("POST", "/mcp",
                                 {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 401)

    # --- readonly truth ---
    def test_readonly_can_inspect_config_redacted(self):
        r = self.call("fs_read", {"path": os.path.join(self.work, "app.conf")}, RO_KEY)
        self.assertFalse(r["isError"], r)
        content = r["structuredContent"]["content"]
        self.assertIn("port=8788", content)
        self.assertNotIn("hunter2secret", content)
        self.assertNotIn("abc123token", content)
        self.assertIn("REDACTED", content)

    def test_readonly_write_denied(self):
        for name, args in [("fs_write", {"path": os.path.join(self.work, "x.txt"),
                                        "content": "hi"}),
                           ("exec", {"argv": ["touch", os.path.join(self.work, "x")]}),
                           ("service_restart", {"unit": "demo-service"}),
                           ("upload", {"path": os.path.join(self.work, "x"),
                                       "data_base64": "aGk="})]:
            r = self.call(name, args, RO_KEY)
            self.assertTrue(r["isError"], (name, r))
            self.assertIn("permission denied", r["content"][0]["text"])

    def test_readonly_exec_ok_and_injection_denied(self):
        r = self.call("exec_readonly", {"argv": ["hostname"]}, RO_KEY)
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["exit_code"], 0)
        r = self.call("exec_readonly",
                      {"argv": ["cat", os.path.join(self.work, "app.conf")]}, RO_KEY)
        self.assertFalse(r["isError"], r)
        self.assertNotIn("hunter2secret", r["structuredContent"]["stdout"])
        bad = [["hostname;id"], ["hostname", "&&", "id"], ["echo", "$(id)"],
               ["cat", os.path.join(self.work, "app.conf"), "|", "grep", "port"],
               ["python3", "-c", "import os"], ["sed", "-i", "s/a/b/",
                os.path.join(self.work, "app.conf")],
               ["find", self.work, "-exec", "id", ";"],
               ["curl", "-o", os.path.join(self.work, "x"), "http://example.com"],
               ["systemctl", "restart", "demo-service"],
               ["cat", "/etc/passwd"]]
        for argv in bad:
            r = self.call("exec_readonly", {"argv": argv}, RO_KEY)
            self.assertTrue(r["isError"], (argv, r))

    def test_path_traversal_and_symlink_denied(self):
        for p in [os.path.join(self.work, "..", "config.json"),
                  os.path.join(self.work, "escape", "passwd"),
                  "/etc/passwd"]:
            r = self.call("fs_read", {"path": p}, FULL_KEY)
            self.assertTrue(r["isError"], (p, r))

    def test_sensitive_path_denied_for_collab(self):
        p = os.path.join(self.work, "my_token.txt")
        with open(p, "w") as f:
            f.write("x")
        r = self.call("fs_read", {"path": p}, COLLAB_KEY)
        self.assertTrue(r["isError"], r)
        r = self.call("fs_read", {"path": p}, FULL_KEY)  # root + sensitive_view
        self.assertFalse(r["isError"], r)

    def test_blacklist_even_for_root(self):
        for argv in [["systemctl", "stop", "sshd"], ["ufw", "disable"],
                     ["useradd", "evil"], ["reboot"]]:
            r = self.call("exec", {"argv": argv}, FULL_KEY)
            self.assertTrue(r["isError"], (argv, r))
        r = self.call("exec", {"shell": "systemctl stop ssh"}, FULL_KEY)
        self.assertTrue(r["isError"], r)

    def test_write_roundtrip(self):
        p = os.path.join(self.work, "sub", "note.txt")
        r = self.call("fs_write", {"path": p, "content": "hello v2\n"}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["sha256"], sha("hello v2\n"))
        r = self.call("fs_edit", {"path": p, "old": "v2", "new": "v3"}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)
        r = self.call("download", {"path": p}, COLLAB_KEY)
        import base64
        self.assertEqual(base64.b64decode(r["structuredContent"]["data_base64"]),
                         b"hello v3\n")

    def test_shell_needs_own_switch(self):
        r = self.call("exec", {"shell": "echo hi"}, COLLAB_KEY)  # exec on, shell off
        self.assertTrue(r["isError"], r)
        r = self.call("exec", {"argv": ["echo", "hi"]}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)

    # --- panel + dynamic permission (the headline requirement) ---
    def panel_cookie(self):
        status, headers, body = self.http("POST", "/panel/api/login",
                                          {"username": "boss", "password": ADMIN_PW})
        self.assertTrue(body["ok"])
        return headers["Set-Cookie"].split(";")[0]

    def test_panel_toggle_takes_effect_next_call(self):
        cookie = self.panel_cookie()
        # qiqi can exec now
        r = self.call("exec", {"argv": ["echo", "before"]}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)
        # admin turns OFF exec switch in panel
        status, _, body = self.http("POST", "/panel/api/toggle",
                                    {"id": "kcol", "scope": "exec", "value": False},
                                    cookie=cookie)
        self.assertEqual(status, 200, body)
        # next call with the SAME key: exec denied, readonly still works
        r = self.call("exec", {"argv": ["echo", "after"]}, COLLAB_KEY)
        self.assertTrue(r["isError"], r)
        r = self.call("sys_info", {}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)
        r = self.call("exec_readonly", {"argv": ["hostname"]}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)
        # turn back on, works again, key never changed
        self.http("POST", "/panel/api/toggle",
                  {"id": "kcol", "scope": "exec", "value": True}, cookie=cookie)
        r = self.call("exec", {"argv": ["echo", "again"]}, COLLAB_KEY)
        self.assertFalse(r["isError"], r)

    def test_panel_create_key_and_preset_and_disable(self):
        cookie = self.panel_cookie()
        status, _, body = self.http("POST", "/panel/api/keys",
                                    {"name": "newbie", "owner": "新人",
                                     "preset": "readonly"}, cookie=cookie)
        self.assertEqual(status, 200, body)
        new_key, kid = body["key"], body["id"]
        r = self.call("sys_info", {}, new_key)
        self.assertFalse(r["isError"], r)
        r = self.call("exec", {"argv": ["id"]}, new_key)
        self.assertTrue(r["isError"], r)
        self.http("POST", "/panel/api/enable", {"id": kid, "value": False}, cookie=cookie)
        status, _, _ = self.rpc("ping", key=new_key)
        self.assertEqual(status, 401)

    def test_panel_requires_login(self):
        status, _, _ = self.http("GET", "/panel/api/state")
        self.assertEqual(status, 401)
        status, _, body = self.http("POST", "/panel/api/login", {"password": "wrong"})
        self.assertFalse(body["ok"])
        # wrong username rejected even with right password
        status, _, body = self.http("POST", "/panel/api/login",
                                    {"username": "admin", "password": ADMIN_PW})
        self.assertFalse(body["ok"])
        status, _, body = self.http("POST", "/panel/api/login",
                                    {"username": "boss", "password": ADMIN_PW})
        self.assertTrue(body["ok"])


    def test_panel_logout_and_session_expiry(self):
        # login sets a 12h Max-Age cookie by default
        status, headers, body = self.http(
            "POST", "/panel/api/login",
            {"username": "boss", "password": ADMIN_PW})
        self.assertTrue(body["ok"])
        self.assertIn("Max-Age=43200", headers["Set-Cookie"])
        cookie = headers["Set-Cookie"].split(";")[0]
        status, _, _ = self.http("GET", "/panel/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        # logout kills the session server-side and clears the cookie:
        # same cookie afterwards (refresh) must stay logged out
        status, headers, body = self.http("POST", "/panel/api/logout", {},
                                          cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        status, _, _ = self.http("GET", "/panel/api/state", cookie=cookie)
        self.assertEqual(status, 401)
        # no cookie at all -> 401 (login page)
        status, _, _ = self.http("GET", "/panel/api/state")
        self.assertEqual(status, 401)
        # configurable expiry: tiny TTL, session dies on its own
        with open(self.cfg_path) as f:
            cfg = json.load(f)
        cfg["session_ttl_hours"] = 0.0005  # ~1.8s
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        try:
            cookie = self.panel_cookie()
            status, _, _ = self.http("GET", "/panel/api/state", cookie=cookie)
            self.assertEqual(status, 200)
            time.sleep(2.2)
            status, _, _ = self.http("GET", "/panel/api/state", cookie=cookie)
            self.assertEqual(status, 401)
        finally:
            del cfg["session_ttl_hours"]
            with open(self.cfg_path, "w") as f:
                json.dump(cfg, f)

    def test_client_config_follows_host(self):
        cookie = self.panel_cookie()
        # domain in -> https domain config out
        status, _, body = self.http("GET", "/panel/api/state", cookie=cookie,
                                    headers={"Host": "mcp.example.com"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["mcp_url"], "https://mcp.example.com/mcp")
        k = next(k for k in body["keys"] if k["name"] == "qiqi")
        srv = k["client_config"]["mcpServers"]["remote-mcp-qiqi"]
        self.assertEqual(srv["url"], "https://mcp.example.com/mcp")
        self.assertEqual(srv["headers"]["Authorization"], "Bearer <你的钥匙>")
        self.assertIn("https://mcp.example.com/mcp", k["curl_example"])
        # IP:port in -> IP:port config out
        status, _, body = self.http("GET", "/panel/api/state", cookie=cookie,
                                    headers={"Host": "203.0.113.10:8798"})
        self.assertEqual(body["mcp_url"], "http://203.0.113.10:8798/mcp")
        # tunnel forwarded headers win over Host
        status, _, body = self.http("GET", "/panel/api/state", cookie=cookie,
                                    headers={"Host": "203.0.113.10:8798",
                                             "X-Forwarded-Host": "tunnel.example.com",
                                             "X-Forwarded-Proto": "https"})
        self.assertEqual(body["mcp_url"], "https://tunnel.example.com/mcp")

    def test_create_and_rotate_return_real_config(self):
        cookie = self.panel_cookie()
        status, _, body = self.http("POST", "/panel/api/keys",
                                    {"name": "agent-x", "owner": "测试",
                                     "preset": "readonly"}, cookie=cookie,
                                    headers={"Host": "mcp.example.com"})
        self.assertEqual(status, 200, body)
        srv = body["client_config"]["mcpServers"]["remote-mcp-agent-x"]
        self.assertEqual(srv["url"], "https://mcp.example.com/mcp")
        self.assertEqual(srv["headers"]["Authorization"], "Bearer " + body["key"])
        old_key, kid = body["key"], body["id"]
        status, _, body = self.http("POST", "/panel/api/rotate", {"id": kid},
                                    cookie=cookie)
        self.assertEqual(status, 200, body)
        self.assertNotEqual(body["key"], old_key)
        status, _, _ = self.rpc("ping", key=old_key)
        self.assertEqual(status, 401)          # old key dead immediately
        r = self.call("sys_info", {}, body["key"])
        self.assertFalse(r["isError"], r)      # new key works


    def test_panel_embedded_js_syntax_valid(self):
        # Regression gate (2026-12-31): PANEL_HTML was a non-raw string, so
        # \' in inline onclick handlers lost its backslash and the whole
        # panel script died in the browser while API tests stayed green.
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available for JS syntax check")
        with urllib.request.urlopen(self.base + "/", timeout=10) as r:
            html = r.read().decode()
        scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
        self.assertTrue(scripts, "panel page has no embedded script")
        for i, js in enumerate(scripts):
            path = os.path.join(self.tmp, f"panel-{i}.js")
            with open(path, "w") as f:
                f.write(js)
            proc = subprocess.run([node, "--check", path],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0,
                             f"embedded JS #{i} syntax error:\n{proc.stderr}")


    def test_panel_mascot_assets_served(self):
        # HD originals: posters 1200x1792 (~360-395KB), videos 1080x1440
        # (~5.6-6.9MB). Size floors guard against recompressed/blurry assets.
        floors = {"whale.jpg": 300000, "dragon.jpg": 300000,
                  "whale.mp4": 5000000, "dragon.mp4": 5000000}
        for name, magic in [("whale.jpg", b"\xff\xd8"), ("dragon.jpg", b"\xff\xd8"),
                            ("whale.mp4", None), ("dragon.mp4", None)]:
            with urllib.request.urlopen(self.base + "/panel/assets/" + name,
                                        timeout=10) as r:
                body = r.read()
                self.assertEqual(r.status, 200)
                self.assertGreater(len(body), floors[name], name)
                self.assertIn("max-age=86400", r.headers.get("Cache-Control", ""))
                if magic:
                    self.assertTrue(body.startswith(magic), name)
                else:
                    self.assertIn(b"ftyp", body[:16], name)
        status, _, _ = self.http("GET", "/panel/assets/nope.jpg")
        self.assertEqual(status, 404)
        # Range support for video streaming/seek
        req = urllib.request.Request(self.base + "/panel/assets/whale.mp4",
                                     headers={"Range": "bytes=0-1023"})
        with urllib.request.urlopen(req, timeout=10) as r:
            self.assertEqual(r.status, 206)
            self.assertEqual(len(r.read()), 1024)
            self.assertTrue(r.headers.get("Content-Range", "").startswith("bytes 0-1023/"))
        with urllib.request.urlopen(self.base + "/", timeout=10) as r:
            html = r.read().decode()
        self.assertIn("MascotBG.init", html)
        self.assertIn("退出登录", html)
        # 1.0.0 formal baseline (seamless parallax, ex-2.1.4). The 2.1.5
        # click-interaction variant felt wrong to the user and was rolled
        # back 2026-12-31; it lives in deprecated/ and must not redeploy.
        self.assertIn("2.2.1", html + open(
            os.path.join(os.path.dirname(__file__), "..", "bin",
                         "remote_mcp.py")).read())

    def test_audit_log_written_without_tokens(self):
        self.call("sys_info", {}, RO_KEY)
        self.call("exec", {"argv": ["id"]}, RO_KEY)  # denied, still audited
        path = os.path.join(self.tmp, "audit.jsonl")
        with open(path) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        self.assertTrue(any(l["tool"] == "sys_info" and l["ok"] for l in lines))
        self.assertTrue(any(l["tool"] == "exec" and not l["ok"] for l in lines))
        blob = json.dumps(lines)
        for secret in (FULL_KEY, RO_KEY, COLLAB_KEY, "hunter2secret"):
            self.assertNotIn(secret, blob)


if __name__ == "__main__":
    unittest.main(verbosity=2)
