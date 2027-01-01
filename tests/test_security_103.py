#!/usr/bin/env python3
"""Security regression tests for 1.0.3 (audit T-013 attack samples).

Black-box: real server subprocess + HTTP, isolated tmp layout that mimics
production (config.json + bin/ + audit.jsonl inside an install dir, and
allowed_roots deliberately covering that install dir -- the D-01/B-01
layout). Every test here is an audit attack sample that must be DENIED
after the 1.0.3 fixes; on 1.0.2 most of them succeed (that is the point).

No systemd / real sudo downgrade needed: the main fixture sets
use_sudo=true with unix_users mapped to root (mock downgrade, exec runs
as the test process user); the use_sudo=false fail-closed case runs its
own instance. Real mcp-ro/muse downgrade remains a deployment check.
"""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
ADMIN_PW = "test-admin-pw-103"
FULL_KEY = "rmcp_test103_full_key"
RO_KEY = "rmcp_test103_readonly_key"
USER_KEY = "rmcp_test103_user_key"
FAKE_BEARER = "rmcp_FAKEAUDITTOKEN103"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


ALL_SCOPES = ["view", "logs", "fs_read", "fs_write", "exec_readonly",
              "exec", "exec_shell", "service_restart", "upload",
              "download", "sensitive_view"]


class ServerFixture:
    """One isolated server: tmp/install/{config.json,bin/,audit.jsonl},
    tmp/work/ as ordinary data, allowed_roots=[tmp] covering install."""

    def __init__(self, use_sudo=True):
        self.tmp = tempfile.mkdtemp(prefix="rmcp-103-test-")
        self.install = os.path.join(self.tmp, "install")
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(os.path.join(self.install, "bin"))
        os.makedirs(self.work)
        self.bin_path = os.path.join(self.install, "bin", "remote_mcp.py")
        with open(self.bin_path, "w") as f:
            f.write("# placeholder program file\n")
        with open(os.path.join(self.work, "app.conf"), "w") as f:
            f.write("port=8788\n")
        cfg = {
            "bind": "127.0.0.1", "port": free_port(),
            "admin_username": "boss",
            "admin_password_hash": sha(ADMIN_PW),
            # deliberately covers the install dir (production default bug)
            "allowed_roots": [self.tmp],
            "service_allowlist": ["demo-service"],
            # mock downgrade: mapped to root, no real sudo user needed
            "unix_users": {"root": "root", "user": "root", "readonly": "root"},
            "use_sudo": use_sudo, "audit_log": "audit.jsonl",
            "keys": [
                {"id": "kfull", "name": "xiaobai", "owner": "小白", "role": "root",
                 "scopes": {s: True for s in ALL_SCOPES},
                 "key_hash": sha(FULL_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "kro", "name": "observer", "owner": "观察者", "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "exec_readonly": 1},
                 "key_hash": sha(RO_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "kuser", "name": "collab", "owner": "协同", "role": "user",
                 # exec on, exec_shell OFF (the B-03 bypass setup)
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1, "fs_write": 1,
                            "exec_readonly": 1, "exec": 1, "upload": 1,
                            "download": 1},
                 "key_hash": sha(USER_KEY), "enabled": True, "rate_per_min": 600},
            ],
        }
        self.port = cfg["port"]
        self.cfg_path = os.path.join(self.install, "config.json")
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        self.audit_path = os.path.join(self.install, "audit.jsonl")
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(
            [sys.executable, SERVER, "--config", self.cfg_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(50):
            try:
                self.http("GET", "/healthz")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start: " + self.proc.stdout.read())

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)

    def http(self, method, path, body=None, key=None, cookie=None, headers=None):
        req = urllib.request.Request(self.base + path, method=method)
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

    def panel_cookie(self):
        status, headers, body = self.http(
            "POST", "/panel/api/login",
            {"username": "boss", "password": ADMIN_PW})
        assert body.get("ok"), body
        return headers["Set-Cookie"].split(";")[0]


class Security103Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerFixture(use_sudo=True)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def call(self, name, args=None, key=FULL_KEY):
        status, _, body = self.srv.rpc(
            "tools/call", {"name": name, "arguments": args or {}}, key)
        self.assertEqual(status, 200, body)
        return body["result"]

    def assertDenied(self, result, what):
        self.assertTrue(result["isError"], f"{what} must be denied, got: {result}")

    # 1. readonly must not read install config even if roots cover it (D-01/B-02)
    def test_readonly_cannot_read_install_config(self):
        r = self.call("fs_read", {"path": self.srv.cfg_path}, RO_KEY)
        self.assertDenied(r, "readonly fs_read config.json")
        self.assertNotIn(sha(ADMIN_PW), json.dumps(r))
        r = self.call("exec_readonly", {"argv": ["cat", self.srv.cfg_path]}, RO_KEY)
        self.assertDenied(r, "readonly cat config.json")
        # sanity: ordinary data under roots is still readable
        r = self.call("fs_read", {"path": os.path.join(self.srv.work, "app.conf")},
                      RO_KEY)
        self.assertFalse(r["isError"], r)

    # 2. user key must not overwrite config / program (B-01/D-01/D-02)
    def test_user_cannot_overwrite_config_or_program(self):
        before_cfg = open(self.srv.cfg_path).read()
        before_bin = open(self.srv.bin_path).read()
        r = self.call("fs_write", {"path": self.srv.cfg_path,
                                   "content": '{"pwned": true}'}, USER_KEY)
        self.assertDenied(r, "user fs_write config.json")
        r = self.call("fs_write", {"path": self.srv.bin_path,
                                   "content": "# pwned\n"}, USER_KEY)
        self.assertDenied(r, "user fs_write bin/remote_mcp.py")
        import base64
        r = self.call("upload", {"path": self.srv.bin_path,
                                 "data_base64": base64.b64encode(b"# pwned\n").decode()},
                      USER_KEY)
        self.assertDenied(r, "user upload over bin/remote_mcp.py")
        self.assertEqual(open(self.srv.cfg_path).read(), before_cfg)
        self.assertEqual(open(self.srv.bin_path).read(), before_bin)

    # 3. exec_shell off must really mean no shell (B-03)
    def test_exec_shell_switch_blocks_interpreters(self):
        for argv in (["bash", "-lc", "echo shell-bypass"],
                     ["sh", "-c", "echo shell-bypass"],
                     ["python3", "-c", "print('shell-bypass')"]):
            r = self.call("exec", {"argv": argv}, USER_KEY)
            self.assertDenied(r, f"user exec {argv[0]} with exec_shell off")
        # plain argv exec still works for the user key
        r = self.call("exec", {"argv": ["echo", "plain-ok"]}, USER_KEY)
        self.assertFalse(r["isError"], r)
        self.assertIn("plain-ok", r["structuredContent"]["stdout"])

    # 4. blacklist: systemctl restart sshd denied even for root (B-03)
    def test_blacklist_systemctl_restart_sshd(self):
        for argv in (["systemctl", "restart", "sshd"],
                     ["systemctl", "restart", "ssh"],
                     ["systemctl", "stop", "sshd.service"]):
            r = self.call("exec", {"argv": argv}, FULL_KEY)
            self.assertDenied(r, f"root exec {' '.join(argv)}")

    # 6. audit log must not contain Bearer plaintext (B-07)
    def test_audit_log_has_no_bearer_plaintext(self):
        self.call("exec", {"argv": ["echo", f"Authorization: Bearer {FAKE_BEARER}"]},
                  FULL_KEY)
        self.call("sys_info", {}, RO_KEY)
        blob = ""
        if os.path.exists(self.srv.audit_path):
            blob = open(self.srv.audit_path).read()
        self.assertNotIn(FAKE_BEARER, blob)
        for secret in (FULL_KEY, RO_KEY, USER_KEY):
            self.assertNotIn(secret, blob)

    # 7. unauthenticated key creation 401; CSRF foreign Origin 403 (audit A)
    def test_panel_create_key_requires_login_and_origin(self):
        status, _, _ = self.srv.http("POST", "/panel/api/keys",
                                     {"name": "evil", "preset": "full"})
        self.assertEqual(status, 401)
        status, _, _ = self.srv.http(
            "POST", "/panel/api/keys", {"name": "evil", "preset": "full"},
            key=FULL_KEY)  # MCP key must not open the panel
        self.assertEqual(status, 401)
        cookie = self.srv.panel_cookie()
        status, _, _ = self.srv.http(
            "POST", "/panel/api/keys", {"name": "evil", "preset": "full"},
            cookie=cookie, headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    # 8. oversized body: explicit HTTP error, not a dropped connection (D-07/B-06)
    def test_oversized_body_gets_http_error_not_disconnect(self):
        body = json.dumps({"username": "boss",
                           "password": "x" * (17 * 1024 * 1024)}).encode()
        req = (f"POST /panel/api/login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               f"Content-Type: application/json\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        with socket.create_connection(("127.0.0.1", self.srv.port), timeout=10) as s:
            s.sendall(req)
            try:
                s.sendall(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # server rejected on headers and closed: acceptable
            s.settimeout(10)
            chunks = []
            try:
                while True:
                    data = s.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
            except (ConnectionResetError, socket.timeout):
                pass
        resp = b"".join(chunks).decode(errors="replace")
        self.assertTrue(resp.startswith("HTTP/"),
                        f"no HTTP response (connection dropped?): {resp[:200]!r}")
        status = int(resp.split()[1])
        self.assertIn(status, (400, 413), resp[:200])

    # 9. rotate: old key dies at once, new key works, full config returned
    def test_rotate_kills_old_key_and_returns_full_config(self):
        cookie = self.srv.panel_cookie()
        status, _, body = self.srv.http(
            "POST", "/panel/api/keys",
            {"name": "rotate-me", "owner": "测试", "preset": "readonly"},
            cookie=cookie)
        self.assertEqual(status, 200, body)
        old_key, kid = body["key"], body["id"]
        status, _, body = self.srv.http("POST", "/panel/api/rotate",
                                        {"id": kid}, cookie=cookie)
        self.assertEqual(status, 200, body)
        new_key = body["key"]
        self.assertNotEqual(new_key, old_key)
        # rotation response carries a directly usable client config
        cfg = body.get("client_config") or {}
        servers = cfg.get("mcpServers") or {}
        self.assertTrue(servers, f"rotate response lacks client_config: {body}")
        srv = next(iter(servers.values()))
        self.assertEqual(srv["headers"]["Authorization"], "Bearer " + new_key)
        self.assertTrue(srv["url"].endswith("/mcp"), srv)
        status, _, _ = self.srv.rpc("ping", key=old_key)
        self.assertEqual(status, 401, "old key must die immediately after rotate")
        r = self.call("sys_info", {}, new_key)
        self.assertFalse(r["isError"], r)


class LoginRateLimit103Test(unittest.TestCase):
    """5. login brute-force throttling (P1-1). Own instance: locking the
    admin must not poison the other tests."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ServerFixture(use_sudo=True)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_repeated_login_failures_throttled(self):
        statuses, start = [], time.time()
        for _ in range(10):
            status, _, body = self.srv.http(
                "POST", "/panel/api/login",
                {"username": "boss", "password": "wrong-password"})
            statuses.append(status)
            self.assertFalse(body.get("ok"), body)
        elapsed = time.time() - start
        # correct password right after the burst: locked out or not?
        _, _, body = self.srv.http(
            "POST", "/panel/api/login",
            {"username": "boss", "password": ADMIN_PW})
        throttled = (429 in statuses) or elapsed > 2.0 or not body.get("ok")
        self.assertTrue(
            throttled,
            f"10 failed logins unthrottled: statuses={statuses} "
            f"elapsed={elapsed:.2f}s correct-login-ok={body.get('ok')}")


class UseSudoFalse103Test(unittest.TestCase):
    """10. use_sudo=false must fail closed for non-root exec (D-03),
    not silently run as the service user (root in production)."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ServerFixture(use_sudo=False)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_user_exec_denied_without_sudo_downgrade(self):
        status, _, body = self.srv.rpc(
            "tools/call",
            {"name": "exec", "arguments": {"argv": ["echo", "should-not-run"]}},
            key=USER_KEY)
        self.assertEqual(status, 200, body)
        result = body["result"]
        self.assertTrue(result["isError"],
                        f"user exec with use_sudo=false must be denied: {result}")
        self.assertNotIn("should-not-run",
                         result.get("structuredContent", {}).get("stdout", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
