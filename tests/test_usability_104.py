#!/usr/bin/env python3
"""Usability tests for 1.0.4 (T-021): nodes_view/node_links + journal_tail.

Black-box isolated instance, same scaffold style as test_security_103.py.
Fake kernel link files under tmp/catmi/{links,share,node}/*.txt, config
node_link_dirs=[tmp/catmi]. A real listening socket provides the
"listening" port; a closed port provides listening=false.

CONTRACT ASSUMPTIONS (bin implementation was still in flight when this
was written -- if the landed design differs, sync these):
- scope name "nodes_view", tool name "node_links", config key
  "node_link_dirs" (list of dirs scanned for links/share/node *.txt,
  or the dirs themselves may be listed).
- node_links returns structuredContent with a list (nodes/links/items)
  of dicts carrying at least: link (or url), protocol/scheme, name,
  port, listening (bool). Extraction below is tolerant of field names.
- Returned links are format-fixed: auth percent-encoded, IPv6 host
  bracketed, "&&" collapsed to "&".
- Only proxy schemes are returned (vless/vmess/trojan/ss/hysteria2/
  tuic/anytls/...); http/ftp/file lines are dropped, non-link lines
  never leak.
- journal_tail stays scope "logs" + service_allowlist; audit log
  records node_links/journal_tail calls without link contents.
"""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "bin", "remote_mcp.py")
ADMIN_PW = "test-admin-pw-104"
USER_OFF_KEY = "rmcp_test104_nodes_off_key"    # user, nodes_view OFF
USER_ON_KEY = "rmcp_test104_nodes_on_key"      # user, nodes_view ON, logs ON
USER_NOLOG_KEY = "rmcp_test104_no_logs_key"    # user, logs OFF
RO_KEY = "rmcp_test104_readonly_key"
SECRET_LINE = "SECRETLINE104-do-not-leak"
AUTH_RAW = "p@ss==w0rd"          # needs percent-encoding in userinfo
AUTH_ENCODED = "p%40ss%3D%3Dw0rd"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ServerFixture:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="rmcp-104-test-")
        self.install = os.path.join(self.tmp, "install")
        self.catmi = os.path.join(self.tmp, "catmi")
        for sub in ("links", "share", "node"):
            os.makedirs(os.path.join(self.catmi, sub))
        os.makedirs(os.path.join(self.install, "bin"))
        with open(os.path.join(self.install, "bin", "remote_mcp.py"), "w") as f:
            f.write("# placeholder program file\n")

        # real listening port vs closed port
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.live_port = self.listener.getsockname()[1]
        self.dead_port = free_port()

        with open(os.path.join(self.catmi, "links", "hy2.txt"), "w") as f:
            f.write(f"hysteria2://{AUTH_RAW}@203.0.113.10:{self.live_port}"
                    f"/?sni=example.com&&insecure=1#node-a\n")
            f.write(f"admin_password={SECRET_LINE}\n")          # non-link line
            f.write("http://203.0.113.10:8080/not-a-node\n")    # scheme not allowed
            f.write("file:///etc/passwd\n")                     # scheme not allowed
        with open(os.path.join(self.catmi, "share", "vless.txt"), "w") as f:
            f.write(f"vless://11111111-2222-3333-4444-555555555555@2001:db8::1"
                    f":{self.live_port}?security=tls&type=tcp#v6-node\n")
        with open(os.path.join(self.catmi, "node", "trojan.txt"), "w") as f:
            f.write(f"trojan://pw123@203.0.113.20:{self.dead_port}#dead-node\n")

        user_scopes = {"view": 1, "logs": 1, "fs_read": 1, "exec": 1}
        cfg = {
            "bind": "127.0.0.1", "port": free_port(),
            "admin_username": "boss",
            "admin_password_hash": sha(ADMIN_PW),
            "allowed_roots": [os.path.join(self.tmp, "work")],
            "service_allowlist": ["demo-service"],
            "node_link_dirs": [self.catmi],
            "unix_users": {"root": "root", "user": "root", "readonly": "root"},
            "use_sudo": True, "audit_log": "audit.jsonl",
            "keys": [
                {"id": "koff", "name": "daily-off", "owner": "小白", "role": "user",
                 "scopes": dict(user_scopes, nodes_view=0),
                 "key_hash": sha(USER_OFF_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "kon", "name": "daily-on", "owner": "小白", "role": "user",
                 "scopes": dict(user_scopes, nodes_view=1),
                 "key_hash": sha(USER_ON_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "knolog", "name": "daily-nolog", "owner": "小白", "role": "user",
                 "scopes": dict(user_scopes, logs=0, nodes_view=1),
                 "key_hash": sha(USER_NOLOG_KEY), "enabled": True, "rate_per_min": 600},
                {"id": "kro", "name": "observer", "owner": "观察者", "role": "readonly",
                 "scopes": {"view": 1, "logs": 1, "fs_read": 1},
                 "key_hash": sha(RO_KEY), "enabled": True, "rate_per_min": 600},
            ],
        }
        os.makedirs(os.path.join(self.tmp, "work"), exist_ok=True)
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
        self.listener.close()

    def http(self, method, path, body=None, key=None):
        req = urllib.request.Request(self.base + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("Authorization", "Bearer " + key)
        try:
            with urllib.request.urlopen(req, data=data, timeout=10) as r:
                raw = r.read().decode()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return e.code, {"raw": raw}

    def rpc(self, method, params=None, key=USER_ON_KEY):
        return self.http("POST", "/mcp",
                         {"jsonrpc": "2.0", "id": 1, "method": method,
                          "params": params or {}}, key=key)


def node_items(result):
    """Tolerantly extract node dicts from structuredContent."""
    sc = result.get("structuredContent") or {}
    for field in ("nodes", "links", "items", "node_links"):
        if isinstance(sc.get(field), list):
            return [x for x in sc[field] if isinstance(x, dict)]
    if isinstance(sc, list):
        return [x for x in sc if isinstance(x, dict)]
    return []


def item_link(item):
    return item.get("link") or item.get("url") or item.get("uri") or ""


class Usability104Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerFixture()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def call(self, name, args=None, key=USER_ON_KEY):
        status, body = self.srv.rpc(
            "tools/call", {"name": name, "arguments": args or {}}, key)
        self.assertEqual(status, 200, body)
        return body["result"]

    # 1. nodes_view scope gates node_links, default off = denied
    def test_nodes_view_switch_gates_node_links(self):
        r = self.call("node_links", {}, USER_OFF_KEY)
        self.assertTrue(r["isError"],
                        f"node_links with nodes_view off must be denied: {r}")
        self.assertNotIn(AUTH_ENCODED, json.dumps(r))
        r = self.call("node_links", {}, USER_ON_KEY)
        self.assertFalse(r["isError"], r)
        self.assertTrue(node_items(r), f"no node items returned: {r}")

    # 2. link format fixes: percent-encode auth, bracket IPv6, collapse &&
    def test_link_format_fixes(self):
        r = self.call("node_links", {}, USER_ON_KEY)
        self.assertFalse(r["isError"], r)
        blob = json.dumps(r)
        self.assertIn(AUTH_ENCODED, blob, "auth must be percent-encoded")
        self.assertNotIn(AUTH_RAW, blob, "raw auth must not survive")
        self.assertIn("[2001:db8::1]", blob, "IPv6 host must be bracketed")
        self.assertNotIn("&&", blob, "'&&' must collapse to '&'")

    # 2b. listening annotation: live port true, dead port false
    def test_listening_annotation(self):
        r = self.call("node_links", {}, USER_ON_KEY)
        items = node_items(r)
        self.assertTrue(items, r)
        by_port = {}
        for it in items:
            port = it.get("port")
            if port is None:  # derive from link
                link = item_link(it)
                tail = link.rsplit(":", 1)[-1]
                port = int("".join(c for c in tail if c.isdigit()) or 0)
            by_port[int(port)] = it
        self.assertIn(self.srv.live_port, by_port, items)
        self.assertIn(self.srv.dead_port, by_port, items)
        self.assertIs(by_port[self.srv.live_port].get("listening"), True,
                      by_port[self.srv.live_port])
        self.assertIs(by_port[self.srv.dead_port].get("listening"), False,
                      by_port[self.srv.dead_port])

    # 3. non-link lines and non-whitelisted schemes never leak
    def test_no_non_link_or_bad_scheme_leak(self):
        r = self.call("node_links", {}, USER_ON_KEY)
        blob = json.dumps(r)
        self.assertNotIn(SECRET_LINE, blob)
        self.assertNotIn("admin_password", blob)
        self.assertNotIn("file://", blob)
        self.assertNotIn("not-a-node", blob)

    # 4. journal_tail: allowlist + logs scope both enforced
    def test_journal_tail_allowlist_and_scope(self):
        r = self.call("journal_tail", {"unit": "sshd", "lines": 5}, USER_ON_KEY)
        self.assertTrue(r["isError"],
                        f"journal_tail outside allowlist must be denied: {r}")
        r = self.call("journal_tail", {"unit": "demo-service", "lines": 5},
                      USER_NOLOG_KEY)
        self.assertTrue(r["isError"],
                        f"journal_tail with logs off must be denied: {r}")

    # 5. security spot-check: install config still hard-denied (1.0.3)
    def test_readonly_still_cannot_read_config(self):
        r = self.call("fs_read", {"path": self.srv.cfg_path}, RO_KEY)
        self.assertTrue(r["isError"], r)
        self.assertNotIn(sha(ADMIN_PW), json.dumps(r))

    # 6. audit records the access but never the link contents
    def test_audit_has_no_link_plaintext(self):
        r = self.call("node_links", {}, USER_ON_KEY)
        self.assertFalse(r["isError"], r)
        blob = ""
        if os.path.exists(self.srv.audit_path):
            blob = open(self.srv.audit_path).read()
        self.assertIn("node_links", blob, "node_links access must be audited")
        for secret in (AUTH_RAW, AUTH_ENCODED, "pw123",
                       "11111111-2222-3333-4444-555555555555",
                       USER_ON_KEY, USER_OFF_KEY):
            self.assertNotIn(secret, blob, f"audit leaked {secret!r}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
