import http.client
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
import unittest
from io import StringIO
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import konsole_relay as kr


class RelayTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="kr-test-")
        self.conf = os.path.join(self.tmpdir, "conf")
        self.tok_file = os.path.join(self.conf, "token")
        self.audit_file = os.path.join(self.conf, "audit.log")
        self.test_token = secrets.token_urlsafe(32)
        kr.reset_rate_limits()

        self.patchers = [
            mock.patch.object(kr, "CONF", self.conf),
            mock.patch.object(kr, "TOKEN_FILE", self.tok_file),
            mock.patch.object(kr, "AUDIT", self.audit_file),
        ]
        for p in self.patchers:
            p.start()

        kr.Handler.token = self.test_token
        self.srv = kr.RelayHTTPServer(("127.0.0.1", 0), kr.Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=2)
        kr.Handler.token = ""
        kr.reset_rate_limits()
        for p in reversed(self.patchers):
            p.stop()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _req(self, method, path, headers=None, body=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            hdrs = {}
            if headers:
                hdrs.update(headers)
            conn.putrequest(method, path, skip_host=True)
            conn.putheader("Host", host if host is not None else f"127.0.0.1:{self.port}")
            for k, v in hdrs.items():
                conn.putheader(k, v)
            if body is not None and "Content-Length" not in hdrs:
                raw = body if isinstance(body, bytes) else body.encode("utf-8")
                conn.putheader("Content-Length", str(len(raw)))
            else:
                raw = body if isinstance(body, bytes) else (body.encode("utf-8") if body is not None else None)
            conn.endheaders()
            if raw is not None:
                conn.send(raw)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def _auth_hdrs(self, extra=None):
        h = {"Authorization": f"Bearer {self.test_token}"}
        if extra:
            h.update(extra)
        return h

    def test_01_health_get_head_and_security_headers(self):
        status, hdrs, data = self._req("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"ok": True})
        low = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(low.get("server"), "konsole-relay")
        self.assertNotIn("Python", low.get("server", ""))
        self.assertEqual(low.get("x-content-type-options"), "nosniff")
        self.assertEqual(low.get("x-frame-options"), "DENY")
        self.assertEqual(low.get("referrer-policy"), "no-referrer")
        self.assertEqual(low.get("cache-control"), "no-store")
        self.assertIn("default-src 'none'", low.get("content-security-policy", ""))
        self.assertNotIn("access-control-allow-origin", low)

        h_status, h_hdrs, h_data = self._req("HEAD", "/health")
        self.assertEqual(h_status, 200)
        self.assertEqual(h_data, b"")
        self.assertEqual({k.lower(): v for k, v in h_hdrs.items()}.get("x-frame-options"), "DENY")

    def test_02_fail_closed_empty_or_short_token(self):
        os.makedirs(self.conf, mode=0o700, exist_ok=True)
        with open(self.tok_file, "w", encoding="utf-8") as f:
            f.write("")
        with self.assertRaises(RuntimeError):
            kr.load_token(create=False)
        with open(self.tok_file, "w", encoding="utf-8") as f:
            f.write("too-short")
        with self.assertRaises(RuntimeError):
            kr.load_token(create=False)

        kr.Handler.token = ""
        status, _, data = self._req("GET", "/sessions", headers={"Authorization": "Bearer "})
        self.assertEqual(status, 503)
        self.assertIn("unavailable", json.loads(data)["error"])

    def test_03_dns_rebinding_host_rejected(self):
        status, _, data = self._req("GET", "/health", host="evil.example.invalid")
        self.assertEqual(status, 400)
        self.assertIn("Host", json.loads(data)["error"])

        status2, _, _ = self._req("GET", "/health", host="127.0.0.1:9999")
        self.assertEqual(status2, 400)

        status3, _, _ = self._req("GET", "/health", host=f"localhost:{self.port}")
        self.assertEqual(status3, 200)

    def test_04_cross_origin_and_sec_fetch_site_rejected(self):
        st1, hdrs1, _ = self._req("GET", "/health", headers={"Origin": "https://evil.example"})
        self.assertEqual(st1, 403)
        self.assertNotIn("access-control-allow-origin", {k.lower(): v for k, v in hdrs1.items()})

        st2, _, _ = self._req(
            "POST", "/send",
            headers=self._auth_hdrs({"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}),
            body=json.dumps({"target": "123/1", "text": "id"}),
        )
        self.assertEqual(st2, 403)

        st3, _, _ = self._req("GET", "/health", headers={"Sec-Fetch-Site": "none"})
        self.assertEqual(st3, 200)

    def test_05_options_returns_json_405_without_cors(self):
        st, hdrs, data = self._req("OPTIONS", "/send")
        self.assertEqual(st, 405)
        low = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(low.get("content-type"), "application/json")
        self.assertIn("GET", low.get("allow", ""))
        self.assertNotIn("access-control-allow-origin", low)
        self.assertEqual(json.loads(data)["error"], "method not allowed")

    def test_06_content_length_bounds_and_invalid_json(self):
        st_neg, _, data_neg = self._req("POST", "/send", headers=self._auth_hdrs({"Content-Length": "-1"}))
        self.assertEqual(st_neg, 400)
        self.assertIn("Content-Length", json.loads(data_neg)["error"])

        st_nan, _, _ = self._req("POST", "/send", headers=self._auth_hdrs({"Content-Length": "abc"}))
        self.assertEqual(st_nan, 400)

        st_big, _, data_big = self._req("POST", "/send", headers=self._auth_hdrs({"Content-Length": "70000"}))
        self.assertEqual(st_big, 413)
        self.assertEqual(json.loads(data_big)["error"], "too large")

        st_bad_json, _, _ = self._req("POST", "/send", headers=self._auth_hdrs(), body="{bad json")
        self.assertEqual(st_bad_json, 400)

    def test_07_resolve_valid_forms_and_strict_dbus_validation(self):
        self.assertEqual(kr.resolve("123/2"), ("org.kde.konsole-123", 2))
        self.assertEqual(kr.resolve("org.kde.konsole-9/1"), ("org.kde.konsole-9", 1))
        self.assertEqual(kr.resolve("55"), ("org.kde.konsole-55", 1))

        for bad in (
            "org.kde.plasmashell/1",
            "--system/1",
            "org.kde.konsole-123/0",
            "org.kde.konsole-123/-1",
            "org.kde.konsole-abc/1",
            "0",
            "-flag",
            "",
        ):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                kr.resolve(bad)

        with self.assertRaises(ValueError):
            kr.send("org.kde.plasmashell", 1, "id")
        with self.assertRaises(ValueError):
            kr.read_text("org.kde.konsole-1", 0, 10)

    def test_08_http_send_rejects_non_konsole_target(self):
        st, _, data = self._req(
            "POST", "/send",
            headers=self._auth_hdrs({"Content-Type": "application/json"}),
            body=json.dumps({"target": "org.kde.plasmashell/1", "text": "x"}),
        )
        self.assertEqual(st, 400)
        self.assertIn("invalid Konsole service", json.loads(data)["error"])

    def test_09_lines_clamping_and_validation(self):
        self.assertEqual(kr.clamp_lines(9999), kr.MAX_LINES)
        self.assertEqual(kr.clamp_lines("40"), 40)
        for bad in (-1, 0, "abc", "-5"):
            with self.assertRaises(ValueError):
                kr.clamp_lines(bad)

        st_bad, _, _ = self._req("GET", "/read?target=123/1&lines=-1", headers=self._auth_hdrs())
        self.assertEqual(st_bad, 400)

        st_nan, _, _ = self._req("GET", "/read?target=123/1&lines=abc", headers=self._auth_hdrs())
        self.assertEqual(st_nan, 400)

        sample_rows = "\n".join(f"line-{i}" for i in range(600))
        with mock.patch.object(kr, "qd", return_value=sample_rows):
            st_ok, _, data = self._req("GET", "/read?target=123/1&lines=9999", headers=self._auth_hdrs())
            self.assertEqual(st_ok, 200)
            payload = json.loads(data)
            self.assertEqual(len(payload["text"].splitlines()), kr.MAX_LINES)

    def test_10_agy_redacts_home_path_and_audits(self):
        fake_dir = os.path.join(self.tmpdir, "conv")
        os.makedirs(fake_dir, exist_ok=True)
        fake_file = os.path.join(fake_dir, "session.log")
        with open(fake_file, "w", encoding="utf-8") as f:
            f.write("hello line 1\nhello line 2\n")

        fake_home_path = f"/home/testuser/.gemini/antigravity-cli/conversations/session.log"
        self.assertEqual(kr.redact_home(fake_home_path), "~/.gemini/antigravity-cli/conversations/session.log")

        with mock.patch.object(kr.glob, "glob", return_value=[fake_file]):
            st, _, data = self._req("GET", "/agy?lines=5", headers=self._auth_hdrs())
            self.assertEqual(st, 200)
            payload = json.loads(data)
            self.assertNotIn("/home/", payload["file"] or "")
            self.assertEqual(payload["lines"], ["hello line 1", "hello line 2"])

        with open(self.audit_file, "r", encoding="utf-8") as f:
            entries = [json.loads(line) for line in f if line.strip()]
        self.assertTrue(any(e.get("event") == "agy" and e.get("source") == "http" for e in entries))

    def test_11_auth_401_rate_limit_429_and_audit(self):
        for _ in range(kr.RATE_LIMIT_MAX_FAILS):
            st, _, _ = self._req("GET", "/sessions", headers={"Authorization": "Bearer wrong-token-value"})
            self.assertEqual(st, 401)

        st_rl, hdrs_rl, data_rl = self._req("GET", "/sessions", headers={"Authorization": "Bearer wrong-token-value"})
        self.assertEqual(st_rl, 429)
        low = {k.lower(): v for k, v in hdrs_rl.items()}
        self.assertIn("retry-after", low)
        self.assertIn("too many", json.loads(data_rl)["error"])

        with open(self.audit_file, "r", encoding="utf-8") as f:
            events = [json.loads(line)["event"] for line in f if line.strip()]
        self.assertEqual(events.count("auth_fail"), kr.RATE_LIMIT_MAX_FAILS)
        self.assertIn("auth_rate_limited", events)

    def test_12_audit_secret_scrubbing_permissions_and_rotation(self):
        os.makedirs(self.conf, mode=0o755, exist_ok=True)
        os.chmod(self.conf, 0o755)
        with open(self.audit_file, "w", encoding="utf-8") as f:
            f.write("")
        os.chmod(self.audit_file, 0o644)

        fake_bearer = "Bearer " + "x" * 40
        fake_sk = "sk-" + "a1b2c3d4e5f6g7h8"
        with mock.patch.object(kr, "qd") as q:
            kr.send("org.kde.konsole-1", 1, f"curl -H '{fake_bearer}' {fake_sk} password=supersecret", False)
            self.assertEqual(q.call_count, 1)

        self.assertEqual(oct(os.stat(self.conf).st_mode & 0o777), "0o700")
        self.assertEqual(oct(os.stat(self.audit_file).st_mode & 0o777), "0o600")
        with open(self.audit_file, "r", encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("x" * 40, raw)
        self.assertNotIn("a1b2c3d4e5f6g7h8", raw)
        self.assertNotIn("supersecret", raw)
        self.assertIn("[REDACTED]", raw)

        # Trigger 1 MiB rollover
        with open(self.audit_file, "w", encoding="utf-8") as f:
            f.write("A" * (kr.AUDIT_MAX_BYTES + 10))
        kr.audit({"event": "post_rotate", "source": "test"})
        self.assertTrue(os.path.exists(self.audit_file + ".1"))
        self.assertEqual(oct(os.stat(self.audit_file + ".1").st_mode & 0o777), "0o600")
        self.assertLess(os.path.getsize(self.audit_file), 1024)

    def test_13_concurrent_send_per_session_lock_no_interleaving(self):
        events = []

        def fake_qd(svc, path, method, arg):
            events.append(arg)
            if arg != "\r":
                time.sleep(0.05)
            return ""

        with mock.patch.object(kr, "qd", side_effect=fake_qd):
            t1 = threading.Thread(target=kr.send, args=("org.kde.konsole-7", 1, "CMD_ONE", True, "test"))
            t2 = threading.Thread(target=kr.send, args=("org.kde.konsole-7", 1, "CMD_TWO", True, "test"))
            t1.start()
            time.sleep(0.01)
            t2.start()
            t1.join(timeout=3)
            t2.join(timeout=3)

        self.assertEqual(len(events), 4)
        # Must be paired [CMD_ONE, '\r', CMD_TWO, '\r'] or [CMD_TWO, '\r', CMD_ONE, '\r'] — never interleaved
        self.assertEqual(events[1], "\r")
        self.assertEqual(events[3], "\r")
        self.assertEqual({events[0], events[2]}, {"CMD_ONE", "CMD_TWO"})

    def test_14_http_sessions_and_read_auditing(self):
        with mock.patch.object(kr, "list_all", return_value=[{"service": "org.kde.konsole-1", "session": 1, "title": "bash"}]):
            st, _, data = self._req("GET", "/sessions", headers=self._auth_hdrs())
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(data)[0]["service"], "org.kde.konsole-1")

        with mock.patch.object(kr, "qd", side_effect=["row1\nrow2", ""]):
            st2, _, data2 = self._req("GET", "/read?target=1/1&lines=10", headers=self._auth_hdrs())
            self.assertEqual(st2, 200)
            self.assertEqual(json.loads(data2)["text"], "row1\nrow2")

        with open(self.audit_file, "r", encoding="utf-8") as f:
            entries = [json.loads(line) for line in f if line.strip()]
        self.assertTrue(any(e.get("event") == "read" and e.get("source") == "http" for e in entries))

    def test_15_internal_error_redacted_500(self):
        with mock.patch.object(kr, "list_all", side_effect=RuntimeError("/home/secretuser/qdbus internal crash")):
            st, _, data = self._req("GET", "/sessions", headers=self._auth_hdrs())
            self.assertEqual(st, 500)
            body = json.loads(data)
            self.assertEqual(body["error"], "internal relay error")
            self.assertNotIn("secretuser", body["error"])

    def test_16_init_token_create_and_rotate(self):
        t1 = kr.load_token(create=True)
        self.assertTrue(kr.is_valid_token(t1))
        self.assertEqual(oct(os.stat(self.tok_file).st_mode & 0o777), "0o600")
        t2 = kr.load_token(create=True, rotate=True)
        self.assertTrue(kr.is_valid_token(t2))
        self.assertNotEqual(t1, t2)
        self.assertEqual(oct(os.stat(self.tok_file).st_mode & 0o777), "0o600")

    def test_17_cli_json_subcommands_ls_health_status_audit(self):
        # health --json against our isolated ephemeral test server
        buf = StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = kr.main(["health", "--port", str(self.port), "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["ok"])

        # ls --json
        buf2 = StringIO()
        with mock.patch.object(kr, "list_all", return_value=[{"service": "org.kde.konsole-42", "session": 1, "title": "zsh", "shell_pid": 42, "fg_pid": 42, "fg_cmd": "zsh"}]), \
             mock.patch.object(sys, "stdout", buf2):
            rc2 = kr.main(["ls", "--json"])
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(buf2.getvalue())[0]["service"], "org.kde.konsole-42")

        # status --json (mock systemctl + list_all so isolated)
        buf3 = StringIO()
        with mock.patch.object(kr, "list_all", return_value=[]), \
             mock.patch.object(sys, "stdout", buf3):
            rc3 = kr.main(["status", "--port", str(self.port), "--json"])
        self.assertEqual(rc3, 0)
        st_payload = json.loads(buf3.getvalue())
        self.assertEqual(st_payload["port"], self.port)
        self.assertTrue(st_payload["health"]["ok"])
        self.assertNotIn("/home/", json.dumps(st_payload))

        # audit --json
        kr.audit({"event": "cli_test", "source": "test", "text": "hello"})
        buf4 = StringIO()
        with mock.patch.object(sys, "stdout", buf4):
            rc4 = kr.main(["audit", "-n", "5", "--json"])
        self.assertEqual(rc4, 0)
        aud_payload = json.loads(buf4.getvalue())
        self.assertEqual(len(aud_payload["entries"]), 1)
        self.assertEqual(aud_payload["entries"][0]["event"], "cli_test")

    def test_18_qd_rejects_leading_dash_option_injection(self):
        with self.assertRaises(ValueError):
            kr.qd("--system", "/Sessions/1", "org.kde.konsole.Session.title")
        with self.assertRaises(ValueError):
            kr.qd("org.kde.konsole-1", "--literal", "org.kde.konsole.Session.title")

    def test_19_ambiguous_or_missing_substring_resolution(self):
        fake_sessions = [
            {"service": "org.kde.konsole-10", "session": 1, "title": "~ : agy", "fg_cmd": "agy"},
            {"service": "org.kde.konsole-20", "session": 1, "title": "~ : agy", "fg_cmd": "agy"},
        ]
        with mock.patch.object(kr, "list_all", return_value=fake_sessions):
            with self.assertRaises(ValueError):
                kr.resolve("agy")
            with self.assertRaises(LookupError):
                kr.resolve("nonexistent-tab")


if __name__ == "__main__":
    unittest.main()
