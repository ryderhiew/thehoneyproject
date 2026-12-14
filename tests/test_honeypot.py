"""Run with:  python -m unittest discover -s tests"""
import base64
import contextlib
import gzip
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
TMP = tempfile.mkdtemp()
os.environ.update(HONEY_DATA_DIR=TMP, HONEY_RECORDS="3000", HONEY_PORT="0", HONEY_HOST="127.0.0.1",
                  HONEY_DUMP_KBPS="0", HONEY_SECRET="test-secret")
import honeypot  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class HoneypotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = honeypot.App(honeypot.Config())
        cls.server = honeypot.Server(cls.app)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.opener = urllib.request.build_opener(NoRedirect)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def get(self, path, headers=None, data=None):
        req = urllib.request.Request(self.base + path, headers=headers or {}, data=data)
        try:
            r = self.opener.open(req, timeout=20)
            return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def events(self):
        time.sleep(0.2)  # the event is written just after the response is sent
        with open(os.path.join(TMP, "events.jsonl")) as f:
            return [json.loads(line) for line in f]

    def test_permutation_round_trip(self):
        perm = honeypot.Perm(b"k" * 32, 5000000)
        seen = set()
        for i in list(range(2000)) + [4999999]:
            y = perm.enc(i)
            self.assertEqual(perm.dec(y), i)
            seen.add(y)
        self.assertEqual(len(seen), 2001)

    def test_rows_are_stable_and_emails_unique(self):
        gen = self.app.gen
        self.assertEqual(gen.row(42), gen.row(42))
        emails = {gen.email_for(i) for i in range(gen.n)}
        self.assertEqual(len(emails), gen.n)
        self.assertEqual(len({gen.row(i)[1] for i in range(gen.n)}), gen.n)
        self.assertEqual(len({gen.record(i)["mrn"] for i in range(gen.n)}), gen.n)

    def test_verify(self):
        gen = self.app.gen
        self.assertEqual(gen.verify(gen.email_for(1234))["record"]["id"], 1235)
        self.assertEqual(gen.verify(gen.record(1234)["email_enc"])["record"]["id"], 1235)
        self.assertIsNone(gen.verify("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        self.assertIsNone(gen.verify("someone.real1234@mailbox.example"))
        self.assertIsNone(gen.verify("jane.doe@gmail.com"))

    def test_identifies_as_nginx(self):
        status, body, headers = self.get("/nothing-here")
        self.assertEqual(status, 404)
        self.assertIn("nginx", headers["Server"])
        self.assertNotIn(b"Python", body)

    def test_breadcrumb_chain(self):
        status, body, _ = self.get("/.env")
        self.assertEqual(status, 200)
        env = dict(line.split("=", 1) for line in body.decode().splitlines() if "=" in line)
        self.assertEqual(env["FIELD_KEYS_FILE"], "config/secrets.json")
        # planted API key works on the API
        self.assertEqual(self.get("/api/v1/patients")[0], 401)
        self.assertEqual(self.get("/api/v1/patients", {"X-Api-Key": "nope"})[0], 403)
        status, body, _ = self.get("/api/v1/patients?per_page=50", {"X-Api-Key": env["API_KEY"]})
        page = json.loads(body)
        self.assertEqual((status, page["total"], len(page["data"])), (200, 3000, 50))
        # planted admin password works on the login
        form = ("username=sysadmin&password=%s" % env["ADMIN_PASSWORD"]).encode()
        status, _, headers = self.get("/admin/login", data=form)
        self.assertEqual(status, 302)
        cookie = headers["Set-Cookie"].split(";")[0]
        status, body, _ = self.get("/admin/dashboard", {"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"Export all", body)
        self.assertIn(b"******@", body)
        self.assertEqual(self.get("/admin/dashboard")[0], 302)
        self.assertEqual(self.get("/admin/login", data=b"username=admin&password=wrong")[0], 401)
        tags = [e["tag"] for e in self.events()]
        for tag in ("bait_env", "api_users", "admin_login_ok", "admin_login_fail"):
            self.assertIn(tag, tags)

    def test_dump_and_watermark_trace(self):
        status, body, _ = self.get("/backup/")
        self.assertIn(b"patients_full_", body)
        status, body, _ = self.get("/backup/patients_full_20260101.sql.gz")
        sql = gzip.decompress(body).decode()
        self.assertEqual(sql.count("$2y$10$"), 3000)
        self.assertTrue(sql.rstrip().endswith("-- Dump completed"))
        ends = [e for e in self.events() if e["tag"] == "dump_end"]
        self.assertTrue(ends[-1]["completed"])
        token = ends[-1]["wm"]
        # No address is readable in the dump...
        self.assertNotIn("@", sql.split("LOCK TABLES", 1)[1])
        self.assertIn("config/secrets.json", sql)
        # ...until the intruder finds the planted key file and does the decryption themselves.
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        planted = json.loads(self.get("/config/secrets.json")[1])
        self.assertIn("bait_secrets", [e["tag"] for e in self.events()])
        keys = planted["field_encryption"]["keys"]
        aes = AESGCM(base64.b64decode(keys["k1"]["value"]))
        # Every address in the download is marked for this visitor: decrypt any row, and
        # `verify` names who downloaded it, from the plain address or the encrypted value.
        rows = [line for line in sql.splitlines() if line.lstrip("INSERT INTO `patients` VALUES ").startswith("(")]
        self.assertEqual(len(rows), 3000)
        tokens = self.app.log.tokens()
        for line in (rows[0], rows[1234], rows[-1]):
            enc = line.split("'")[1]
            raw = base64.b64decode(enc[3:])
            email = aes.decrypt(raw[:12], raw[12:], None).decode()
            self.assertRegex(email, r"^[a-z._]+\d+@")
            for value in (email, enc):
                result = self.app.gen.verify(value, tokens)
                self.assertEqual(result["match"], "watermark")
                self.assertEqual([v["token"] for v in result["visitors"]], [token])
                self.assertEqual(result["visitors"][0]["served"]["ip"], "127.0.0.1")
        # Last layer: unwrap k2 with k1, decrypt the "personal email", and find out it is a honeypot.
        self.assertEqual(keys["k2"]["wrapped_with"], "k1")
        raw = base64.b64decode(keys["k2"]["value"][3:])
        aes2 = AESGCM(aes.decrypt(raw[:12], raw[12:], None))
        seen = set()
        for line in rows[:200]:
            raw = base64.b64decode(line.split("'")[5][3:])
            contact = aes2.decrypt(raw[:12], raw[12:], None).decode()
            self.assertIn(contact.split("@")[0].rsplit(".", 1)[0], honeypot.REVEALS)
            self.assertTrue(contact.endswith("@" + self.app.gen.alias_domain))
            seen.add(contact)
        self.assertEqual(len(seen), 200)

    def test_comparing_copies_leaves_nothing_to_remove(self):
        gen = self.app.gen
        a, b = gen.watermark("198.51.100.1", "2026-12-14"), gen.watermark("198.51.100.2", "2026-12-14")
        # Two visitors' copies: every record is the same except its address columns...
        addr = {gen.columns.index(c) for c in ("email_enc", "email_hash")}
        for i in range(gen.n):
            ra, rb = gen.row(i, a), gen.row(i, b)
            self.assertEqual([v for k, v in enumerate(ra) if k not in addr],
                             [v for k, v in enumerate(rb) if k not in addr])
            self.assertTrue(all(ra[k] != rb[k] for k in addr))
        # ...and no address is shared, so no subset of rows gives the source away.
        emails_a = [gen.email_for(i, a) for i in range(gen.n)]
        emails_b = [gen.email_for(i, b) for i in range(gen.n)]
        self.assertFalse(set(emails_a) & set(emails_b))
        self.assertEqual(len(set(emails_a)), gen.n)
        # Every address has the same shape, so none stands out within one copy either.
        for e in emails_a:
            self.assertRegex(e, r"^[a-z._]+\d+@[a-z.]+$")
        # The same visitor gets the same copy again.
        self.assertEqual(gen.row(77, a), gen.row(77, a))
        # verify names the visitor for any address of theirs, plain or encrypted.
        tokens = {a: {"ip": "198.51.100.1"}, b: {"ip": "198.51.100.2"}}
        for i in (0, 1500, gen.n - 1):
            for token, emails in ((a, emails_a), (b, emails_b)):
                for value in (emails[i], gen.record(i, token)["email_enc"]):
                    result = gen.verify(value, tokens)
                    self.assertEqual([v["token"] for v in result["visitors"]], [token])
                    self.assertEqual(result["visitors"][0]["record"]["id"], i + 1)

    def test_verify_still_knows_older_addresses(self):
        gen = self.app.gen
        tokens = {"oldtoken": {"ip": "198.51.100.3"}}
        # The tracing rows of earlier versions: first.last.<token>@domain.
        result = gen.verify("laura.santos.oldtoken@mailbox.example", tokens)
        self.assertEqual(result["visitors"][0]["served"]["ip"], "198.51.100.3")
        # Unmarked addresses (`sample`, or downloads from earlier versions) still prove the record.
        self.assertEqual(gen.verify(gen.email_for(5), tokens)["record"]["id"], 6)

    def test_landing_page_and_generated_look(self):
        status, body, _ = self.get("/")
        page = body.decode()
        self.assertEqual(status, 200)
        self.assertIn(self.app.cfg.brand, page)
        self.assertEqual(page.count('class="card"'), 6)
        self.assertNotRegex(page, r"__[A-Z]+__")
        status, body, headers = self.get("/favicon.svg")
        self.assertEqual(headers["Content-Type"], "image/svg+xml")
        self.assertTrue(body.startswith(b"<svg"))
        looks = set()
        for theme in "abcdefgh":
            self.app.cfg.theme = theme
            t = honeypot.Theme(self.app.gen, self.app.cfg)
            looks.add((t.logo(), t.icon("card")))
        self.assertGreaterEqual(len(looks), 6)

    def test_csv_export_needs_login(self):
        self.assertEqual(self.get("/admin/export.csv")[0], 302)
        status, body, _ = self.get("/backup/patients_export.csv")
        self.assertEqual(len(body.decode().strip().splitlines()), 3001)

    def test_webhook_alerts_carry_no_visitor_markup(self):
        posts = []

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        hook = http.server.HTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=hook.serve_forever, daemon=True).start()
        self.app.cfg.webhook = "http://127.0.0.1:%d/" % hook.server_address[1]
        self.app.log.alerted.clear()
        try:
            self.get("/.env?@everyone<https://evil.example|click>[here](https://evil.example)")
            self.app.log.alert(("direct", "x"), "Honeypot: <!channel> @here *bold* `code` [a](https://b) ~x~ ok")
            for _ in range(50):
                if len(posts) >= 2:
                    break
                time.sleep(0.1)
            by_text = sorted(p["text"] for p in posts)
            self.assertEqual(by_text[0], "Honeypot: 127.0.0.1 fetched /.env")
            self.assertEqual(by_text[1], "Honeypot: ??channel? ?here ?bold? ?code? ?a?(https://b) ?x? ok")
            for p in posts:
                self.assertEqual(p["allowed_mentions"], {"parse": []})
                self.assertEqual(p["content"], p["text"])
        finally:
            self.app.cfg.webhook = ""
            self.app.log.alerted.clear()
            hook.shutdown()
            hook.server_close()

    def test_watermark_ledger_survives_log_rotation(self):
        d = tempfile.mkdtemp()
        events = os.path.join(d, "events.jsonl")
        # A token handed out before the ledger existed (an upgraded deployment).
        with open(events, "w") as f:
            f.write(json.dumps({"ts": "2026-01-01T00:00:00Z", "ip": "198.51.100.1", "tag": "dump_start",
                                "wm": "oldtoken"}) + "\n")
        log = honeypot.EventLog(types.SimpleNamespace(data_dir=d, log_max_bytes=600, webhook=""))
        log.open_ledger()
        with contextlib.redirect_stdout(io.StringIO()):
            for tag in ("dump_start", "dump_end"):   # the same token twice: one ledger line
                log.write({"ts": "2026-02-02T00:00:00Z", "ip": "198.51.100.7", "tag": tag, "wm": "newtoken"})
            for _ in range(40):
                log.write({"ts": "2026-02-02T00:00:01Z", "ip": "203.0.113.9", "tag": "probe", "path": "/x" * 30})
        with open(events) as a, open(events + ".1") as b:
            rotated = a.read() + b.read()
        self.assertNotIn("oldtoken", rotated)
        self.assertNotIn("newtoken", rotated)
        tokens = log.tokens()
        self.assertEqual(tokens["oldtoken"]["ip"], "198.51.100.1")
        self.assertEqual(tokens["newtoken"], {"ip": "198.51.100.7", "first_seen": "2026-02-02T00:00:00Z",
                                              "ua": None, "via": "dump_start"})
        with open(log.ledger_path) as f:
            self.assertEqual(len(f.readlines()), 2)
        # A restart reads the ledger back and does not add the token again.
        log2 = honeypot.EventLog(types.SimpleNamespace(data_dir=d, log_max_bytes=600, webhook=""))
        log2.open_ledger()
        self.assertEqual(log2.issued, {"oldtoken", "newtoken"})

    def test_byte_budget(self):
        b = honeypot.ByteBudget(rate=1000, shared_rate=1500, burst=2000)
        self.assertEqual(b.take("a", 2000, now=0), 0)
        self.assertAlmostEqual(b.take("a", 1000, now=0), 1.0)      # a is empty: 1000 bytes at 1000/s
        self.assertEqual(b.take("a", 1000, now=1.0), 0)
        self.assertAlmostEqual(b.take("b", 1000, now=1.0), 1 / 3)  # b is full, but the shared budget is not
        self.assertEqual(b.take("b", 1000, now=1.5), 0)
        self.assertEqual(honeypot.ByteBudget(0, 0, 10).take("a", 10 ** 9), 0)  # 0 = unlimited

    def test_api_is_rate_limited(self):
        key = self.app.gen.api_key()
        saved = self.app.api_budget
        self.app.api_budget = honeypot.ByteBudget(1000, 1000, honeypot.API_MAX_PAGE * self.app.row_bytes)
        try:
            status, body, _ = self.get("/api/v1/patients?per_page=1000", {"X-Api-Key": key})
            self.assertEqual((status, len(json.loads(body)["data"])), (200, 1000))
            # The page actually sent fits the estimate it was charged against.
            self.assertLessEqual(len(body), 1000 * self.app.row_bytes + 200)
            status, body, headers = self.get("/api/v1/patients?per_page=1000", {"X-Api-Key": key})
            self.assertEqual(status, 429)
            self.assertEqual(json.loads(body)["error"], "rate_limited")
            self.assertGreaterEqual(int(headers["Retry-After"]), 1)
            limited = [e for e in self.events() if e["tag"] == "api_rate_limited"]
            self.assertTrue(limited and limited[-1]["used_bait_key"])
        finally:
            self.app.api_budget = saved


if __name__ == "__main__":
    unittest.main()
