"""Run with:  python -m unittest discover -s tests"""
import base64
import gzip
import json
import os
import sys
import tempfile
import threading
import time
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
        marked = [line for line in sql.splitlines() if "'" + token.upper() + "'" in line]
        self.assertGreaterEqual(len(marked), 1)
        enc = marked[0].split("'")[1]
        raw = base64.b64decode(enc[3:])
        email = aes.decrypt(raw[:12], raw[12:], None).decode()
        self.assertIn("." + token + "@", email)
        for value in (email, enc):
            result = self.app.gen.verify(value, self.app.log.tokens())
            self.assertEqual(result["match"], "watermark")
        # Last layer: unwrap k2 with k1, decrypt the "personal email", and find out it is a honeypot.
        self.assertEqual(keys["k2"]["wrapped_with"], "k1")
        raw = base64.b64decode(keys["k2"]["value"][3:])
        aes2 = AESGCM(aes.decrypt(raw[:12], raw[12:], None))
        rows = [line for line in sql.splitlines() if line.lstrip("INSERT INTO `patients` VALUES ").startswith("(")]
        seen = set()
        for line in rows[:200]:
            raw = base64.b64decode(line.split("'")[5][3:])
            contact = aes2.decrypt(raw[:12], raw[12:], None).decode()
            self.assertIn(contact.split("@")[0].rsplit(".", 1)[0], honeypot.REVEALS)
            self.assertTrue(contact.endswith("@" + self.app.gen.alias_domain))
            seen.add(contact)
        self.assertEqual(len(seen), 200)
        self.assertEqual(result["served"]["ip"], "127.0.0.1")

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


if __name__ == "__main__":
    unittest.main()
