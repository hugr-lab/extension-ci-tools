#!/usr/bin/env python3
"""Tests of kista_publish.py against a local fake kista (python3 -m unittest scripts/test_kista_publish.py).

They need OpenSSH 8.1 or later: the fake kista checks each signature with ssh-keygen -Y verify."""

import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unicodedata
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kista_publish  # noqa: E402
import time  # noqa: E402


# kista's metadata settings' defaults, as it answers them with an entry's metadata (spec 0050)
DEFAULT_LIMITS = {"summary_max": 160, "license_max": 100, "url_max": 400, "icon_max_size": 256 * 1024, "icon_min_side": 64,
                  "icon_max_side": 512}
# those the script checks before an upload
DEFAULT_LIMITS_KIT = {k: DEFAULT_LIMITS[k] for k in ("summary_max", "icon_max_size", "icon_min_side", "icon_max_side")}


def tenant_whoami(fingerprint):
    """kista's whoami for a key (its spec 0053 phase 5a-3): the tenant, its own source, the key."""
    return {"tenant": "acme", "source": "tenant:acme", "key": {"id": "k1", "fingerprint": fingerprint}}


def publisher_whoami(publishers=({"publisher": "ci", "id": "p1", "credential": "key:x"},),
                     grants=({"principal": "publisher:ci", "verbs": ["publish"]},)):
    """A kista's whoami for a key before its spec 0053 phase 5a-3 (kista fe6e841): the key's publisher
    and its grants (by default a publish grant without a channel: the catalogue's)."""
    return {"tenant": "acme", "provider": "key", "publishers": list(publishers), "grants": list(grants), "holds_admin": False}


class _Clock:
    """The time module, with sleep recorded instead of slept, and the monotonic clock moved by it."""

    def __init__(self, sleep):
        self.record, self.offset = sleep, 0

    def sleep(self, seconds):
        self.record(seconds)
        self.offset += seconds

    def monotonic(self):
        return time.monotonic() + self.offset

    def __getattr__(self, name):
        return getattr(time, name)


def extension(path, platform="linux_amd64", version="1.2.0", magic="4", abi="CPP", duckdb="v2.0.0"):
    """Writes a fake extension: a body, DuckDB's metadata block, and an empty signature; returns it."""
    fields = [magic, platform, duckdb, version, abi, "", "", ""]
    block = b"".join(f.encode().ljust(32, b"\0") for f in reversed(fields))
    data = b"\x7fELF" + os.urandom(600) + block + b"\0" * 256
    with open(path, "wb") as f:
        f.write(data)
    return data


class Fake(http.server.BaseHTTPRequestHandler):
    answers = []  # statuses to answer, in order, or (status, problem type); then 201 (POST) or 200
    requests = []
    bodies = []
    signed = []  # (method, path, body, Kista-Statement, Kista-Signature)
    retry_after = "0"
    whoami = {}
    build = {}  # a publication's answer (kista spec 0053 phase 4c: its source and placements)
    meta = None  # the catalogue entry's metadata (kista's answer); None: no entry (404)
    members = ()  # the members a metadata write has (as kista: a write replaces them all; any other is refused)
    limits = None  # the bounds answered with the metadata (kista spec 0050); None: none (an older kista)
    meanwhile = []  # changes another writer makes to the metadata after each refused write, in order
    entry_on_post = False  # a catalogue publication makes the entry (its first), when there is none
    puts = []  # the metadata writes' bodies, decoded
    detail = ""  # a problem's detail (else the fake's own)

    def answer(self, default, body):
        status = Fake.answers.pop(0) if Fake.answers else default
        status, kind = status if isinstance(status, tuple) else (status, None)
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", Fake.retry_after)
        if status in (301, 302, 307):
            self.send_header("Location", "http://127.0.0.2:9/elsewhere")
        self.end_headers()
        if kind:
            body = {"type": "urn:kista:problem:" + kind, "status": status, "detail": Fake.detail or "the fake's " + kind}
        elif status >= 300:
            body = {"error": "status %d" % status}
        self.wfile.write(json.dumps(body).encode())
        return status

    def record(self, method):
        n = int(self.headers["Content-Length"] or 0)
        body = self.rfile.read(n) if n else b""
        u = urllib.parse.urlparse(self.path)
        Fake.requests.append((u.path, urllib.parse.parse_qs(u.query), self.headers["Authorization"], len(body)))
        Fake.signed.append((method, self.path, body, self.headers["Kista-Statement"], self.headers["Kista-Signature"]))
        return u.path, body

    def do_POST(self):
        path, body = self.record("POST")
        Fake.bodies.append((body, self.headers["Content-Type"]))
        if self.answer(201, Fake.build if "/catalogue/" in path else {"id": "r1"}) < 300 and Fake.meta is None and Fake.entry_on_post:
            Fake.meta = {k: None for k in Fake.members}

    def do_GET(self):  # whoami, or an entry's metadata
        path, _ = self.record("GET")
        if path.endswith("/meta"):
            if Fake.meta is None:
                Fake.answers.insert(0, 404)
            self.answer(200, dict(Fake.meta or {}, **({"limits": Fake.limits} if Fake.limits is not None else {})))
        else:
            self.answer(200, Fake.whoami)

    def do_PUT(self):  # an entry's metadata
        _, body = self.record("PUT")
        want = json.loads(body)
        Fake.puts.append((want, self.headers["Content-Type"]))
        # as kista: the summary stored trimmed and NFC, within its limit; an icon is a PNG
        if want.get("summary") is not None:
            want["summary"] = unicodedata.normalize("NFC", want["summary"].strip())
        icon = want.get("icon")
        summary_max = (Fake.limits or DEFAULT_LIMITS)["summary_max"]
        if want.get("summary") and len(want["summary"]) > summary_max or set(want) - set(Fake.members) or \
                icon and "data" in icon and not base64.b64decode(icon["data"]).startswith(b"\x89PNG"):
            Fake.answers.insert(0, (400, "invalid"))
        if self.answer(200, {}) != 200:
            if Fake.meanwhile:
                Fake.meta.update(Fake.meanwhile.pop(0))
            return
        if icon and "data" in icon:
            icon = {"sha256": hashlib.sha256(base64.b64decode(icon["data"])).hexdigest(), "width": 64, "height": 64}
        # the whole metadata replaced: a member left out, or "", is cleared
        Fake.meta = dict(Fake.meta or {}, **{k: want.get(k) or None for k in Fake.members if k != "icon"}, icon=icon,
                         signed_at="2026-10-30T10:00:00Z")

    def log_message(self, *a):
        pass


class Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d" % cls.srv.server_port
        # the publisher's key, and the allowed-signers file ssh-keygen -Y verify reads
        cls.keys = tempfile.mkdtemp()
        cls.key_file = os.path.join(cls.keys, "publisher_key")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ci", "-f", cls.key_file], check=True)
        with open(cls.key_file) as f:
            cls.key = f.read()
        with open(cls.key_file + ".pub") as f:
            pub = f.read().split()
        cls.allowed = os.path.join(cls.keys, "allowed")
        with open(cls.allowed, "w") as f:
            f.write("ci %s %s\n" % (pub[0], pub[1]))
        cls.fingerprint = subprocess.run(["ssh-keygen", "-l", "-f", cls.key_file + ".pub"], check=True, capture_output=True,
                                         text=True).stdout.split()[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.keys, ignore_errors=True)

    def setUp(self):
        Fake.answers, Fake.requests, Fake.bodies, Fake.signed, Fake.retry_after = [], [], [], [], "0"
        Fake.build = {"state": "available", "source": "tenant:acme", "placed": [{"channel": "prod", "state": "active"}]}
        # kista since spec 0050: the links and the licence text beside the summary and the icon
        Fake.members = ("summary", "icon", "docs", "homepage", "repository", "license")
        Fake.meta, Fake.puts, Fake.detail = {k: None for k in Fake.members}, [], ""
        Fake.limits, Fake.meanwhile, Fake.entry_on_post = dict(DEFAULT_LIMITS), [], False
        # one of the tenant's keys (kista spec 0053 phase 5a-3): it holds no grant
        Fake.whoami = tenant_whoami(self.fingerprint)
        self.sleeps = []
        self.dir = tempfile.mkdtemp()
        # the key's private files go here, so a test sees what is left behind
        self.runner_temp = os.path.join(self.dir, "runner-temp")
        os.mkdir(self.runner_temp)
        os.environ["RUNNER_TEMP"] = self.runner_temp
        os.environ.pop("KISTA_PUBLISHER_KEY", None)
        # kista_publish's own clock only: the time module's sleep is shared (the test server's
        # thread, Python's own) and a global patch records their sleeps too
        self._time = kista_publish.time
        kista_publish.time = _Clock(self.sleeps.append)

    def tearDown(self):
        kista_publish.time = self._time
        os.environ.pop("RUNNER_TEMP", None)
        self.assertEqual(os.listdir(self.runner_temp), [], "a copy of the key left behind")
        shutil.rmtree(self.dir, ignore_errors=True)

    def verify(self, method, path, body, st, sig):
        """What kista checks: the statement names this request, and the signature is the key's."""
        text = base64.b64decode(st).decode("ascii")
        lines = text.split("\n")
        self.assertEqual(lines[:4], ["kista-request v1", "method " + method, "path " + path, "sha256 " + hashlib.sha256(body).hexdigest()])
        self.assertRegex(lines[4], r"^signed-at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual((len(lines), lines[5]), (6, ""))
        armored = "-----BEGIN SSH SIGNATURE-----\n" + sig + "\n-----END SSH SIGNATURE-----\n"
        sig_file = os.path.join(self.dir, "sig")
        with open(sig_file, "w") as f:
            f.write(armored)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", self.allowed, "-I", "ci", "-n", "kista-request@v1", "-s", sig_file],
                           input=text.encode("ascii"), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def run_main(self, *paths, key=None, url=None, extra=()):
        """main, with a summary: its code and the summary; its stdout in self.stdout."""
        os.environ["KISTA_PUBLISHER_KEY"] = self.key if key is None else key
        summary = os.path.join(self.dir, "summary.md")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = kista_publish.main(["--url", (url or self.url) + "/", "--tenant", "acme", "--summary", summary,
                                       *extra, *paths])
        self.stdout = out.getvalue()
        if not os.path.exists(summary):
            return code, ""
        with open(summary) as f:
            text = f.read()
        os.remove(summary)
        return code, text

    def test_footer(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p, "osx_arm64", "0.3.1")
        self.assertEqual(kista_publish.footer(p), ("myext", "0.3.1", "osx_arm64"))
        # a C API build: field 2 is the C API version, the extension version is field 3 as ever
        extension(p, version="0.4.0", abi="C_STRUCT", duckdb="v1.2.0")
        self.assertEqual(kista_publish.footer(p), ("myext", "0.4.0", "linux_amd64"))
        extension(p, version="")
        self.assertRaises(kista_publish.Refused, kista_publish.footer, p)
        extension(p, magic="3")
        self.assertRaises(kista_publish.Refused, kista_publish.footer, p)
        with open(p, "wb") as f:
            f.write(b"short")
        self.assertRaises(kista_publish.Refused, kista_publish.footer, p)

    def test_publish_and_skip_wasm(self):
        sent = {}
        for arch in ["linux_amd64", "osx_arm64"]:
            os.makedirs(os.path.join(self.dir, "myext-v2.0.0-extension-" + arch))
            sent[arch] = extension(os.path.join(self.dir, "myext-v2.0.0-extension-" + arch, "myext.duckdb_extension"), arch)
        os.makedirs(os.path.join(self.dir, "myext-v2.0.0-extension-wasm_eh"))
        with open(os.path.join(self.dir, "myext-v2.0.0-extension-wasm_eh", "myext.duckdb_extension.wasm"), "wb") as f:
            f.write(b"wasm")
        Fake.answers = [201, 200]
        code, summary = self.run_main(self.dir)
        self.assertEqual(code, 0)
        self.assertEqual(len(Fake.requests), 2)
        # into the catalogue (kista spec 0053)
        path, q, auth, n = Fake.requests[0]
        self.assertEqual(path, "/api/v1/tenants/acme/catalogue/extensions/myext/builds")
        self.assertEqual((q["version"], q["platform"], q["visibility"], auth, n), (["1.2.0"], ["linux_amd64"], ["private"], None, 1116))
        # each request signed with the key: kista's checks pass
        for signed in Fake.signed:
            self.verify(*signed)
        self.assertEqual(Fake.requests[1][1]["platform"], ["osx_arm64"])
        # the build goes as it is
        self.assertEqual(Fake.bodies, [(sent["linux_amd64"], "application/octet-stream"), (sent["osx_arm64"], "application/octet-stream")])
        self.assertIn("### kista: %s acme catalogue" % self.url, summary)
        self.assertIn("| published; placed in prod (active) |", summary)
        self.assertIn("| already published; placed in prod (active) |", summary)
        self.assertIn("skipped: kista does not take wasm builds yet", summary)

    def test_retries(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.answers, Fake.retry_after = [429, 503, 201], "3"
        self.assertEqual(self.run_main(p)[0], 0)
        self.assertEqual(len(Fake.requests), 3)
        for signed in Fake.signed:  # signed again for each attempt
            self.verify(*signed)
        self.assertEqual(self.sleeps, [3, 4])  # Retry-After, then the backoff
        Fake.answers, Fake.requests, Fake.retry_after, self.sleeps[:] = [429, 201], [], "3600", []
        self.assertEqual(self.run_main(p)[0], 0)
        self.assertEqual(self.sleeps, [kista_publish.MAX_RETRY_AFTER])

    def test_no_connection(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()  # nothing listens there
        code, summary = self.run_main(p, url="http://127.0.0.1:%d" % port)
        self.assertEqual(code, 1)
        self.assertEqual(self.sleeps, [2, 4, 8])
        self.assertIn("failed", summary)
        self.assertIn("kista may have refused it before reading the file: --check tests the key and the tenant, or the file is "
                      "over kista's size limit (413)", summary)

    def test_redirect_refused(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        for status in [301, 302, 307]:
            Fake.answers, Fake.requests = [status], []
            code, summary = self.run_main(p)
            self.assertEqual((code, len(Fake.requests)), (1, 1), status)
            self.assertIn("refused", summary)

    def test_only_2xx_known(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.answers = [202]
        code, summary = self.run_main(p)
        self.assertEqual(code, 1)
        self.assertIn("kista answered 202", summary)

    def test_url(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        for url in ["http://kista.example.org", "ftp://kista.example.org", "kista.example.org"]:
            self.assertEqual(self.run_main(p, url=url)[0], 1, url)
        self.assertEqual(Fake.requests, [])
        kista_publish.check_url("https://kista.example.org")
        kista_publish.check_url("http://localhost:8080")

    def test_selection(self):
        # an extension named like wasm is no wasm build; another extension and a postfixed artifact are left
        for d, n in [("wasm_udf-v2.0.0-extension-linux_amd64", "wasm_udf"), ("wasm_udf-v2.0.0-extension-linux_amd64-debug", "wasm_udf"),
                     ("wasm_udf-v2.0.0-extension-linux_amd64", "json")]:
            os.makedirs(os.path.join(self.dir, d), exist_ok=True)
            extension(os.path.join(self.dir, d, n + ".duckdb_extension"))
        code, _ = self.run_main(self.dir, extra=["--name", "wasm_udf", "--postfix="])
        self.assertEqual(code, 0)
        self.assertEqual([r[0].rsplit("/", 1)[-1] for r in Fake.requests], ["builds"])
        self.assertIn("/extensions/wasm_udf/", Fake.requests[0][0])
        Fake.requests = []
        self.assertEqual(self.run_main(self.dir, extra=["--name", "wasm_udf", "--postfix=-debug"])[0], 0)
        self.assertEqual(len(Fake.requests), 1)
        # a file given by path must be a built extension
        other = os.path.join(self.dir, "notes.txt")
        with open(other, "w") as f:
            f.write("x")
        self.assertEqual(self.run_main(other)[0], 1)

    def test_visibility_and_key_env(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        os.environ["OTHER_KEY"] = self.key
        try:
            self.assertEqual(self.run_main(p, key="", extra=["--visibility", "public", "--key-env", "OTHER_KEY"])[0], 0)
        finally:
            del os.environ["OTHER_KEY"]
        self.assertEqual(Fake.requests[0][1]["visibility"], ["public"])
        self.verify(*Fake.signed[0])

    def test_key_forms(self):
        # the key, its base64, a file; CRLF endings, no final newline (as CI secret stores keep it)
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        crlf = self.key.strip("\n").replace("\n", "\r\n")
        for name, value in [("text", self.key), ("base64", base64.b64encode(self.key.encode()).decode()), ("file", self.key_file),
                            ("CRLF, no final newline", crlf)]:
            Fake.requests, Fake.signed = [], []
            self.assertEqual(self.run_main(p, key=value)[0], 0, name)
            self.verify(*Fake.signed[0])
        # no key, or something else: nothing is sent
        for value, says in [("", "KISTA_PUBLISHER_KEY is empty"), ("not a key", "neither a private key"),
                            (base64.b64encode(b"not a key").decode(), "neither a private key"),
                            (os.path.join(self.dir, "missing"), "neither a private key")]:
            Fake.requests = []
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, key=value)[0], 1, value)
            self.assertEqual(Fake.requests, [])
            self.assertIn(says, err.getvalue())

    def test_key_never_shown(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.answers = [400]
        os.environ["KISTA_PUBLISHER_KEY"] = self.key
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = kista_publish.main(["--url", self.url, "--tenant", "acme", p])
        secret = self.key.splitlines()[1]
        self.assertEqual(code, 1)
        for text in (out.getvalue(), err.getvalue()):
            self.assertNotIn(secret, text)
        # a key refused when it is read: its text is not echoed either
        broken = self.key.replace(secret, secret[:-8] + "AAAAAAAA")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, key=broken)[0], 1)
        self.assertNotIn(secret[:-8], err.getvalue())

    def test_passphrase_key(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        locked = os.path.join(self.dir, "locked")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "secret phrase", "-f", locked], check=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, key=locked)[0], 1)
        self.assertIn("passphrase", err.getvalue())
        self.assertEqual(Fake.requests, [])

    def stub_ssh_keygen(self, script):
        """Puts a stub ssh-keygen first on PATH (None: no ssh-keygen at all) for the test's run."""
        bin_dir = os.path.join(self.dir, "bin")
        os.mkdir(bin_dir)
        if script is not None:
            with open(os.path.join(bin_dir, "ssh-keygen"), "w") as f:
                f.write("#!/bin/sh\n" + script)
            os.chmod(os.path.join(bin_dir, "ssh-keygen"), 0o755)
        path = os.environ["PATH"]
        os.environ["PATH"] = bin_dir if script is None else bin_dir + os.pathsep + path
        self.addCleanup(os.environ.__setitem__, "PATH", path)

    def test_no_ssh_keygen(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        self.stub_ssh_keygen(None)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, extra=["--dry-run"])[0], 1)
        self.assertIn("install OpenSSH 8.1", err.getvalue())

    # the stub is a shell script on PATH, which Windows does not run as ssh-keygen
    @unittest.skipIf(os.name == "nt", "a shell script stands in for ssh-keygen")
    def test_old_openssh(self):
        # ssh-keygen before 8.1 reads keys but has no -Y: refused before anything is sent, a dry run too
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        real = shutil.which("ssh-keygen")
        self.stub_ssh_keygen('case "$1" in -Y) echo "ssh-keygen: unknown option -- Y" >&2; exit 1;; esac\nexec %s "$@"\n' % real)
        for extra in ([], ["--dry-run"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, extra=extra)[0], 1)
            self.assertIn("OpenSSH 8.1 or later is needed", err.getvalue())
        self.assertEqual(Fake.requests, [])

    def test_bad_url(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.run_main(p, url=self.url + "\n")[0], 1)
        self.assertEqual(Fake.requests, [])

    def test_path_segments(self):
        # a "/" in the tenant stays in its segment
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        url = kista_publish.release_url("https://k", "a/../b", "private", p)
        self.assertTrue(url.startswith("https://k/api/v1/tenants/a%2F..%2Fb/catalogue/extensions/myext/builds?"), url)
        self.assertEqual(kista_publish.meta_url("https://k", "acme", "tenant:a/b", "myext"),
                         "https://k/api/v1/tenants/acme/catalogue/tenant:a%2Fb/extensions/myext/meta")

    def check_main(self, *args):
        """main with --check and args: its code, stdout and stderr."""
        os.environ["KISTA_PUBLISHER_KEY"] = self.key
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = kista_publish.main(["--url", self.url, "--tenant", "acme", *args, "--check"])
        return code, out.getvalue(), err.getvalue()

    def test_check(self):
        # a key of the tenant (kista spec 0053 phase 5a-3): kista names the tenant given, its own source
        # and this key; no grant is looked for, whatever the name
        for args in [(), ("--name", "myext")]:
            Fake.signed = []
            code, out, err = self.check_main(*args)
            self.assertEqual(code, 0, err)
            self.assertEqual(Fake.signed[0][:3], ("GET", "/api/v1/tenants/acme/whoami", b""))
            self.verify(*Fake.signed[0])
            self.assertIn('"source": "tenant:acme"', out)
            self.assertEqual(err, "the key publishes as tenant:acme\n")
        # kista names another key, a malformed one, another tenant, or a source other than the tenant's
        # own: refused
        me = tenant_whoami(self.fingerprint)
        for whoami, says in [(tenant_whoami("SHA256:other"), "kista names the key SHA256:other, not this one (%s)"
                              % self.fingerprint),
                             (dict(me, key={}), "kista names the key None, not this one"),
                             (dict(me, key=None), "kista's answer names no key"),
                             (dict(me, key="k1"), "kista's answer names no key"),
                             (dict(me, key=["k1"]), "kista's answer names no key"),
                             (dict(me, tenant="other", source="tenant:other"), "kista names the tenant other, not acme"),
                             ({k: v for k, v in me.items() if k != "tenant"}, "kista names the tenant None, not acme"),
                             (dict(me, source="publisher:ci"), "kista names the source publisher:ci, not the tenant's own "
                              "(tenant:acme)"),
                             (dict(me, source="tenant:other"), "kista names the source tenant:other, not the tenant's own"),
                             (dict(me, source="tenant:acme2"), "kista names the source tenant:acme2, not the tenant's own"),
                             ({k: v for k, v in me.items() if k != "source"}, "kista names the source None, not the tenant's "
                              "own")]:
            Fake.whoami = whoami
            code, out, err = self.check_main()
            self.assertEqual((code, out), (1, ""), whoami)
            self.assertIn(says, err)
            self.assertNotIn("Traceback", err)
        # a key kista does not know (or an expired one, or a skewed clock): one request, the answer named
        Fake.answers, Fake.requests = [401], []
        code, _, err = self.check_main()
        self.assertEqual((code, len(Fake.requests)), (1, 1))
        self.assertIn("whoami: kista answered 401 (the key is not one of the tenant's publisher keys, or it expired, or this "
                      "clock is more than five minutes from kista's: kista's answer names the key the request is signed by "
                      "and kista's clock)", err)
        # a tenant kista does not know
        Fake.answers = [404]
        code, _, err = self.check_main()
        self.assertEqual(code, 1)
        self.assertIn("whoami: kista answered 404 (no tenant acme, or it is suspended)", err)

    def test_check_older_kista(self):
        # a kista before its spec 0053 phase 5a-3 (kista fe6e841): whoami names the key's publisher and
        # its grants, and no key: the publisher needs a publish grant without a channel (the catalogue's)
        Fake.whoami = publisher_whoami()
        code, out, err = self.check_main()
        self.assertEqual(code, 0, err)
        self.assertIn('"provider": "key"', out)
        self.assertEqual(err, "the key publishes as publisher:ci\n")
        for grants in ([], [{"verbs": ["publish"], "channel": "prod"}], [{"verbs": ["promote"]}]):
            Fake.whoami = publisher_whoami(grants=grants)
            code, out, err = self.check_main()
            self.assertEqual((code, out), (1, ""), grants)
            self.assertIn("no publish grant without a channel, which the catalogue needs (a grant on a channel does not reach "
                          "it)", err)
        # a distributor (gone since kista's spec 0053 phase 2) is no exception
        Fake.whoami = publisher_whoami(publishers=[{"publisher": "ci", "id": "p1", "distributor": "enterest"}], grants=[])
        self.assertEqual(self.check_main()[0], 1)
        # a whoami naming no publisher passes on its grant, naming no source
        Fake.whoami = {"grants": [{"verbs": ["publish"]}]}
        self.assertEqual(self.check_main()[::2], (0, ""))
        # malformed grants: a non-list refused, entries that are not grants skipped (never a traceback)
        for grants in ("publish", {"verbs": ["publish"]}, 7):
            Fake.whoami = publisher_whoami(grants=())
            Fake.whoami["grants"] = grants
            code, out, err = self.check_main()
            self.assertEqual((code, out), (1, ""), grants)
            self.assertIn("whoami: kista's grants are not a list", err)
            self.assertNotIn("Traceback", err)
        for grants, want in [(["publish", 7, None, {"verbs": ["publish"]}], 0), (["publish", 7, None], 1),
                             ([{"verbs": "publish"}], 1), ([{"verbs": None}], 1)]:
            Fake.whoami = publisher_whoami(grants=grants)
            code, _, err = self.check_main()
            self.assertEqual(code, want, grants)
            self.assertNotIn("Traceback", err)
        # malformed publishers: refused when an entry's source is wanted, never a traceback
        self.assertRaisesRegex(kista_publish.Refused, "kista's publishers are not a list", kista_publish.source_of,
                               '{"publishers": 7}')
        self.assertRaisesRegex(kista_publish.Refused, "the key names no publisher", kista_publish.source_of,
                               '{"publishers": ["ci", 7, null]}')

    def test_channel_removed(self):
        # --channel and --catalogue are gone (kista's spec 0053 phase 4d removed the channel's route):
        # argparse refuses them, before anything is sent
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        os.environ["KISTA_PUBLISHER_KEY"] = self.key
        for args in (["--channel", "prod", p], ["--catalogue", p], ["--channel", "prod", "--check"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
                kista_publish.main(["--url", self.url, "--tenant", "acme", *args])
            self.assertEqual(e.exception.code, 2, args)
            self.assertIn("unrecognized arguments: " + args[0], err.getvalue())
        self.assertEqual(Fake.requests, [])
        # a path is needed, unless --check
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            kista_publish.main(["--url", self.url, "--tenant", "acme"])

    def test_dry_run(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        out = io.StringIO()
        os.environ["KISTA_PUBLISHER_KEY"] = self.key
        summary = os.path.join(self.dir, "summary.md")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = kista_publish.main(["--url", self.url, "--tenant", "acme", "--summary", summary, "--dry-run", p])
        self.assertEqual((code, Fake.requests), (0, []))
        self.assertIn("kista-request v1\nmethod POST\npath /api/v1/tenants/acme/catalogue/extensions/myext/builds?", out.getvalue())
        with open(summary) as f:
            self.assertIn("dry run: would be signed by " + self.fingerprint, f.read())

    def test_failures(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        said = {}
        for status in [400, 409, 401, 404]:
            Fake.answers, Fake.requests = [status], []
            code, said[status] = self.run_main(p)
            self.assertEqual(code, 1, status)
            self.assertEqual(len(Fake.requests), 1)
            self.assertIn("kista answered %d" % status, said[status])
        # a key kista does not take: which, told apart by kista's answer
        self.assertIn("kista answered 401 (the key is not one of the tenant's publisher keys, or it expired, or this clock is "
                      "more than five minutes from kista's: kista's answer names the key the request is signed by and "
                      "kista's clock; --check "
                      "tests it)", said[401])
        # a key publishes any name of its tenant: a 404 is the tenant, or the route; a kista before its
        # spec 0053 phase 5a-3 also answers it to a publisher without a publish grant
        self.assertIn("kista answered 404 (no tenant acme, or it is suspended, or this kista has no catalogue route; a kista "
                      "before its spec 0053 phase 5a-3 also answers 404 to a key whose publisher holds no publish grant on "
                      "myext without a channel: --check tests it)", said[404])
        self.assertNotIn("--check tests it", said[400] + said[409])
        Fake.answers, Fake.requests = [503] * 4, []
        self.assertEqual(self.run_main(p)[0], 1)
        self.assertEqual(len(Fake.requests), 4)
        Fake.answers, Fake.requests = [408, 500, 502, 201], []
        self.assertEqual(self.run_main(p)[0], 0)
        self.assertEqual(len(Fake.requests), 4)

    def icon(self, size=600, width=64, height=64, name="icon.png"):
        """A fake icon: PNG's signature, an IHDR of the size, and bytes (kista checks the rest, the fake
        does not)."""
        path = os.path.join(self.dir, name)
        data = b"\x89PNG\r\n\x1a\n" + b"\0\0\0\x0dIHDR" + width.to_bytes(4, "big") + height.to_bytes(4, "big") + os.urandom(size)
        with open(path, "wb") as f:
            f.write(data)
        return path, data

    def test_catalogue(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.build = {"state": "available", "source": "tenant:acme", "placed": []}
        code, summary = self.run_main(p, extra=["--visibility", "public"])
        self.assertEqual(code, 0)
        path, q, auth, _ = Fake.requests[0]
        self.assertEqual(path, "/api/v1/tenants/acme/catalogue/extensions/myext/builds")
        self.assertEqual((q["version"], q["platform"], q["visibility"], auth), (["1.2.0"], ["linux_amd64"], ["public"], None))
        self.verify(*Fake.signed[0])
        self.assertIn("### kista: %s acme catalogue" % self.url, summary)
        self.assertIn("| published; placed in no channel yet |", summary)
        # an available build, and one the source has already
        Fake.answers, Fake.requests = [201, 200], []
        code, summary = self.run_main(p, p)
        self.assertIn("| published; placed in no channel yet |", summary)
        self.assertIn("| already published; placed in no channel yet |", summary)
        # a kista before its spec 0053 phase 5a-3: a publisher's hold keeps a build from placement by
        # hand and promotion only
        Fake.build = {"state": "held", "available_at": "2026-10-31T10:00:00Z", "source": "publisher:ci", "placed": []}
        code, summary = self.run_main(p)
        self.assertEqual(code, 0)
        self.assertIn("| published (held from placement by hand and promotion until 2026-10-31T10:00:00Z); placed in no channel "
                      "yet |", summary)

    def test_placed(self):
        # where kista placed each build (spec 0053 phase 4c): its channels, none yet, or left to its pass
        paths = []
        for arch in ["linux_amd64", "osx_arm64"]:
            d = os.path.join(self.dir, "myext-v2.0.0-extension-" + arch)
            os.makedirs(d)
            paths.append(os.path.join(d, "myext.duckdb_extension"))
            extension(paths[-1], arch)
        Fake.build = {"state": "available", "source": "tenant:acme",
                      "placed": [{"channel": "prod", "state": "active"}, {"channel": "staging", "state": "deprecated"}]}
        code, summary = self.run_main(paths[0])
        self.assertEqual(code, 0)
        self.assertIn("| myext | 1.2.0 | linux_amd64 | published; placed in prod (active), staging (deprecated) |", summary)
        self.assertIn("myext\t1.2.0\tlinux_amd64\tpublished; placed in prod (active), staging (deprecated)\n", self.stdout)
        self.assertNotIn("Placed in no channel yet", summary)
        self.assertNotIn("placement pass", summary)
        # none yet: said, with what an operator does; the publication succeeded
        Fake.build["placed"], Fake.answers = [], [200]
        code, summary = self.run_main(paths[0])
        self.assertEqual(code, 0)
        self.assertIn("| already published; placed in no channel yet |", summary)
        note = ("Placed in no channel yet: a channel's delay, a manual rule or follow, or a DuckDB version the channel does "
                "not serve keeps a build out; or no channel takes the builds of tenant:acme, and a tenant administrator makes "
                "one follow it (`kista admin channel follow acme/<channel> tenant:acme`) or names it in a rule of the "
                "extension.")
        self.assertIn("\n" + note + "\n", summary)
        self.assertIn(note + "\n", self.stdout)
        # an answer naming no source, and no metadata to read whoami for: no source is guessed
        Fake.build, Fake.answers, Fake.requests = {"state": "available", "placed": []}, [200], []
        code, summary = self.run_main(paths[0])
        self.assertEqual((code, len(Fake.requests)), (0, 1))
        self.assertIn("or no channel takes the builds of the key's source (`--check` names it), and a tenant administrator "
                      "makes one follow it (`kista admin channel follow acme/<channel> <source>`) or names it in a rule of the "
                      "extension.", summary)
        self.assertNotIn("tenant:acme", summary)
        # a kista before its spec 0053 phase 5a-3 names the publisher's source: the note follows it
        Fake.build = {"state": "available", "source": "publisher:ci", "placed": []}
        code, summary = self.run_main(paths[0])
        self.assertIn("or no channel takes the builds of publisher:ci, and a tenant administrator makes one follow it (`kista "
                      "admin channel follow acme/<channel> publisher:ci`)", summary)
        # left out of the answer: kista's placement pass places it; said once for the run
        Fake.build = {"state": "available", "source": "tenant:acme"}
        code, summary = self.run_main(self.dir)
        self.assertEqual(code, 0)
        self.assertIn("| myext | 1.2.0 | linux_amd64 | published; placement left to kista's placement pass |", summary)
        self.assertIn("| myext | 1.2.0 | osx_arm64 | published; placement left to kista's placement pass |", summary)
        self.assertEqual(summary.count("kista answered without the placements (a placement failed, or they could not be "
                                       "read): its placement pass places the builds shortly."), 1)
        self.assertNotIn("Placed in no channel yet", summary)
        # an answer naming no source: the note names the source whoami named for the entry's metadata
        Fake.build, Fake.whoami = {"state": "available", "placed": []}, publisher_whoami()
        code, summary = self.run_main(paths[0], extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 0, summary)
        self.assertIn("or no channel takes the builds of publisher:ci", summary)
        self.assertIn("`kista admin channel follow acme/<channel> publisher:ci`", summary)
        # an answer that is not the build's: nothing is made of it
        self.assertEqual(kista_publish.build_answer("[]"), ("", "", None, ""))
        self.assertEqual(kista_publish.build_answer('{"placed": "prod", "source": 7, "revoked_at": 1}'), ("", "", None, ""))

    def test_revoked(self):
        # a build kista revoked (its key removed with -purge-held: builds no release holds were purged,
        # placed ones kept, revoked) answers again, placed nowhere: no channel takes it again, and the
        # run fails
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.build = {"state": "available", "source": "tenant:acme", "placed": [], "revoked_at": "2026-12-01T10:00:00Z"}
        Fake.answers = [200, 200, 200]  # whoami, the entry's limits, the publication
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 1)
        self.assertIn("| myext | 1.2.0 | linux_amd64 | failed: myext 1.2.0 linux_amd64: revoked (2026-12-01T10:00:00Z; its key "
                      "was removed with -purge-held after it was placed): no channel takes it again; publish a new version |",
                      summary)
        self.assertIn("not set: no build of myext was published", summary)
        self.assertEqual(Fake.puts, [])
        self.assertNotIn("Placed in no channel yet", summary)

    def test_stops_without_room(self):
        # a 429 typed catalogue-full or tenant-limit is not retried, and nothing more is sent
        paths = []
        for arch in ["linux_amd64", "osx_arm64"]:
            d = os.path.join(self.dir, "myext-v2.0.0-extension-" + arch)
            os.makedirs(d)
            paths.append(os.path.join(d, "myext.duckdb_extension"))
            extension(paths[-1], arch)
        icon, _ = self.icon()
        for kind in ["catalogue-full", "tenant-limit"]:
            # whoami and the entry's metadata (its limits) first, then the first build
            Fake.answers, Fake.requests, self.sleeps[:] = [200, 200, (429, kind)], [], []
            code, summary = self.run_main(self.dir, extra=["--icon", icon])
            self.assertEqual((code, len(Fake.requests), self.sleeps), (1, 3, []), kind)
            self.assertIn("429 (%s)" % kind, summary)
            self.assertEqual(summary.count("not sent: kista has no room"), 2, summary)  # the other build, the metadata
        # a busy kista's 429 is retried after its Retry-After
        Fake.answers, Fake.requests, Fake.retry_after, self.sleeps[:] = [(429, "upload-slots"), (429, "rate-limited")], [], "5", []
        self.assertEqual(self.run_main(paths[0])[0], 0)
        self.assertEqual((len(Fake.requests), self.sleeps), (3, [5, 5]))

    def test_entry_metadata(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        icon, data = self.icon()
        # the links and the licence text someone else set (kista spec 0050): every write sends them back
        kept = {"docs": "https://docs.example/geo", "homepage": None, "repository": "https://git.example/geo", "license": "MIT"}
        Fake.meta.update(kept)
        # whoami and the entry's metadata (its limits) before the upload, then the entry the
        # publication's answer names
        code, summary = self.run_main(p, extra=["--entry-summary", "Geometry tools", "--icon", icon])
        self.assertEqual(code, 0, summary)
        M = "/api/v1/tenants/acme/catalogue/tenant:acme/extensions/myext/meta"
        self.assertEqual([(m, path) for m, path, *_ in Fake.signed],
                         [("GET", "/api/v1/tenants/acme/whoami"), ("GET", M), ("POST", Fake.signed[2][1]), ("GET", M), ("PUT", M)])
        for signed in Fake.signed:
            self.verify(*signed)
        want, ctype = Fake.puts[0]
        self.assertEqual(ctype, "application/json")
        self.assertEqual(want, {"summary": "Geometry tools",
                                "icon": {"content_type": "image/png", "data": base64.b64encode(data).decode()}, **kept})
        self.assertIn("| myext |  | metadata | summary and icon: set |", summary)
        sha = hashlib.sha256(data).hexdigest()

        # the same again: read, nothing to write
        Fake.signed, Fake.puts = [], []
        code, summary = self.run_main(p, extra=["--entry-summary", "Geometry tools", "--icon", icon])
        self.assertEqual((code, Fake.puts), (0, []))
        self.assertIn("summary and icon: unchanged", summary)
        # the summary alone: the icon kept by its hash, never sent again
        code, summary = self.run_main(p, extra=["--entry-summary", "Geometry tools, 2D"])
        self.assertEqual(Fake.puts[-1][0], {"summary": "Geometry tools, 2D", "icon": {"sha256": sha}, **kept})
        # the same icon by file: kept by its hash; another summary kept as it is
        Fake.puts = []
        code, summary = self.run_main(p, extra=["--icon", icon, "--entry-summary", "Geo"])
        self.assertEqual(Fake.puts[-1][0], {"summary": "Geo", "icon": {"sha256": sha}, **kept})
        code, summary = self.run_main(p, extra=["--icon", icon])
        self.assertIn("icon: unchanged", summary)
        # empty values clear the summary and the icon, never the rest
        code, summary = self.run_main(p, extra=["--icon=", "--entry-summary="])
        self.assertEqual(Fake.puts[-1][0], {"summary": "", "icon": None, **kept})
        self.assertEqual(Fake.meta["icon"], None)
        self.assertEqual({k: Fake.meta[k] for k in kept}, kept)

    def test_entry_metadata_older_kista(self):
        # a kista before spec 0050 has the summary and the icon only, and refuses a member it does not
        # know: a write sends back only the members its read has
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.members, Fake.meta = ("summary", "icon"), {"summary": None, "icon": None}
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 0, summary)
        self.assertEqual(Fake.puts[-1][0], {"summary": "Geo", "icon": None})
        self.assertIn("summary: set", summary)

    def test_metadata_limits(self):
        # the bounds are kista's settings, answered with the entry's metadata: read before any upload
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.limits = dict(DEFAULT_LIMITS, summary_max=20, icon_max_size=2048, icon_min_side=16, icon_max_side=128)
        big, _ = self.icon(2048, width=32, height=32, name="big.png")
        for extra, says in [(["--entry-summary", "x" * 21], "the summary is at most 20 characters (kista's limit; this one has 21)"),
                            (["--icon", self.icon(width=256, height=256, name="wide.png")[0]],
                             "the icon is 16 to 128 pixels a side (kista's limit; this one is 256x256)"),
                            (["--icon", big], "the icon is at most 2 KiB (kista's limit; this one has 2072 bytes)")]:
            Fake.signed = []
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, extra=extra)[0], 1, extra)
            self.assertIn(says, err.getvalue())
            self.assertEqual([m for m, *_ in Fake.signed], ["GET", "GET"])  # nothing uploaded
        # within kista's limits, beyond its defaults: taken
        Fake.limits = dict(DEFAULT_LIMITS, summary_max=200, icon_min_side=16)
        code, summary = self.run_main(p, extra=["--entry-summary", "x" * 170, "--icon", self.icon(width=32, height=32)[0]])
        self.assertEqual(code, 0, summary)
        self.assertIn("summary and icon: set", summary)
        self.assertNotIn("default", summary)

    def test_metadata_limits_defaults(self):
        # kista's defaults, said so: an entry's first publication (no entry to read yet), a kista that
        # answers no limits, a dry run
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.meta, Fake.entry_on_post = None, True
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, extra=["--entry-summary", "x" * 161])[0], 1)
        self.assertIn("the summary is at most 160 characters (kista's default: no entry yet; this one has 161)", err.getvalue())
        self.assertNotIn("POST", [m for m, *_ in Fake.signed])
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 0, summary)
        self.assertIn("summary: set", summary)
        self.assertIn("kista has no entry of tenant:acme for myext yet (its first publication): the summary and the icon were "
                      "checked against kista's default limits; kista checks them again when they are written, after the builds.",
                      summary)
        # a kista before its spec 0050 answers no limits
        Fake.limits = None
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, extra=["--icon", self.icon(width=32, height=32)[0]])[0], 1)
        self.assertIn("the icon is 64 to 512 pixels a side (kista's default: kista answered no limits; this one is 32x32)",
                      err.getvalue())
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo2"])
        self.assertEqual(code, 0, summary)
        self.assertIn("kista answered no summary_max, icon_max_size, icon_min_side, icon_max_side for tenant:acme's myext (a "
                      "kista before its spec 0050): the summary and the icon were checked against kista's defaults.", summary)
        # a dry run reads nothing
        Fake.requests = []
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo3", "--dry-run"])
        self.assertEqual((code, Fake.requests), (0, []))
        self.assertIn("A dry run reads nothing from kista: the summary and the icon were checked against kista's default limits.",
                      summary)
        self.assertEqual(kista_publish.limits_of({"limits": {"summary_max": 20, "icon_min_side": True, "icon_max_side": "512"}}),
                         (dict(DEFAULT_LIMITS_KIT, summary_max=20), ["icon_max_size", "icon_min_side", "icon_max_side"]))

    def test_entry_metadata_retries(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        # stale: read again and write once the clock passes the entry's signed_at; conflict: read again
        # whoami and the limits' read; POST, the read, a stale write; the read, a conflicting write; the
        # read, the write
        Fake.answers = [200, 200, 201, 200, (409, "stale"), 200, (409, "conflict"), 200, 200]
        # another writer changes the links after each refused write: each write sends what it read last
        Fake.meanwhile = [{"docs": "https://docs.example/v2"}, {"license": "Apache-2.0"}]
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 0, summary)
        self.assertEqual([m for m, *_ in Fake.signed], ["GET", "GET", "POST", "GET", "PUT", "GET", "PUT", "GET", "PUT"])
        self.assertEqual(self.sleeps, [1])
        self.assertEqual([(w.get("docs"), w.get("license")) for w, _ in Fake.puts],
                         [(None, None), ("https://docs.example/v2", None), ("https://docs.example/v2", "Apache-2.0")])
        self.assertEqual((Fake.meta["docs"], Fake.meta["license"]), ("https://docs.example/v2", "Apache-2.0"))
        # a full catalogue or tenant stops; a metadata write's rate is waited for
        for kind in ["catalogue-full", "tenant-limit"]:
            Fake.answers, Fake.meta = [200, 200, 201, 200, (429, kind)], {"summary": None, "icon": None}
            code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
            self.assertEqual(code, 1)
            self.assertIn("metadata: kista answered 429 (%s)" % kind, summary)
        Fake.answers, Fake.retry_after, self.sleeps[:] = [200, 200, 201, 200, (429, "rate-limited"), 200, 200], "2", []
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo2"])[0], 0)
        self.assertEqual(self.sleeps, [2])
        # no entry of the key's source: refused, named
        Fake.meta = None
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 1)
        self.assertIn("no catalogue entry of tenant:acme for myext", summary)

    def test_entry_metadata_only_after_its_builds(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        # whoami and the limits' read, then a refused build
        Fake.answers = [200, 200, 400]
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 1)
        self.assertIn("not set: no build of myext was published", summary)
        self.assertEqual(len(Fake.requests), 3)

    def test_entry_metadata_unauthorized(self):
        # a key kista stops taking between the build and its metadata (removed, expired): named
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        # whoami and the limits' read, the build, then the metadata's read
        Fake.answers = [200, 200, 201, 401]
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 1)
        self.assertIn("| myext |  | metadata | failed: myext metadata: kista answered 401 (the key is not one of the tenant's "
                      "publisher keys, or it expired, or this clock is more than five minutes from kista's", summary)
        self.assertEqual(len(Fake.requests), 4)
        self.assertEqual(Fake.puts, [])

    def test_icon_checked_first(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        not_png = os.path.join(self.dir, "icon.svg")
        with open(not_png, "w") as f:
            f.write("<svg/>")
        big, _ = self.icon(256 * 1024, name="big.png")
        oblong, _ = self.icon(width=64, height=128, name="oblong.png")
        tiny, _ = self.icon(width=32, height=32, name="tiny.png")
        # its form, before anything is sent
        cases = [(not_png, "the icon is a PNG"), (oblong, "the icon is square (this one is 64x128)"),
                 (os.path.join(self.dir, "none.png"), "none.png")]
        # a symbolic link (the publish workflow runs on Linux; Windows makes one only with a privilege)
        if os.name != "nt":
            link = os.path.join(self.dir, "link.png")
            os.symlink(self.icon(name="real.png")[0], link)
            cases.append((link, "symbolic link"))
        for path, says in cases:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, extra=["--icon", path])[0], 1)
            self.assertIn(says, err.getvalue())
        self.assertEqual(Fake.requests, [])
        # its size and its side, against kista's limits, before any upload
        for path, says in [(big, "the icon is at most 256 KiB (kista's limit; this one has 262168 bytes)"),
                           (tiny, "the icon is 64 to 512 pixels a side (kista's limit; this one is 32x32)")]:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, extra=["--icon", path])[0], 1)
            self.assertIn(says, err.getvalue())
        self.assertEqual([m for m, *_ in Fake.signed], ["GET", "GET"] * 2)

    def test_ahead(self):
        now = kista_publish.datetime.datetime(2026, 10, 30, 10, 0, 0, tzinfo=kista_publish.datetime.timezone.utc)
        # kista's RFC 3339 with nanoseconds, rounded up
        self.assertEqual(kista_publish.ahead("2026-10-30T10:00:05.123456789Z", now), 6)
        self.assertEqual(kista_publish.ahead("2026-10-30T10:00:05Z", now), 5)
        self.assertEqual(kista_publish.ahead("2026-10-30T12:00:00.5+02:00", now), 1)
        self.assertEqual(kista_publish.ahead("2026-10-30T09:59:00Z", now), 0)
        self.assertEqual(kista_publish.ahead(None, now), 0)
        self.assertEqual(kista_publish.ahead("soon", now), 0)

    def test_summary_checked_and_normalised(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        # a bad summary is refused before anything is published: its form before anything is sent
        for value, says in [("line\nbreak", "plain text on one line"), ("x" + "\u0301" * 5, "more than 4 combining marks"),
                            ("\u3164", "invisible filler"), ("a\u200bb", "control, format or separator")]:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_main(p, extra=["--entry-summary", value])[0], 1, value)
            self.assertIn(says, err.getvalue())
        self.assertEqual(Fake.requests, [])
        # its length against kista's limit, read before any upload
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(p, extra=["--entry-summary", "x" * 161])[0], 1)
        self.assertIn("the summary is at most 160 characters (kista's limit; this one has 161)", err.getvalue())
        self.assertEqual([m for m, *_ in Fake.signed], ["GET", "GET"])
        # sent as kista stores it (trimmed, NFC); the same text in another form is no change
        code, _ = self.run_main(p, extra=["--entry-summary", "  Cafe\u0301 tools "])
        self.assertEqual((code, Fake.puts[-1][0]["summary"]), (0, "Caf\u00e9 tools"))
        Fake.puts = []
        code, summary = self.run_main(p, extra=["--entry-summary", "Cafe\u0301 tools"])
        self.assertEqual((code, Fake.puts), (0, []))
        self.assertIn("summary: unchanged", summary)
        # kista refuses what the script let through: named, the build published
        Fake.answers = [200, 200, 201, 200, (400, "invalid")]
        code, summary = self.run_main(p, extra=["--entry-summary", "Other"])
        self.assertEqual(code, 1)
        self.assertIn("metadata: kista answered 400", summary)

    def test_metadata_source(self):
        # the entry is the tenant's own, tenant:<name> (kista spec 0053 phase 5a-3): whoami names it
        # before the uploads (for the entry's limits); a publication's answer names the source its
        # build landed in
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        W, B = "/api/v1/tenants/acme/whoami", "/api/v1/tenants/acme/catalogue/extensions/myext/builds"
        M = "/api/v1/tenants/acme/catalogue/%s/extensions/myext/meta"
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo"])[0], 0)
        self.assertEqual([path for path, *_ in Fake.requests], [W, M % "tenant:acme", B] + [M % "tenant:acme"] * 2)
        # an answer naming no source: whoami's, retried when kista is busy
        Fake.requests, Fake.build = [], {"state": "available", "placed": []}
        Fake.answers, Fake.retry_after = [(429, "rate-limited"), 503, 200], "4"
        self.sleeps[:] = []
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo2"])[0], 0)
        self.assertEqual([path for path, *_ in Fake.requests], [W] * 3 + [M % "tenant:acme", B] + [M % "tenant:acme"] * 2)
        self.assertEqual(self.sleeps, [4, 4])
        # a source that is not a source's name: no entry is named, refused before any upload
        for source in (None, "", 7):
            Fake.requests, Fake.whoami = [], dict(tenant_whoami(self.fingerprint), source=source)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, summary = self.run_main(p, extra=["--entry-summary", "Geo3"])
            self.assertEqual((code, [path for path, *_ in Fake.requests]), (1, [W]), source)
            self.assertIn("whoami: kista's source is not a source's name", err.getvalue())
        self.assertEqual(kista_publish.source_of(json.dumps(tenant_whoami(self.fingerprint))), "tenant:acme")

    def test_metadata_source_from_the_answer(self):
        # the publication's answer names the source its build landed in: the entry written is that one,
        # even when whoami (read before the uploads, for the limits) named another
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        W, B = "/api/v1/tenants/acme/whoami", "/api/v1/tenants/acme/catalogue/extensions/myext/builds"
        M = "/api/v1/tenants/acme/catalogue/%s/extensions/myext/meta"
        Fake.build = {"state": "available", "source": "tenant:landed", "placed": []}
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 0, summary)
        self.assertEqual([path for path, *_ in Fake.requests], [W, M % "tenant:acme", B] + [M % "tenant:landed"] * 2)
        self.assertIn("or no channel takes the builds of tenant:landed", summary)

    def test_metadata_source_older_kista(self):
        # a kista before its spec 0053 phase 5a-3: the entry is the key's publisher's, publisher:<name>
        # (never publisher-id:<id>, which kista removed), as whoami and the publication's answer name it
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        W, B = "/api/v1/tenants/acme/whoami", "/api/v1/tenants/acme/catalogue/extensions/myext/builds"
        M = "/api/v1/tenants/acme/catalogue/%s/extensions/myext/meta"
        Fake.whoami = publisher_whoami(publishers=[{"publisher": "geo-ci", "id": "p9"}])
        Fake.build = {"state": "available", "source": "publisher:geo-ci", "publisher_id": "p9", "placed": []}
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo"])[0], 0)
        self.assertEqual([path for path, *_ in Fake.requests], [W, M % "publisher:geo-ci", B] + [M % "publisher:geo-ci"] * 2)
        # an answer naming no source: whoami's publisher
        Fake.requests, Fake.build = [], {"state": "available", "placed": []}
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo2"])[0], 0)
        self.assertEqual([path for path, *_ in Fake.requests], [W, M % "publisher:geo-ci", B] + [M % "publisher:geo-ci"] * 2)
        # a key is one publisher's (kista: a fingerprint is unique in a tenant); a whoami naming none, or
        # several, names no entry: refused before any upload
        for pubs, says in [([{"id": "p1"}], "the key names no publisher"),
                           ([{"publisher": "b", "id": "p2"}, {"publisher": "a", "id": "p1"}], "the key names several publishers (a, b)")]:
            Fake.requests, Fake.whoami = [], publisher_whoami(publishers=pubs)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, summary = self.run_main(p, extra=["--entry-summary", "Geo3"])
            self.assertEqual((code, [path for path, *_ in Fake.requests]), (1, [W]), pubs)
            self.assertIn(says, err.getvalue())
        self.assertEqual(kista_publish.source_of('{"publishers": [{"publisher": "ci", "id": "p1"}]}'), "publisher:ci")

    def test_stale_bounded_by_time(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        Fake.build = {"source": "tenant:acme"}
        # another writer's clock is 100 s ahead: kista takes a signed request for five minutes, so the
        # script waits for it up to then, and names both clocks when it gives up
        ahead = (kista_publish.datetime.datetime.now(kista_publish.datetime.timezone.utc)
                 + kista_publish.datetime.timedelta(seconds=100)).strftime("%Y-%m-%dT%H:%M:%S.5Z")
        Fake.meta = {"summary": None, "icon": None, "signed_at": ahead}
        Fake.answers = [200, 200, 201] + [200, (409, "stale")] * 5
        code, summary = self.run_main(p, extra=["--entry-summary", "Geo"])
        self.assertEqual(code, 1)
        self.assertEqual(len(self.sleeps), 3)
        self.assertTrue(all(99 <= w <= 102 for w in self.sleeps), self.sleeps)
        self.assertIn("signed at " + ahead + " and this clock says", summary)
        # a write of the same second again and again: a second each, at most STALE_TRIES tries
        Fake.meta = {"summary": None, "icon": None, "signed_at": "2026-01-01T00:00:00Z"}
        Fake.answers, self.sleeps[:] = [200, 200, 201] + [200, (409, "stale")] * 30, []
        self.assertEqual(self.run_main(p, extra=["--entry-summary", "Geo"])[0], 1)
        self.assertEqual(self.sleeps, [1] * kista_publish.STALE_TRIES)

    def test_check_names_the_extension(self):
        # a kista before its spec 0053 phase 5a-3: the publisher's grant reaches the name (a key of
        # the tenant's publishes any name: test_check)
        def check(grants):
            Fake.whoami = publisher_whoami(publishers=[{"id": "p1"}], grants=grants)
            return self.check_main("--name", "myext")[0]
        self.assertEqual(check([{"verbs": ["publish"], "extension": "myext"}]), 0)
        self.assertEqual(check([{"verbs": ["publish"], "extension_group": "ours"}]), 0)  # its members are not shown
        self.assertEqual(check([{"verbs": ["publish"], "extension": "other"}]), 1)
        self.assertEqual(check([{"verbs": ["publish"], "package_type": "adbc_driver"}]), 1)
        # a nameless grant of DuckDB extensions: whoami shows its type, and it reaches every extension
        self.assertEqual(check([{"verbs": ["publish"], "package_type": "duckdb_extension"}]), 0)

    def test_one_entry_without_name(self):
        for n in ["one", "two"]:
            extension(os.path.join(self.dir, n + ".duckdb_extension"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_main(self.dir, extra=["--icon", self.icon()[0]])[0], 1)
        self.assertIn("give --name (found one, two)", err.getvalue())
        self.assertEqual(Fake.requests, [])
        # with --name, its own entry
        self.assertEqual(self.run_main(self.dir, extra=["--name", "one", "--entry-summary", "One"])[0], 0)

    def test_stop_rows_name_each_build(self):
        # a build published, then the catalogue full: every row names its build's version and platform
        for arch in ["linux_amd64", "linux_arm64", "osx_arm64"]:
            d = os.path.join(self.dir, "myext-v2.0.0-extension-" + arch)
            os.makedirs(d)
            extension(os.path.join(d, "myext.duckdb_extension"), arch)
        Fake.answers = [201, (429, "catalogue-full")]
        code, summary = self.run_main(self.dir)
        self.assertEqual((code, len(Fake.requests)), (1, 2))
        self.assertIn("| myext | 1.2.0 | linux_amd64 | published; placed in prod (active) |", summary)
        self.assertIn("| myext | 1.2.0 | linux_arm64 | failed: myext 1.2.0 linux_arm64: kista answered 429 (catalogue-full)", summary)
        self.assertIn("| myext | 1.2.0 | osx_arm64 | not sent: kista has no room", summary)

    def test_dry_run_metadata(self):
        p = os.path.join(self.dir, "myext.duckdb_extension")
        extension(p)
        icon, _ = self.icon()
        out = io.StringIO()
        os.environ["KISTA_PUBLISHER_KEY"] = self.key
        summary = os.path.join(self.dir, "summary.md")
        with contextlib.redirect_stdout(out):
            code = kista_publish.main(["--url", self.url, "--tenant", "acme", "--summary", summary, "--dry-run", "--icon", icon, p])
        self.assertEqual((code, Fake.requests), (0, []))
        self.assertIn("path /api/v1/tenants/acme/catalogue/extensions/myext/builds?", out.getvalue())
        with open(summary) as f:
            self.assertIn("dry run: its icon would be read, merged and written", f.read())

    def test_nothing_found(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.run_main(self.dir)[0], 1)


if __name__ == "__main__":
    unittest.main()
