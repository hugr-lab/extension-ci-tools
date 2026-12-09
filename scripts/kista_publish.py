#!/usr/bin/env python3
"""Publishes built DuckDB extensions into a kista tenant's catalogue (kista specs 0022, 0023, 0033, 0036, 0053).

    kista_publish.py --url <kista> --tenant <t> [--visibility private|public]
                     [--name <extension>] [--postfix <artifact postfix>] [--key-env KISTA_PUBLISHER_KEY]
                     [--entry-summary <text>] [--icon <png>] [--summary <file>] [--dry-run] <file or directory>...
    kista_publish.py --url <kista> --tenant <t> [--name <extension>] --check

Each .duckdb_extension found is read for its footer (DuckDB's metadata block: the extension version
and platform) and posted, as built, into the tenant's catalogue, as the tenant's own source,
tenant:<t> (kista specs 0033 and 0053):

    POST <kista>/api/v1/tenants/<t>/catalogue/extensions/<name>/builds?version=…&platform=…

kista checks the build, and the channels whose rule or follow takes the tenant's source place it at
once, each signing it with its own key: an automatic one after the channel's delay, a manual one
when an administrator places it. kista answers the build's source and the channels it is placed in,
which the outcome shows; an answer without them leaves the build to kista's placement pass. A build
is never published into a channel: kista's spec 0053 phase 4d removed that route.

wasm builds are skipped: kista refuses them (its spec 0008). With --name, only that extension's
files are taken; with --postfix (as the distribution's artifact_postfix, empty by default), only
those of artifact directories that end in -extension-<arch><postfix>.

--entry-summary and --icon set the catalogue entry's summary and icon (a square PNG, kista spec
0036), once for each extension published, after its builds: the entry is the tenant's own,
tenant:<t>, as the publication's answer names it (whoami's source, when no answer does). Its
metadata is read and merged (what is not given is kept; an icon kista has already is kept by its
hash, not sent again), and written only when it changes. An empty value clears that field. kista's
write replaces the whole metadata, so the members this script does not set (the links and the
licence text, kista spec 0050) are sent back as they were read. Before any upload the summary and
the icon are checked against the bounds kista answers with the entry's metadata (its settings),
or kista's defaults, said so, when there is none to read (the entry's first publication, a kista
before spec 0050, a dry run).

Each request is signed with one of the tenant's publisher keys, an SSH key (kista specs 0023 and
0053), from the environment variable --key-env names: the private key itself, its base64, or a file
holding it. A key holds no grant: it publishes any name of its tenant, sets its tenant's entries,
and attaches documents (an SBOM, provenance) to bodies the tenant published, nothing else. Every key
of the tenant publishes every name of the tenant: a production channel follows tenant:<t> in manual
mode (or with a delay, kista admin channel hold), and auto is for development or staging channels;
separate tenants for separate trust boundaries remain an option. The key is written to a private
file of its own (mode 0600, LF endings, a final newline: CI secret stores strip them, and ssh-keygen
then fails), removed at the end, and never printed. The request carries Kista-Statement (the method,
the path and query, the body's SHA-256 and the time) and Kista-Signature (ssh-keygen -Y sign -n
kista-request@v1 over it); a retry signs again. --check signs a whoami instead, to test the key
(kista names the tenant given, its own source and this key) and name the source it publishes as;
--dry-run prints the statements and the key's fingerprint, sending nothing.

A kista before its spec 0053 phase 5a-3 has publishers: a key is a publisher's, whose builds are
publisher:<name>, and its whoami names the publisher and its grants. The script still works with
one: --check then needs the publisher's publish grant without a channel (on --name's extension),
and the entry is the publisher's.

The URL must be https (http only to a loopback address), and redirects are refused. 201 is published
and 200 already published with the same body; 408, 5xx, a broken connection and a 429 for a busy
kista are retried (rate-limited, upload-slots, ingest-busy: after its Retry-After); a 429 typed
catalogue-full or tenant-limit stops the run, since it clears only when room is made in kista;
anything else fails.

Standard library and OpenSSH 8.1 or later only: it runs in any CI.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

SIGNATURE_SIZE = 256
METADATA_SIZE = 256
FIELD_SIZE = 32
FIELD_COUNT = 8
MAGIC = "4"
RETRIES = 3
TIMEOUT = 300
MAX_RETRY_AFTER = 60
SUFFIXES = (".duckdb_extension", ".duckdb_extension.wasm")
NAMESPACE = "kista-request@v1"
PROBLEM = "urn:kista:problem:"
# a 429 of these types clears only when room is made in kista: a client stops (kista specs 0033, 0038)
STOP_TYPES = ("catalogue-full", "tenant-limit")
PNG = b"\x89PNG\r\n\x1a\n"
# an entry's metadata bounds are kista's settings (its metadata block, spec 0050), answered with the
# entry's metadata as limits; these are their defaults, taken when kista answers none
DEFAULT_LIMITS = {"summary_max": 160, "icon_max_size": 256 * 1024, "icon_min_side": 64, "icon_max_side": 512}
MAX_MARKS = 4  # combining marks after a character (kista's rule for a summary, not a setting)
FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800}  # printable, but show nothing
# kista takes a signed request within five minutes of its signed-at: a stale write waits at most so long
STALE_WAIT = 310
STALE_TRIES = 20  # and at most so many tries (a write of the same second waits a second each)
# an entry's metadata members this script does not set, sent back as read (kista spec 0050): kista's
# write replaces the whole metadata, clearing a member left out
KEPT_META = ("docs", "homepage", "repository", "license")
TENANT = "tenant:"  # the tenant's own source, as kista names it: tenant:<name> (kista spec 0053 phase 5a-3)
PUBLISHER = "publisher:"  # a publisher's source in a kista before it: publisher:<name>
# what a signed request's 401 means (kista spec 0023); kista's answer names the key the request is
# signed by and kista's clock
UNAUTHORIZED = ("the key is not one of the tenant's publisher keys, or it expired, or this clock is more than five "
                "minutes from kista's: kista's answer names the key the request is signed by and kista's clock")


class Refused(Exception):
    """A file this script will not publish, or kista refused."""


class Stopped(Refused):
    """kista has no room (catalogue-full, tenant-limit): nothing more is sent."""


def problem_type(text):
    """The type of a kista problem answer (urn:kista:problem:<type>), "" for anything else."""
    try:
        t = json.loads(text).get("type") or ""
    except (ValueError, AttributeError):
        return ""
    return t[len(PROBLEM):] if isinstance(t, str) and t.startswith(PROBLEM) else ""


def check_summary(text):
    """A summary as kista stores it (spec 0036): trimmed, NFC; each code point printable or a space,
    at most 4 combining marks after a character, no invisible filler (its length is check_limits').
    kista decides; this refuses before anything is published."""
    s = unicodedata.normalize("NFC", text.strip())
    marks = 0
    for c in s:
        cat = unicodedata.category(c)
        if c != " " and cat[0] not in "LMNPS":
            raise Refused("the summary is plain text on one line: it has a control, format or separator character "
                          "(U+%04X)" % ord(c))
        if ord(c) in FILLERS:
            raise Refused("the summary has an invisible filler (U+%04X)" % ord(c))
        if cat[0] == "M":
            marks += 1
            if marks > MAX_MARKS:
                raise Refused(f"the summary has more than {MAX_MARKS} combining marks after a character")
        else:
            marks = 0
    return s


def footer(path):
    """The (name, extension version, platform) of a built extension, from its file name and footer."""
    size = os.path.getsize(path)
    if size < METADATA_SIZE + SIGNATURE_SIZE:
        raise Refused(f"{path}: {size} bytes, too small for an extension")
    with open(path, "rb") as f:
        f.seek(size - METADATA_SIZE - SIGNATURE_SIZE)
        block = f.read(METADATA_SIZE)
    fields = []
    for i in range(FIELD_COUNT):
        # field i is stored at position FIELD_COUNT-1-i, zero-padded
        raw = block[(FIELD_COUNT - 1 - i) * FIELD_SIZE:(FIELD_COUNT - i) * FIELD_SIZE]
        value = raw.split(b"\0", 1)[0]
        try:
            fields.append(value.decode("ascii"))
        except UnicodeDecodeError:
            fields.append("")
    if fields[0] != MAGIC or not fields[1] or not fields[3]:
        raise Refused(f"{path}: no DuckDB extension footer (magic, platform and version)")
    return extension_name(path), fields[3], fields[1]


def extension_name(path):
    """The extension's name, from its file name (<name>.duckdb_extension, as DuckDB's build names it)."""
    base = os.path.basename(path)
    for suffix in SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            return base[: -len(suffix)]
    raise Refused(f"{path}: not a <name>.duckdb_extension file")


def is_wasm(path):
    # the distribution names a wasm build <name>.duckdb_extension.wasm
    return path.endswith(".duckdb_extension.wasm")


def files(paths, name=None, postfix=None):
    """The extensions under the paths: .duckdb_extension files, and wasm builds to skip. A directory's
    files are those of name (all without it) in artifact directories ending -extension-<arch><postfix>
    (any without postfix); a file given explicitly is taken as it is."""
    out = []
    artifact = re.compile(r"-extension-[a-z0-9_]+" + re.escape(postfix) + "$") if postfix is not None else None
    for p in paths:
        if not os.path.isdir(p):
            extension_name(p)
            out.append(p)
            continue
        for root, _, names in os.walk(p):
            if artifact is not None and root != p and not artifact.search(os.path.basename(root)):
                continue
            for n in sorted(names):
                if n.endswith(SUFFIXES) and (name is None or n in (name + s for s in SUFFIXES)):
                    out.append(os.path.join(root, n))
    return sorted(out)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses redirects: a signed request goes to the URL it was signed for, and nowhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirected to {newurl}: refused", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def check_url(url):
    """An https URL, or http to a loopback address (a test server: kista's API is https only)."""
    if any(ord(c) < 0x21 or ord(c) > 0x7e for c in url):
        raise Refused(f"{url!r}: kista's URL is printable ASCII, without spaces or line ends")
    u = urllib.parse.urlparse(url)
    if u.scheme == "https" and u.hostname:
        return
    if u.scheme == "http" and u.hostname:
        try:
            if u.hostname == "localhost" or ipaddress.ip_address(u.hostname).is_loopback:
                return
        except ValueError:
            pass
    raise Refused(f"{url}: kista's URL must be https (http only to a loopback address)")


# ssh-keygen signs with the key file it is given, never through an agent or a passphrase prompt
SSH_ENV_DROPPED = ("SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "DISPLAY")


class Signer:
    """A publisher key (a private SSH key), in a private file of its own, signing statements with ssh-keygen."""

    def __init__(self, value, key_env="KISTA_PUBLISHER_KEY"):
        self.dir = None
        text = self.load(value, key_env)
        self.env = {k: v for k, v in os.environ.items() if k not in SSH_ENV_DROPPED and k != key_env}
        self.env["SSH_ASKPASS_REQUIRE"] = "never"
        try:
            # RUNNER_TEMP is wiped after a GitHub Actions job, whatever ends it
            self.dir = tempfile.mkdtemp(prefix="kista-key-", dir=os.environ.get("RUNNER_TEMP") or None)
            self.path = os.path.join(self.dir, "key")
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", newline="\n") as f:
                f.write(text)
            # the public half from the private one, without a passphrase: a key with one fails here
            try:
                pub = self.ssh_keygen(["-y", "-P", "", "-f", self.path])
            except Refused as e:
                if "passphrase" in str(e):
                    raise Refused("the publisher key cannot be read without a passphrase: make it with ssh-keygen -N ''")
                raise
            fd = os.open(self.path + ".pub", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", newline="\n") as f:
                f.write(pub)
            fields = self.ssh_keygen(["-l", "-f", self.path + ".pub"]).split()
            self.fingerprint = fields[1] if len(fields) > 1 else "?"
            self.sign(b"kista_publish.py: a key that cannot sign fails before anything is sent\n")
        except BaseException:
            self.close()
            raise

    @staticmethod
    def load(value, key_env="KISTA_PUBLISHER_KEY"):
        """The key's text: the key itself, its base64, or a file's content; LF endings and a final newline."""
        value = value or ""
        if not value.strip():
            raise Refused(f"{key_env} is empty: the publisher key's secret is not set for this job (an environment's "
                          "secret needs the environment)")
        if "-----BEGIN" in value:
            text = value
        else:
            try:
                text = base64.b64decode("".join(value.split()), validate=True).decode("ascii")
            except (binascii.Error, UnicodeDecodeError):
                text = ""
            if "-----BEGIN" not in text and os.path.isfile(value):
                with open(value) as f:
                    text = f.read()
            if "-----BEGIN" not in text:
                raise Refused(f"{key_env}: the publisher key is neither a private key, its base64, nor a file holding one")
        return text.replace("\r\n", "\n").replace("\r", "\n").strip("\n") + "\n"

    def ssh_keygen(self, args, data=None):
        try:
            r = subprocess.run(["ssh-keygen", *args], input=data, stdin=None if data is not None else subprocess.DEVNULL,
                               capture_output=True, timeout=60, env=self.env)
        except FileNotFoundError:
            raise Refused("no ssh-keygen: install OpenSSH 8.1 or later (openssh-client, or openssh-keygen on Alpine)")
        except subprocess.TimeoutExpired:
            raise Refused("ssh-keygen did not answer")
        err = r.stderr.decode("utf-8", "replace")
        if r.returncode != 0:
            if "-Y" in args and any(m in err for m in ("illegal option", "unknown option", "invalid option")):
                raise Refused("ssh-keygen cannot sign (-Y): OpenSSH 8.1 or later is needed")
            # never the key: ssh-keygen's message names the file, not its content
            raise Refused("ssh-keygen: " + (err.strip().splitlines() or ["failed"])[-1])
        return r.stdout.decode("utf-8", "replace")

    def sign(self, statement):
        """The SSHSIG of a statement, standard base64 on one line, without its armor."""
        armored = self.ssh_keygen(["-Y", "sign", "-q", "-f", self.path, "-n", NAMESPACE], statement)
        return "".join(line.strip() for line in armored.splitlines() if line.strip() and not line.startswith("-----"))

    def close(self):
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
            self.dir = None


def statement(method, url, body, now=None):
    """A request's statement: the method, the path and query as urllib sends them, the body's SHA-256
    and the signing time (UTC, to the second)."""
    u = urllib.parse.urlsplit(url)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    at = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ("kista-request v1\nmethod %s\npath %s\nsha256 %s\nsigned-at %s\n"
            % (method, path, hashlib.sha256(body).hexdigest(), at)).encode("ascii")


def signed_headers(signer, method, url, body):
    st = statement(method, url, body)
    return {"Kista-Statement": base64.b64encode(st).decode("ascii"), "Kista-Signature": signer.sign(st)}


def release_url(base, tenant, visibility, path):
    """The publication's URL: the tenant's catalogue's."""
    name, version, platform = footer(path)
    q = urllib.parse.urlencode({"version": version, "platform": platform, "visibility": visibility})
    return f"{base}/api/v1/tenants/{seg(tenant)}/catalogue/extensions/{seg(name)}/builds?{q}"


def meta_url(base, tenant, source, name):
    """A catalogue entry's metadata (kista spec 0036); the source keeps its ":" as kista names it."""
    return f"{base}/api/v1/tenants/{seg(tenant)}/catalogue/{seg(source, ':')}/extensions/{seg(name)}/meta"


def seg(x, safe=""):
    """One path segment: a "/" in it stays in it."""
    return urllib.parse.quote(x, safe=safe)


def wait_for(headers, attempt):
    """How long to wait before a retry: the answer's Retry-After (at most MAX_RETRY_AFTER), else a backoff."""
    wait = headers.get("Retry-After") if headers else None
    return min(int(wait), MAX_RETRY_AFTER) if wait and wait.isdigit() else 2 ** (attempt + 1)


def build_answer(text):
    """A catalogue publication's answer (kista spec 0053 phase 4c): its note (a held build's, "" for
    none), the build's source as kista names it ("" when not named), the channels it is placed in,
    [(channel, state)] ([] for none) or None when the answer leaves them out (kista's placement pass
    places it), and when it was revoked ("" for a build that is not)."""
    try:
        b = json.loads(text)
    except ValueError:
        b = None
    if not isinstance(b, dict):
        return "", "", None, ""
    # a kista before its spec 0053 phase 5a-3 answers a build its publisher's hold keeps from
    # placement by hand and promotion; a hold delays no automatic placement (the channel's delay does)
    note = " (held from placement by hand and promotion until %s)" % (b.get("available_at") or "its hold ends") \
        if b.get("state") == "held" else ""
    source = b.get("source") if isinstance(b.get("source"), str) else ""
    placed = b.get("placed")
    if isinstance(placed, list):
        placed = [(str(p.get("channel") or "?"), str(p.get("state") or "?")) for p in placed if isinstance(p, dict)]
    else:
        placed = None
    revoked = b.get("revoked_at")
    return note, source, placed, revoked if isinstance(revoked, str) and revoked else ""


def placement(placed):
    """Where a catalogue publication is placed, for its outcome (build_answer's placed)."""
    if placed is None:
        return "placement left to kista's placement pass"
    if not placed:
        return "placed in no channel yet"
    return "placed in " + ", ".join(f"{c} ({s})" for c, s in placed)


def publish(base, tenant, visibility, signer, path, sleep=None):
    """Posts one file into the tenant's catalogue; returns 'published' or 'already published' (a held
    build says until when), the build's source and its placements as kista answers them
    (build_answer's); raises Refused (Stopped: no room) otherwise."""
    sleep = sleep or time.sleep
    name, version, platform = footer(path)
    url = release_url(base, tenant, visibility, path)
    with open(path, "rb") as f:
        body = f.read()
    for attempt in range(RETRIES + 1):
        # signed for each attempt: a retry never outlives its signed-at
        headers = signed_headers(signer, "POST", url, body)
        headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(len(body))})
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with OPENER.open(req, timeout=TIMEOUT) as r:
                if r.status in (200, 201):
                    note, source, placed, revoked = build_answer(r.read(100000).decode("utf-8", "replace"))
                    if revoked:
                        # its key removed with -purge-held: builds no release holds were purged, placed
                        # ones kept, revoked; kista answers the build again, and places it nowhere
                        raise Refused(f"{name} {version} {platform}: revoked ({revoked}; its key was removed with "
                                      "-purge-held after it was placed): no channel takes it again; publish a new version")
                    return ("published" if r.status == 201 else "already published") + note, source, placed
                raise Refused(f"{name} {version} {platform}: kista answered {r.status}")
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                raise Refused(f"{name} {version} {platform}: kista answered {e.code} ({e.reason}): give the URL kista "
                              "is served at, without redirects")
            with e:
                text = (e.read(2000) if e.fp else b"").decode("utf-8", "replace").strip() or str(e.reason)
            kind = problem_type(text)
            if e.code == 429 and kind in STOP_TYPES:
                raise Stopped(f"{name} {version} {platform}: kista answered 429 ({kind}): {text}")
            if (e.code in (408, 429) or e.code >= 500) and attempt < RETRIES:
                sleep(wait_for(e.headers, attempt))
                continue
            if e.code == 401:
                raise Refused(f"{name} {version} {platform}: kista answered 401 ({UNAUTHORIZED}; --check tests it): {text}")
            if e.code == 404:
                # a key publishes any name of its tenant; a kista before its spec 0053 phase 5a-3
                # answers a publication its grants do not cover 404, as anything it does not find
                raise Refused(f"{name} {version} {platform}: kista answered 404 (no tenant {tenant}, or it is suspended, "
                              "or this kista has no catalogue route; a kista before its spec 0053 phase 5a-3 also "
                              f"answers 404 to a key whose publisher holds no publish grant on {name} without a channel: "
                              f"--check tests it): {text}")
            raise Refused(f"{name} {version} {platform}: kista answered {e.code}: {text}")
        except http.client.InvalidURL as e:
            raise Refused(f"{name} {version} {platform}: {e}")
        except (OSError, http.client.HTTPException) as e:
            # no answer: the connection failed, dropped or timed out; the same body again is harmless
            if attempt < RETRIES:
                sleep(2 ** (attempt + 1))
                continue
            # kista answers some refusals before it reads the file (a key it does not know, a tenant it
            # does not know), and closes: a large upload then sees only the close
            raise Refused(f"{name} {version} {platform}: no answer ({getattr(e, 'reason', e)}); kista may have refused it "
                          "before reading the file: --check tests the key and the tenant, or the file is over kista's "
                          "size limit (413)")
    raise Refused(f"{name} {version} {platform}: no answer")


def read(url, signer, what, sleep=None, missing=False, not_found=""):
    """A signed GET's answer (its text); with missing, None for a 404. A busy kista is retried as a
    publication is; what names the read in a refusal, and not_found what a 404 means."""
    sleep = sleep or time.sleep
    for attempt in range(RETRIES + 1):
        # signed for each attempt: a retry never outlives its signed-at
        req = urllib.request.Request(url, method="GET", headers=signed_headers(signer, "GET", url, b""))
        try:
            with OPENER.open(req, timeout=60) as r:
                return r.read(1000000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            with e:
                body = (e.read(2000) if e.fp else b"").decode("utf-8", "replace").strip() or str(e.reason)
            if e.code == 404 and missing:
                return None
            if (e.code == 408 or e.code == 429 and problem_type(body) not in STOP_TYPES or e.code >= 500) and attempt < RETRIES:
                sleep(wait_for(e.headers, attempt))
                continue
            why = {401: UNAUTHORIZED, 404: not_found}.get(e.code)
            raise Refused(f"{what}: kista answered {e.code}" + (f" ({why})" if why else "") + f": {body}")
        except http.client.InvalidURL as e:
            raise Refused(f"{what}: {e}")
        except (OSError, http.client.HTTPException) as e:
            if attempt < RETRIES:
                sleep(2 ** (attempt + 1))
                continue
            raise Refused(f"{what}: {getattr(e, 'reason', e)}")
    raise Refused(f"{what}: no answer")


def whoami(base, tenant, signer, sleep=None):
    """A signed whoami, as kista sees the key (its text): the tenant's source and the key (kista spec
    0053 phase 5a-3), or, before it, the key's publisher and its grants."""
    return read(f"{base}/api/v1/tenants/{seg(tenant)}/whoami", signer, "whoami", sleep,
                not_found=f"no tenant {tenant}, or it is suspended")


def entry_meta(base, tenant, source, name, signer, sleep=None):
    """An entry's metadata as kista answers it (a dict), None when kista has no entry of the source
    for the name (its first publication)."""
    text = read(meta_url(base, tenant, source, name), signer, f"{name} metadata", sleep, missing=True)
    if text is None:
        return None
    try:
        m = json.loads(text)
    except ValueError:
        m = None
    if not isinstance(m, dict):
        raise Refused(f"{name} metadata: kista's answer is not a JSON object")
    return m


def parsed(text):
    try:
        w = json.loads(text)
    except ValueError:
        w = None
    if not isinstance(w, dict):
        raise Refused("whoami: kista's answer is not a JSON object")
    return w


def publishes(g, name):
    """Whether a grant of a kista before its spec 0053 phase 5a-3 lets a publisher publish a DuckDB
    extension (name, when given) into the catalogue: a grant without a channel. An extension group's
    grant is taken as it is (its members are not shown); a grant of another package type does not
    reach an extension (whoami shows a nameless grant's type when it is not every type:
    duckdb_extension reaches every extension). Anything but a grant object reaches nothing."""
    if not isinstance(g, dict) or not isinstance(g.get("verbs"), list):
        return False
    return ("publish" in g["verbs"] and (g.get("package_type") or "") in ("", "duckdb_extension")
            and not g.get("channel") and (not name or (g.get("extension") or "") in ("", name)))


def check(base, tenant, signer, name=None):
    """A signed whoami. kista's answer for a key (its spec 0053 phase 5a-3) names the tenant, which
    must be the one given, its own source, tenant:<tenant>, and the key, which must be this one: a
    key holds no grant and publishes any name. An answer without the key is a kista before it, whose
    key is a publisher's: the publisher needs a publish grant without a channel (with a name, one
    reaching that extension). Returns whoami's text."""
    text = whoami(base, tenant, signer)
    w = parsed(text)
    if "key" in w:
        key, who = w["key"], w.get("tenant")
        if not isinstance(key, dict):
            raise Refused(f"whoami: kista's answer names no key: {text}")
        if who != tenant:
            raise Refused(f"whoami: kista names the tenant {who}, not {tenant}: {text}")
        if w.get("source") != TENANT + tenant:
            raise Refused(f"whoami: kista names the source {w.get('source')}, not the tenant's own ({TENANT + tenant}): {text}")
        if key.get("fingerprint") != signer.fingerprint:
            raise Refused(f"whoami: kista names the key {key.get('fingerprint')}, not this one ({signer.fingerprint}): {text}")
        return text
    grants = w.get("grants")
    if grants is not None and not isinstance(grants, list):
        raise Refused(f"whoami: kista's grants are not a list: {text}")
    if not any(publishes(g, name) for g in grants or []):
        what = f" on {name}" if name else ""
        raise Refused(f"whoami: the publisher holds no publish grant{what} without a channel, which the catalogue needs "
                      f"(a grant on a channel does not reach it): {text}")
    return text


def source_of(text):
    """The catalogue source the key's builds land in, as kista names it: whoami's source, the tenant's
    own (tenant:<name>); for a kista before its spec 0053 phase 5a-3, publisher:<name> of the key's
    publisher (a key is one publisher's in a tenant)."""
    w = parsed(text)
    if "source" in w:
        if not isinstance(w["source"], str) or not w["source"]:
            raise Refused("whoami: kista's source is not a source's name, so the key's catalogue entries cannot be named")
        return w["source"]
    publishers = w.get("publishers")
    if publishers is not None and not isinstance(publishers, list):
        raise Refused("whoami: kista's publishers are not a list, so the key's catalogue entries cannot be named")
    names = {p["publisher"] for p in publishers or []
             if isinstance(p, dict) and isinstance(p.get("publisher"), str) and p["publisher"]}
    if len(names) != 1:
        raise Refused("whoami: the key names %s, so its catalogue entries cannot be named"
                      % ("no publisher" if not names else "several publishers (" + ", ".join(sorted(names)) + ")"))
    return PUBLISHER + names.pop()


def icon_of(path):
    """An icon file's bytes: a PNG whose IHDR is square (its size and side are check_limits'; kista
    checks the rest: its chunks). A symbolic link is refused: the file is the caller's own."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise Refused(f"{path}: the icon is a regular file")
            data = f.read()
    except OSError as e:
        raise Refused(f"{path}: {e.strerror}" + (" (a symbolic link is refused)" if os.path.islink(path) else ""))
    if not data.startswith(PNG) or data[12:16] != b"IHDR" or len(data) < 24:
        raise Refused(f"{path}: the icon is a PNG")
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    if width != height:
        raise Refused(f"{path}: the icon is square (this one is {width}x{height})")
    return data


def limits_of(meta):
    """The bounds of an entry's metadata, from kista's answer with it (limits, kista spec 0050; meta
    None: no answer), and the names of those it did not answer, taken at kista's defaults."""
    got = (meta or {}).get("limits")
    got = got if isinstance(got, dict) else {}
    out, missing = {}, []
    for k, default in DEFAULT_LIMITS.items():
        v = got.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            out[k] = v
        else:
            out[k] = default
            missing.append(k)
    return out, missing


def size_text(n):
    """A size in bytes as kista's settings write it: KiB or MiB when whole."""
    for unit, size in (("MiB", 1 << 20), ("KiB", 1 << 10)):
        if n % size == 0:
            return f"{n // size} {unit}"
    return f"{n} bytes"


def check_limits(summary, icon, limits, whose):
    """Refuses a summary (check_summary's) or an icon (icon_of's) beyond the limits (limits_of's);
    whose names where they come from."""
    if summary and len(summary) > limits["summary_max"]:
        raise Refused(f"the summary is at most {limits['summary_max']} characters ({whose}; this one has {len(summary)})")
    if icon:
        if len(icon) > limits["icon_max_size"]:
            raise Refused(f"the icon is at most {size_text(limits['icon_max_size'])} ({whose}; this one has {len(icon)} bytes)")
        side = int.from_bytes(icon[16:20], "big")
        if not limits["icon_min_side"] <= side <= limits["icon_max_side"]:
            raise Refused(f"the icon is {limits['icon_min_side']} to {limits['icon_max_side']} pixels a side ({whose}; this "
                          f"one is {side}x{side})")


def signed_json(signer, method, url, payload):
    """A signed JSON request (GET without a body); its answer as a dict. HTTPError is raised to the caller."""
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = signed_headers(signer, method, url, body)
    if payload is not None:
        headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    req = urllib.request.Request(url, data=body if payload is not None else None, method=method, headers=headers)
    with OPENER.open(req, timeout=60) as r:
        try:
            return json.loads(r.read(1000000).decode("utf-8", "replace"))
        except ValueError:
            raise Refused(f"{method} {url}: kista's answer is not JSON")


RFC3339 = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$")


def ahead(signed_at, now=None):
    """Whole seconds, rounded up, until our clock passes kista's signed_at (RFC 3339 with up to
    nanoseconds, as kista writes it); 0 when it has, or when it cannot be read."""
    m = RFC3339.match(signed_at or "")
    if not m:
        return 0
    zone = datetime.timezone.utc if m.group(3) == "Z" else datetime.datetime.strptime(m.group(3).replace(":", ""), "%z").tzinfo
    t = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=zone)
    frac = m.group(2) or ""
    d = (t - (now or datetime.datetime.now(datetime.timezone.utc))).total_seconds() + (int(frac) / 10 ** len(frac) if frac else 0)
    return max(0, -int(-d // 1))


def set_meta(base, tenant, source, name, signer, summary=None, icon=None, sleep=None, clock=None):
    """Sets a catalogue entry's summary and icon (kista spec 0036): reads the entry's metadata, merges
    (None keeps a field, "" or b"" clears it; an icon kista has already is kept by its hash, not sent
    again), and writes it when it changes, with the members it does not set (KEPT_META) as it read
    them. summary is as kista stores it (check_summary's). Returns 'set' or 'unchanged'; raises
    Refused otherwise. A stale write is tried again for as long as kista takes a signed request
    (STALE_WAIT); anything else as a publication is."""
    sleep, clock = sleep or time.sleep, clock or time.monotonic
    url = meta_url(base, tenant, source, name)
    new_icon = icon_sha = None
    if icon:
        new_icon = {"content_type": "image/png", "data": base64.b64encode(icon).decode("ascii")}
        icon_sha = hashlib.sha256(icon).hexdigest()
    attempt, stale, start, signed_at = 0, 0, clock(), None
    while True:
        try:
            cur = signed_json(signer, "GET", url, None)
            signed_at = cur.get("signed_at")
            have_icon = (cur.get("icon") or {}).get("sha256")
            want = {"summary": cur.get("summary") if summary is None else summary}
            if icon is None:
                want["icon"] = {"sha256": have_icon} if have_icon else None
            elif not icon:
                want["icon"] = None
            else:
                want["icon"] = {"sha256": have_icon} if have_icon == icon_sha else new_icon
            if (want["summary"] or None) == (cur.get("summary") or None) and \
                    (want["icon"] or {}).get("sha256") == have_icon and "data" not in (want["icon"] or {}):
                return "unchanged"
            # kista's write replaces the whole metadata: what this script does not set goes back as it
            # was read, and only the members the read has (a kista before spec 0050 refuses any other)
            want.update((k, cur[k]) for k in KEPT_META if k in cur)
            signed_json(signer, "PUT", url, want)
            return "set"
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                raise Refused(f"{name} metadata: kista answered {e.code} ({e.reason}): give the URL kista is served at, "
                              "without redirects")
            with e:
                text = (e.read(2000) if e.fp else b"").decode("utf-8", "replace").strip() or str(e.reason)
            kind = problem_type(text)
            if e.code == 429 and kind in STOP_TYPES:
                raise Stopped(f"{name} metadata: kista answered 429 ({kind}): {text}")
            if e.code == 401:
                raise Refused(f"{name} metadata: kista answered 401 ({UNAUTHORIZED}): {text}")
            if e.code == 404:
                raise Refused(f"{name} metadata: kista answered 404: no catalogue entry of {source} for {name} (its "
                              f"builds are published first), or the key may not set it: {text}")
            if e.code == 409 and kind == "stale":
                # a newer write, or another of the same second: write again once our clock passes the
                # entry's signed_at, for as long as kista takes a signed request
                wait, stale = max(ahead(signed_at), 1), stale + 1
                if clock() - start + wait > STALE_WAIT or stale > STALE_TRIES:
                    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    raise Refused(f"{name} metadata: kista answered 409 (stale): the entry's last write is signed at "
                                  f"{signed_at or '?'} and this clock says {now}: check the clock, or wait and run again")
                sleep(wait)
                continue
            if attempt < RETRIES:
                attempt += 1
                if e.code == 409 and kind == "conflict":  # the icon changed meanwhile: read again
                    continue
                if e.code in (408, 429) or e.code >= 500:
                    sleep(wait_for(e.headers, attempt - 1))
                    continue
            raise Refused(f"{name} metadata: kista answered {e.code}: {text}")
        except http.client.InvalidURL as e:
            raise Refused(f"{name} metadata: {e}")
        except (OSError, http.client.HTTPException) as e:
            if attempt < RETRIES:
                attempt += 1
                sleep(2 ** attempt)
                continue
            raise Refused(f"{name} metadata: {getattr(e, 'reason', e)}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Publish built DuckDB extensions into a kista tenant's catalogue, signed with one "
                                             "of the tenant's publisher keys.")
    ap.add_argument("--url", required=True, help="the kista's public URL")
    ap.add_argument("--tenant", required=True, help="the tenant whose catalogue the builds go into, as its own source")
    ap.add_argument("--visibility", default="private", choices=["private", "public"])
    ap.add_argument("--name", help="only this extension's files")
    ap.add_argument("--postfix", help="only artifact directories ending -extension-<arch><postfix> (as artifact_postfix)")
    ap.add_argument("--key-env", default="KISTA_PUBLISHER_KEY",
                    help="the environment variable holding the tenant's publisher key (a private SSH key), its base64, or a "
                         "file holding it")
    ap.add_argument("--entry-summary", help="the catalogue entry's summary, set after its builds (empty: cleared)")
    ap.add_argument("--icon", help="the catalogue entry's icon, a square PNG within kista's limits (by default 64 to 512 "
                                   "pixels, at most 256 KiB), set after its builds (empty: cleared)")
    ap.add_argument("--summary", help="a Markdown file to append the outcome to ($GITHUB_STEP_SUMMARY)")
    ap.add_argument("--check", action="store_true",
                    help="sign a whoami: test the key (and, on a kista before its spec 0053 phase 5a-3, its publisher's "
                         "publish grant), and name the source it publishes as; publish nothing")
    ap.add_argument("--dry-run", action="store_true", help="print the statements and the key's fingerprint, send nothing")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args(argv)
    if not a.check and not a.paths:
        ap.error("at least one path is required, unless --check")
    base = a.url.rstrip("/")
    notes = []  # said once, after the outcomes
    meta = a.entry_summary is not None or a.icon is not None
    try:
        check_url(base)
        found = [] if a.check else files(a.paths, a.name, a.postfix)
        if not a.check and not found:
            raise Refused("no .duckdb_extension found")
        # the metadata is checked before anything is published: a bad value never leaves builds
        # published and the job failed (its bounds once kista answers them, below)
        summary = None if a.entry_summary is None else check_summary(a.entry_summary)
        icon = None if a.icon is None else (icon_of(a.icon) if a.icon else b"")
        names = list(dict.fromkeys(extension_name(p) for p in found if not is_wasm(p)))
        if meta and not a.name and len(names) > 1:
            raise Refused("--entry-summary and --icon set one extension's entry: give --name (found %s)" % ", ".join(names))
        # a cancelled CI job is sent SIGTERM: leave through finally, which removes the key's file
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        signer = Signer(os.environ.get(a.key_env, ""), a.key_env)
    except Refused as e:
        print(e, file=sys.stderr)
        return 1
    try:
        if a.check:
            try:
                text = check(base, a.tenant, signer, a.name)
            except Refused as e:
                print(e, file=sys.stderr)
                return 1
            print(text)
            try:
                print("the key publishes as " + source_of(text), file=sys.stderr)
            except Refused:
                pass
            return 0
        # source: the builds' source, as kista names it (tenant:<name>); unplaced, unanswered:
        # publications kista placed in no channel, and those it left to its placement pass
        rows, failed, stopped, published, source, unplaced, unanswered = [], False, None, [], "", False, False
        if meta and names:
            # the summary and the icon against the bounds kista answers with the entry's metadata (its
            # settings), before anything is uploaded; kista's defaults without them
            try:
                if a.dry_run:
                    limits, _ = limits_of(None)
                    whose = "kista's default"
                    notes.append("A dry run reads nothing from kista: the summary and the icon were checked against "
                                 "kista's default limits.")
                else:
                    source = source_of(whoami(base, a.tenant, signer))
                    cur = entry_meta(base, a.tenant, source, names[0], signer)
                    limits, missing = limits_of(cur)
                    whose = "kista's limit"
                    if cur is None:
                        whose = "kista's default: no entry yet"
                        notes.append(f"kista has no entry of {source} for {names[0]} yet (its first publication): the "
                                     "summary and the icon were checked against kista's default limits; kista checks "
                                     "them again when they are written, after the builds.")
                    elif missing:
                        whose = "kista's default: kista answered no limits"
                        notes.append(f"kista answered no {', '.join(missing)} for {source}'s {names[0]} (a kista before "
                                     "its spec 0050): the summary and the icon were checked against kista's defaults.")
                check_limits(summary, icon, limits, whose)
            except Refused as e:
                print(e, file=sys.stderr)
                return 1

        def who(path):
            """A row's first three cells: the build's name, version and platform, or its path."""
            try:
                return footer(path)
            except Refused:
                return os.path.relpath(path), "", ""
        for path in found:
            if stopped:
                rows.append((*who(path), "not sent: " + stopped))
                continue
            if is_wasm(path):
                rows.append((os.path.basename(path), "", "wasm", "skipped: kista does not take wasm builds yet"))
                continue
            try:
                name, version, platform = footer(path)
                if a.dry_run:
                    url = release_url(base, a.tenant, a.visibility, path)
                    with open(path, "rb") as f:
                        st = statement("POST", url, f.read())
                    print(st.decode("ascii"), end="")
                    rows.append((name, version, platform, "dry run: would be signed by " + signer.fingerprint))
                    published.append(name)
                    continue
                outcome, src, placed = publish(base, a.tenant, a.visibility, signer, path)
                outcome += "; " + placement(placed)
                unplaced, unanswered = unplaced or placed == [], unanswered or placed is None
                rows.append((name, version, platform, outcome))
                published.append(name)
                source = src or source  # the answer's, else whoami's (the same source)
            except Stopped as e:
                failed, stopped = True, "kista has no room (catalogue-full or tenant-limit): make room, then run again"
                rows.append((*who(path), f"failed: {e}"))
            except Refused as e:
                failed = True
                rows.append((*who(path), f"failed: {e}"))
        if meta:
            # the entry's source: the one kista named in a publication's answer, else (an answer
            # without it) whoami's, read before the uploads
            for name in names:
                what = "summary and icon" if a.entry_summary is not None and a.icon is not None else \
                    "summary" if a.entry_summary is not None else "icon"
                if stopped:
                    rows.append((name, "", "metadata", "not sent: " + stopped))
                    continue
                if name not in published:
                    rows.append((name, "", "metadata", f"not set: no build of {name} was published"))
                    continue
                if a.dry_run:
                    rows.append((name, "", "metadata", f"dry run: its {what} would be read, merged and written"))
                    continue
                try:
                    outcome = set_meta(base, a.tenant, source, name, signer, summary, icon)
                    rows.append((name, "", "metadata", f"{what}: {outcome}"))
                except Stopped as e:
                    failed, stopped = True, "kista has no room (catalogue-full or tenant-limit): make room, then run again"
                    rows.append((name, "", "metadata", f"failed: {e}"))
                except Refused as e:
                    failed = True
                    rows.append((name, "", "metadata", f"failed: {e}"))
        if unplaced:
            # built last, naming the source the answers (or whoami, for the metadata) named; neither
            # named, no source is guessed. The notes are Markdown too (the job summary): a <word>
            # outside backticks would vanish there
            whose = source or "the key's source (`--check` names it)"
            notes.append("Placed in no channel yet: a channel's delay, a manual rule or follow, or a DuckDB version the "
                         f"channel does not serve keeps a build out; or no channel takes the builds of {whose}, and a "
                         f"tenant administrator makes one follow it (`kista admin channel follow {a.tenant}/<channel> "
                         f"{source or '<source>'}`) or names it in a rule of the extension.")
        if unanswered:
            notes.append("kista answered without the placements (a placement failed, or they could not be read): its "
                         "placement pass places the builds shortly.")
        for r in rows:
            print("\t".join(r))
        for n in notes:
            print(n)
        if a.summary:
            with open(a.summary, "a") as f:
                f.write(f"### kista: {base} {a.tenant} catalogue\n\n| extension | version | platform | outcome |\n"
                        "| --- | --- | --- | --- |\n")
                for r in rows:
                    f.write("| " + " | ".join(x.replace("|", "\\|") for x in r) + " |\n")
                for n in notes:
                    f.write("\n" + n + "\n")
        return 1 if failed else 0
    finally:
        signer.close()


if __name__ == "__main__":
    sys.exit(main())
