"""Easy Wallet Card tests: build passes with a throwaway self-signed test CA chain and check that
makepass.py, verifypass.py and finish.sh accept good passes and reject bad ones.

Nothing here touches Apple or the network. All keys and certs are generated into a temp dir per run.
"""
import contextlib, fcntl, glob, hashlib, importlib.util, io, json, os, re, shutil, signal, stat, subprocess, sys, tempfile, time, unittest, zipfile
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAKEPASS = os.path.join(REPO, "makepass.py")
VERIFYPASS = os.path.join(REPO, "verifypass.py")
FINISH = os.path.join(REPO, "finish.sh")
CARD = os.path.join(REPO, "cards", "sample-card.json")
LOGO = os.path.join(REPO, "cards", "sample-logo.png")
EXAMPLES = os.path.join(REPO, "cards", "examples")
EXAMPLE_NAMES = ("loyalty", "business", "wifi-guest", "medical", "pet")
APPLE_WWDR_SUBJ = "/CN=Apple Worldwide Developer Relations Certification Authority/OU=G4/O=Apple Inc./C=US"  # DER order, as Apple issues it
PTI, TEAM = "pass.com.example.easywalletcard", "ABCDE12345"
OPENSSL = shutil.which("openssl")
TEST_BUILD = 4  # finish.sh exit code for a --test-unpinned-chain build


def tgt(out):
    """Where finish.sh --test-unpinned-chain leaves the pass (never at OUT itself)."""
    return out[:-len(".pkpass")] + ".TEST-UNPINNED.pkpass"


def load_tool(name):
    """A fresh in-process copy of makepass.py or verifypass.py (module globals reset)."""
    spec = importlib.util.spec_from_file_location(f"ewc_{name}_{time.monotonic_ns()}", os.path.join(REPO, f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def open_fds():
    return len(os.listdir("/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"))


def sh(*args, **kw):
    kw.setdefault("stdout", subprocess.PIPE)
    kw.setdefault("stderr", subprocess.STDOUT)
    return subprocess.run(list(args), text=True, **kw)


def ossl(*args):
    r = sh(OPENSSL, *args)
    if r.returncode:
        raise RuntimeError(f"openssl {args[0]} failed: {r.stdout}")


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def patched_tool(where, chain):
    """Copy of the tools with the Apple pins swapped for `chain`'s, to exercise the real pinned path."""
    tool = os.path.join(where, "tool")
    os.mkdir(tool)
    for n in ("finish.sh", "makepass.py", "verifypass.py", "fetch-apple-certs.sh"):
        shutil.copy2(os.path.join(REPO, n), tool)
    der = lambda pem: hashlib.sha256(subprocess.run([OPENSSL, "x509", "-in", pem, "-outform", "DER"],
                                                    stdout=subprocess.PIPE, check=True).stdout).hexdigest()
    pins = {"ea4757885538dd8cb59ff4556f676087d83c85e70902c122e42c0808b5bce14c": (der(chain.inter), sha256(chain.inter)),
            "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024": (der(chain.root), sha256(chain.root))}
    for n, idx in (("verifypass.py", 0), ("fetch-apple-certs.sh", 1)):
        p = os.path.join(tool, n)
        s = open(p).read()
        for apple, mine in pins.items():
            assert apple in s
            s = s.replace(apple, mine[idx])
        open(p, "w").write(s)
    return tool


class Chain:
    """root -> intermediate -> signer, all throwaway."""

    def __init__(self, d, name, inter_subj=APPLE_WWDR_SUBJ):
        self.d = d
        p = lambda s: os.path.join(d, f"{name}-{s}")
        self.root_key, self.root = p("root.key"), p("root.pem")
        self.inter_key, self.inter = p("wwdr.key"), p("wwdr.pem")
        self.key, self.cert = p("signer.key"), p("signer.pem")
        ca_ext = p("ca.ext")
        with open(ca_ext, "w") as f:
            f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        leaf_ext = p("leaf.ext")
        with open(leaf_ext, "w") as f:
            f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
        for k in (self.root_key, self.inter_key, self.key):
            ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", k)
            os.chmod(k, 0o600)
        ossl("req", "-x509", "-new", "-key", self.root_key, "-out", self.root, "-days", "30",
             "-subj", f"/C=US/O=Test {name}/CN=Test {name} Root CA",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        csr = p("wwdr.csr")
        ossl("req", "-new", "-key", self.inter_key, "-out", csr, "-subj", inter_subj)
        ossl("x509", "-req", "-in", csr, "-CA", self.root, "-CAkey", self.root_key, "-CAcreateserial",
             "-out", self.inter, "-days", "30", "-extfile", ca_ext)
        csr = p("signer.csr")
        ossl("req", "-new", "-key", self.key, "-out", csr,
             "-subj", f"/UID={PTI}/CN=Pass Type ID: {PTI}/OU={TEAM}/O=Example Test/C=US")
        ossl("x509", "-req", "-in", csr, "-CA", self.inter, "-CAkey", self.inter_key, "-CAcreateserial",
             "-out", self.cert, "-days", "30", "-extfile", leaf_ext)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ewc-test-")
        cls.good = Chain(cls.tmp, "good")
        cls.badissuer = Chain(cls.tmp, "badissuer", "/C=US/O=Not Apple/CN=Not The WWDR CA")
        cls.other = Chain(cls.tmp, "other")  # Apple-like DN, but a different root

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.w = tempfile.mkdtemp(prefix="case-", dir=self.tmp)

    def make(self, chain=None, card=CARD, out=None, extra_env=None):
        chain = chain or self.good
        out = out or os.path.join(self.w, "p.pkpass")
        env = dict(os.environ, **(extra_env or {}))
        r = sh(sys.executable, MAKEPASS, "--card", card, "--logo", LOGO, "--cert", chain.cert, "--key", chain.key,
               "--wwdr", chain.inter, "--out", out, env=env)
        return r, out

    def verify(self, pkpass, chain=None, *extra, chain_args=True, unpinned=True, env=None):
        chain = chain or self.good
        args = [sys.executable, VERIFYPASS, pkpass]
        if chain_args:
            args += ["--root", chain.root, "--wwdr", chain.inter]
            if unpinned:
                args += ["--test-unpinned-chain"]
        return sh(*args, *extra, env=env)

    def keydir(self, chain=None):
        chain = chain or self.good
        k = os.path.join(self.w, "keys")
        os.makedirs(k, mode=0o700, exist_ok=True)
        shutil.copy(chain.cert, os.path.join(k, "pass.cer"))
        shutil.copy(chain.key, os.path.join(k, "pass-signing.key"))
        os.chmod(os.path.join(k, "pass-signing.key"), 0o600)
        shutil.copy(chain.inter, os.path.join(k, "AppleWWDRCAG4.cer"))
        shutil.copy(chain.root, os.path.join(k, "AppleIncRootCertificate.cer"))
        return k

    def finish_args(self, keys, out, *extra):
        return ["bash", FINISH, "--test-unpinned-chain", "--card", CARD, "--logo", LOGO,
                "--keys", keys, "--out", out, *extra]

    def finish(self, keys, out, *extra, env=None):
        return sh(*self.finish_args(keys, out, *extra), env=env)

    def leftovers(self, d):
        return [os.path.basename(p) for p in glob.glob(os.path.join(d, ".*-*"))]


class MakeVerifyTests(Base):
    def test_roundtrip_ok(self):
        r, out = self.make()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        v = self.verify(out, None, "--cert", self.good.cert, "--card", CARD)
        self.assertEqual(v.returncode, 3, v.stdout)
        self.assertIn("RESULT OK-TEST-UNPINNED", v.stdout)
        self.assertNotIn("FAIL ", v.stdout)

    def test_no_temp_dirs_left(self):
        r, out = self.make()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.verify(out)
        self.assertEqual(self.leftovers(self.w), [])

    def test_pinned_mode_rejects_test_chain(self):
        _, out = self.make()
        v = self.verify(out, unpinned=False)
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn("pinned SHA-256", v.stdout)

    def test_tampered_pass_json_fails(self):
        _, out = self.make()
        bad = os.path.join(self.w, "bad.pkpass")
        with zipfile.ZipFile(out) as zin, zipfile.ZipFile(bad, "w") as zout:
            for n in zin.namelist():
                data = zin.read(n)
                if n == "pass.json":
                    pj = json.loads(data); pj["description"] = "tampered"; data = json.dumps(pj).encode()
                zout.writestr(n, data)
        v = self.verify(bad)
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn("RESULT FAILED", v.stdout)

    def test_extra_file_fails(self):
        _, out = self.make()
        with zipfile.ZipFile(out, "a") as z:
            z.writestr("extra.png", b"x")
        v = self.verify(out)
        self.assertEqual(v.returncode, 1, v.stdout)

    def test_wrong_issuer_fails(self):
        _, out = self.make(self.badissuer)
        v = self.verify(out, self.badissuer)
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn("FAIL signer issuer DN is exactly", v.stdout)

    def test_untrusted_root_fails_with_chain(self):
        _, out = self.make(self.other)
        v = self.verify(out, None)  # good root/wwdr: the signer's real root is not trusted
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn("FAIL signature + chain verify", v.stdout)

    def test_env_trust_store_ignored(self):
        _, out = self.make(self.other)
        env = dict(os.environ, SSL_CERT_FILE=self.other.root, SSL_CERT_DIR=self.tmp)
        v = self.verify(out, None, env=env)
        self.assertEqual(v.returncode, 1, v.stdout)

    def test_hashed_env_cert_dir_ignored(self):
        """A planted root in a real hashed SSL_CERT_DIR / SSL_CERT_FILE must not make an untrusted chain verify."""
        _, out = self.make(self.other)
        d = os.path.join(self.w, "certdir"); os.mkdir(d)
        for cert in (self.other.root, self.other.inter):
            h = sh(OPENSSL, "x509", "-hash", "-noout", "-in", cert).stdout.strip()
            shutil.copy(cert, os.path.join(d, f"{h}.0"))
        env = dict(os.environ, SSL_CERT_DIR=d, SSL_CERT_FILE=self.other.root)
        v = self.verify(out, None, env=env)
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertNotIn("RESULT OK", v.stdout)

    def test_no_chain_exits_3(self):
        _, out = self.make()
        v = sh(sys.executable, VERIFYPASS, out, "--no-chain")
        self.assertEqual(v.returncode, 3, v.stdout)
        self.assertIn("RESULT OK-UNTRUSTED", v.stdout)
        self.assertNotIn("RESULT OK\n", v.stdout)

    def test_no_chain_tampered_exits_1(self):
        _, out = self.make()
        with zipfile.ZipFile(out, "a") as z:
            z.writestr("extra.png", b"x")
        v = sh(sys.executable, VERIFYPASS, out, "--no-chain")
        self.assertEqual(v.returncode, 1, v.stdout)

    def test_usage_no_chain_args_exits_2(self):
        _, out = self.make()
        self.assertEqual(sh(sys.executable, VERIFYPASS, out).returncode, 2)

    def test_usage_root_without_wwdr_exits_2(self):
        _, out = self.make()
        self.assertEqual(sh(sys.executable, VERIFYPASS, out, "--root", self.good.root).returncode, 2)

    def test_usage_no_chain_with_root_exits_2(self):
        _, out = self.make()
        r = sh(sys.executable, VERIFYPASS, out, "--no-chain", "--root", self.good.root, "--wwdr", self.good.inter)
        self.assertEqual(r.returncode, 2)

    def test_abbreviated_flag_rejected(self):
        _, out = self.make()
        self.assertEqual(sh(sys.executable, VERIFYPASS, out, "--no-ch").returncode, 2)

    def test_signer_differs_from_cert_fails(self):
        _, out = self.make()
        v = self.verify(out, None, "--cert", self.other.cert)
        self.assertEqual(v.returncode, 1, v.stdout)

    def test_sharing_prohibited_mismatch_fails(self):
        _, out = self.make()
        card = json.load(open(CARD)); card["sharingProhibited"] = False
        c2 = os.path.join(self.w, "c2.json"); json.dump(card, open(c2, "w"))
        v = self.verify(out, None, "--card", c2)
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn("FAIL sharingProhibited", v.stdout)

    def test_field_values_not_printed_by_default(self):
        _, out = self.make()
        v = self.verify(out)
        self.assertNotIn("JANE SAMPLE", v.stdout)
        self.assertNotIn("EXAMPLE000001", v.stdout)

    def test_makepass_rejects_group_readable_key(self):
        k = os.path.join(self.w, "k.key"); shutil.copy(self.good.key, k); os.chmod(k, 0o640)
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert, "--key", k,
               "--wwdr", self.good.inter, "--out", os.path.join(self.w, "p.pkpass"))
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_makepass_rejects_web_service(self):
        card = json.load(open(CARD)); card["webServiceURL"] = "https://example.com"
        c2 = os.path.join(self.w, "c2.json"); json.dump(card, open(c2, "w"))
        r, out = self.make(card=c2)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertFalse(os.path.exists(out))

    def test_unpinned_verify_is_never_plain_ok(self):
        _, out = self.make()
        v = self.verify(out)  # --test-unpinned-chain
        self.assertEqual(v.returncode, 3, v.stdout)
        self.assertIn("RESULT OK-TEST-UNPINNED", v.stdout)
        self.assertNotIn("RESULT OK\n", v.stdout)

    def test_pinned_ok_with_patched_pins(self):
        tool = patched_tool(self.w, self.good)
        _, out = self.make()
        v = sh(sys.executable, os.path.join(tool, "verifypass.py"), out, "--root", self.good.root,
               "--wwdr", self.good.inter, "--cert", self.good.cert, "--card", CARD)
        self.assertEqual(v.returncode, 0, v.stdout)
        self.assertTrue(v.stdout.endswith("RESULT OK\n"), v.stdout)

    def test_makepass_refuses_symlinked_key(self):
        k = os.path.join(self.w, "real.key"); shutil.copy(self.good.key, k); os.chmod(k, 0o600)
        link = os.path.join(self.w, "link.key"); os.symlink(k, link)
        out = os.path.join(self.w, "p.pkpass")
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert, "--key", link,
               "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("symlink", r.stdout)
        self.assertFalse(os.path.exists(out))

    def test_python_tools_accept_dash_paths_with_equals_or_double_dash(self):
        for src, dst in ((CARD, "-card.json"), (LOGO, "-logo.png")):
            shutil.copy(src, os.path.join(self.w, dst))
        r = sh(sys.executable, MAKEPASS, "--card=-card.json", "--logo=-logo.png", "--cert", self.good.cert,
               "--key", self.good.key, "--wwdr", self.good.inter, "--out=-p.pkpass", cwd=self.w)
        self.assertEqual(r.returncode, 0, r.stdout)
        v = sh(sys.executable, VERIFYPASS, "--no-chain", "--", "-p.pkpass", cwd=self.w)
        self.assertEqual(v.returncode, 3, v.stdout)
        bad = sh(sys.executable, MAKEPASS, "--card", "-card.json", "--logo", LOGO, "--cert", self.good.cert,
                 "--key", self.good.key, "--wwdr", self.good.inter, "--out", "x.pkpass", cwd=self.w)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("./-name", sh(sys.executable, MAKEPASS, "--help").stdout)

    def test_gitignore_keeps_private_files_out(self):
        g = os.path.join(self.w, "scratch")
        os.makedirs(os.path.join(g, "cards"))
        git = lambda *a: sh("git", "-C", g, "-c", "core.excludesFile=/dev/null", "-c", "core.ignorecase=false", *a)
        self.assertEqual(git("init", "-q").returncode, 0)
        shutil.copy(os.path.join(REPO, ".gitignore"), g)
        for n in ("sample-card.json", "sample-logo.png"):
            shutil.copy(os.path.join(REPO, "cards", n), os.path.join(g, "cards", n))
        private = ["cards/my-card.json", "cards/my-logo.png", "cards/my-mark.png", ".lock", "x.certSigningRequest", "x.crt", "x.der", "x.pfx",
                   "x.key", "x.pem", "x.p12", "x.cer", "x.csr", "x.pkpass", "keys/pass.cer", "out/x.pkpass",
                   ".makepass-ab12/pass.json", ".verifypass-cd34/pass/pass.json", ".finish-ef56/unverified.pkpass",
                   "sub/.makepass-x/pass.json",
                   "X.KEY", "X.PEM", "x.P12", "X.CER", "X.PKPASS", "sub/X.P12", "X.Csr", "x.CertSigningRequest",
                   "X.CRT", "X.DER", "X.PFX", "X.JKS", "x.p8", "AuthKey.P8", "x.mobileprovision",
                   "X.MobileProvision", "sub/y.MOBILEPROVISION", "Keys/pass.cer", "OUT/x.bin", "X.LOCK"]
        for f in private:
            os.makedirs(os.path.dirname(os.path.join(g, f)) or g, exist_ok=True)
            with open(os.path.join(g, f), "w") as fh:
                fh.write("private")
        self.assertEqual(git("add", "-A").returncode, 0)
        staged = set(git("diff", "--cached", "--name-only").stdout.split())
        self.assertEqual(staged, {".gitignore", "cards/sample-card.json", "cards/sample-logo.png"})

    def test_verifypass_signal_cleans_temp(self):
        _, out = self.make()
        shim = os.path.join(self.w, "shim"); os.mkdir(shim)
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write(f"#!/bin/sh\nsleep 1\nexec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        env = dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"])
        p = subprocess.Popen([sys.executable, VERIFYPASS, out, "--no-chain"], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertTrue(self._wait_for(lambda: glob.glob(os.path.join(self.w, ".verifypass-*"))))
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=20)
        self.assertEqual(p.returncode, -signal.SIGTERM)
        self.assertEqual(self.leftovers(self.w), [])

    @staticmethod
    def _wait_for(cond, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.05)
        return False


class FinishTests(Base):
    def test_finish_roundtrip_ok(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(keys, out)
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertIn("RESULT OK-TEST-UNPINNED", r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(tgt(out)).st_mode), 0o600)
        self.assertEqual(self.leftovers(os.path.dirname(out)), [])
        self.assertEqual(self.verify(tgt(out)).returncode, 3)
        self.assertFalse(os.path.exists(out))

    def test_finish_usage_exits_2(self):
        self.assertEqual(sh("bash", FINISH).returncode, 2)
        self.assertEqual(sh("bash", FINISH, "--bogus").returncode, 2)

    def test_no_overwrite_without_force(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        self.assertEqual(self.finish(keys, out).returncode, TEST_BUILD)
        before = sha256(tgt(out))
        r = self.finish(keys, out)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("--force", r.stdout)
        self.assertEqual(sha256(tgt(out)), before)

    def test_force_overwrites(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        self.assertEqual(self.finish(keys, out).returncode, TEST_BUILD)
        before = sha256(tgt(out))
        time.sleep(1.1)  # signingTime has 1 s resolution
        r = self.finish(keys, out, "--force")
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertNotEqual(sha256(tgt(out)), before)

    def test_lock_symlink_to_outside_file_untouched(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        victim = os.path.join(self.w, "victim.txt")
        with open(victim, "w") as f:
            f.write("keep me")
        os.symlink(victim, os.path.join(outdir, ".lock"))
        r = self.finish(keys, os.path.join(outdir, "card.pkpass"))
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep me")

    def test_lock_symlink_to_missing_path_creates_nothing(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        target = os.path.join(self.w, "should-not-exist")
        os.symlink(target, os.path.join(outdir, ".lock"))
        r = self.finish(keys, os.path.join(outdir, "card.pkpass"))
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertFalse(os.path.lexists(target))

    def test_overlapping_run_refused(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        fd = os.open(outdir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r = self.finish(keys, os.path.join(outdir, "card.pkpass"))
        finally:
            os.close(fd)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("holds the lock", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(outdir, "card.pkpass")))

    def test_overlap_does_not_sweep_live_temp_dir(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        live = os.path.join(outdir, ".finish-live01"); os.mkdir(live)
        fd = os.open(outdir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.finish(keys, os.path.join(outdir, "card.pkpass"))
        finally:
            os.close(fd)
        self.assertTrue(os.path.isdir(live))

    def test_stale_temp_dirs_swept(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        for n in (".makepass-old", ".verifypass-old", ".finish-old"):
            os.mkdir(os.path.join(outdir, n))
        r = self.finish(keys, os.path.join(outdir, "card.pkpass"))
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertEqual(self.leftovers(outdir), [])

    def test_expect_guards(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(keys, out, env=dict(os.environ, EXPECT_TEAM_ID="ZZZZZZZZZZ"))
        self.assertEqual(r.returncode, 1, r.stdout)
        r = self.finish(keys, out, env=dict(os.environ, EXPECT_PASS_TYPE_ID="pass.com.example.other"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))
        r = self.finish(keys, out, env=dict(os.environ, EXPECT_TEAM_ID=TEAM, EXPECT_PASS_TYPE_ID=PTI))
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)

    def test_finish_wrong_issuer_refused(self):
        keys, out = self.keydir(self.badissuer), os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(keys, out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("is not exactly", r.stdout)
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))

    def test_finish_mismatched_key_refused(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        shutil.copy(self.other.key, os.path.join(keys, "pass-signing.key"))
        r = self.finish(keys, out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))

    def test_finish_unpinned_never_installed_at_out(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(keys, out)
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertIn("TEST BUILD", r.stdout)
        self.assertNotIn("READY", r.stdout)
        self.assertFalse(os.path.exists(out))
        self.assertTrue(os.path.isfile(tgt(out)))

    def test_finish_pinned_ready_with_patched_pins(self):
        tool = patched_tool(self.w, self.good)
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        r = sh("bash", os.path.join(tool, "finish.sh"), "--card", CARD, "--logo", LOGO, "--keys", keys, "--out", out)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("finish: READY", r.stdout)
        self.assertTrue(os.path.isfile(out))
        self.assertFalse(os.path.exists(tgt(out)))

    def test_finish_refuses_symlinked_key(self):
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        k = os.path.join(keys, "pass-signing.key")
        real = os.path.join(self.w, "real.key"); os.replace(k, real); os.symlink(real, k)
        r = self.finish(keys, out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("is a symlink; it must be the real key file", r.stdout)  # finish.sh refuses before building
        self.assertNotIn("makepass", r.stdout)
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))

    def test_finish_leading_dash_paths(self):
        for src, dst in ((CARD, "-card.json"), (LOGO, "-logo.png")):
            shutil.copy(src, os.path.join(self.w, dst))
        keys = self.keydir()
        os.rename(keys, os.path.join(self.w, "-keys"))
        r = sh("bash", FINISH, "--test-unpinned-chain", "--card", "-card.json", "--logo", "-logo.png",
               "--icon", "-logo.png", "--keys", "-keys", "--out", "-out/card.pkpass", cwd=self.w)
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.w, "-out", "card.TEST-UNPINNED.pkpass")))

    def test_temp_dir_cleaned_on_signal(self):
        keys, outdir = self.keydir(), os.path.join(self.w, "out")
        os.mkdir(outdir, 0o700)
        shim = os.path.join(self.w, "shim"); os.mkdir(shim)
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write(f"#!/bin/sh\nsleep 0.5\nexec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        env = dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"])
        out = os.path.join(outdir, "card.pkpass")
        p = subprocess.Popen(self.finish_args(keys, out), env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertTrue(MakeVerifyTests._wait_for(lambda: glob.glob(os.path.join(outdir, ".finish-*"))))
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=30)
        self.assertEqual(p.returncode, 143)
        self.assertEqual(self.leftovers(outdir), [])
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))


class KeyOpenTests(Base):
    """N2: no symlink anywhere on the key's path. N3: the key is opened once (O_NOFOLLOW) and openssl only ever
    gets that fd as /dev/fd/N, so swapping the path mid-run can't change which key signs."""

    def _shim(self, delay_smime=0.0):
        shim = os.path.join(self.w, "shim"); os.makedirs(shim, exist_ok=True)
        log, mark = os.path.join(self.w, "openssl-argv.log"), os.path.join(self.w, "smime-started")
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write("#!/bin/sh\n"
                    f"for a in \"$@\"; do printf '%s\\n' \"$a\" >>'{log}'; done\n"
                    f"if [ \"$1\" = smime ] && [ \"$2\" = -binary ]; then : >'{mark}'; sleep {delay_smime}; fi\n"
                    f"exec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        return dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"]), log, mark

    def _swap_to_644_symlink(self, key):
        """Replace the key path with a symlink to a mode-644 copy of a DIFFERENT key (atomic rename)."""
        evil = os.path.join(self.w, "evil-644.key")
        shutil.copy(self.other.key, evil); os.chmod(evil, 0o644)
        tmp = key + ".swap"; os.symlink(evil, tmp); os.replace(tmp, key)
        self.assertTrue(os.path.islink(key))

    def _refuse_msg(self, r):
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.w, "out", "card.pkpass")))
        low = (r.stdout or "").lower()
        self.assertTrue("symlink" in low or "readable only by you" in low or "not a directory" in low
                        or "not found" in low or "unsafe" in low, r.stdout)

    def test_makepass_refuses_symlinked_key_dir(self):
        real = os.path.join(self.w, "realkeys"); os.mkdir(real, 0o700)
        shutil.copy(self.good.key, os.path.join(real, "pass-signing.key"))
        os.chmod(os.path.join(real, "pass-signing.key"), 0o600)
        os.symlink(real, os.path.join(self.w, "keys"))
        os.makedirs(os.path.join(self.w, "a")); os.symlink(self.w, os.path.join(self.w, "a", "link"))
        out = os.path.join(self.w, "out", "card.pkpass"); os.makedirs(os.path.dirname(out), exist_ok=True)
        # symlinked keys/ parent
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", os.path.join(self.w, "keys", "pass-signing.key"), "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("symlink", r.stdout.lower())
        self.assertFalse(os.path.exists(out))
        # first / middle component link: a/link/keys/pass-signing.key
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", os.path.join(self.w, "a", "link", "keys", "pass-signing.key"),
               "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("symlink", r.stdout.lower())
        # trailing slash
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", os.path.join(self.w, "keys", "pass-signing.key") + "/",
               "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        # key-is-symlink (already covered by test_makepass_refuses_symlinked_key; keep one here too)
        kdir = os.path.join(self.w, "plainkeys"); os.mkdir(kdir, 0o700)
        realk = os.path.join(kdir, "real.key"); shutil.copy(self.good.key, realk); os.chmod(realk, 0o600)
        linkk = os.path.join(kdir, "pass-signing.key"); os.symlink(realk, linkk)
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", linkk, "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("symlink", r.stdout.lower())
        # directory as key
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", kdir, "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        # mode 640 / 604
        for mode in (0o640, 0o604):
            bad = os.path.join(kdir, f"m{mode:o}.key")
            shutil.copy(self.good.key, bad); os.chmod(bad, mode)
            r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
                   "--key", bad, "--wwdr", self.good.inter, "--out", out)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("readable only by you", r.stdout)
        # hardlink to 644 refused (same inode, mode of the opened fd's inode)
        hard = os.path.join(kdir, "hard.key"); soft644 = os.path.join(kdir, "soft644.key")
        shutil.copy(self.good.key, soft644); os.chmod(soft644, 0o644)
        try:
            os.link(soft644, hard)
        except OSError:
            self.skipTest("hardlink not supported here")
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", hard, "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)
        # FIFO: must not hang
        fifo = os.path.join(kdir, "fifo.key")
        os.mkfifo(fifo)
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", fifo, "--wwdr", self.good.inter, "--out", out, timeout=5)
        self.assertEqual(r.returncode, 1, r.stdout)
        # symlink/.. form: keys points at real, path uses keys/../realkeys/pass-signing.key through the link
        # (lexical .. after a symlink component — still walks the symlink dir first and refuses)
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
               "--key", os.path.join(self.w, "keys", "..", "realkeys", "pass-signing.key"),
               "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_finish_refuses_symlinked_key_dir(self):
        real = os.path.join(self.w, "realkeys"); os.mkdir(real, 0o700)
        for n in ("pass-signing.key",):
            shutil.copy(self.good.key, os.path.join(real, n)); os.chmod(os.path.join(real, n), 0o600)
        # finish's keydir() lays out certs; build a normal keydir then replace keys with a symlink
        keys = self.keydir()
        # Move real contents aside and make keys a symlink to realkeys with the signing key
        # Simpler: point --keys at a dir whose pass-signing.key path goes through a symlink parent.
        link_root = os.path.join(self.w, "linkroot"); os.makedirs(link_root)
        # Copy the whole keydir into realkeys-style and symlink
        target = os.path.join(self.w, "real-keydir")
        shutil.copytree(keys, target)
        os.symlink(target, os.path.join(self.w, "symkeys"))
        out = os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(os.path.join(self.w, "symkeys"), out)
        self.assertEqual(r.returncode, 1, r.stdout)
        # Must be finish.sh's open_key pre-check (not makepass): old finish.sh lacks this and would reach makepass.
        self.assertIn("finish:", r.stdout)
        self.assertIn("symlink", r.stdout.lower())
        self.assertNotIn("makepass:", r.stdout)
        self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))

    def test_makepass_signs_with_opened_fd_when_key_swapped_mid_run(self):
        env, _, mark = self._shim(delay_smime=2)
        out = os.path.join(self.w, "out", "card.pkpass"); os.makedirs(os.path.dirname(out), exist_ok=True)
        key = os.path.join(self.w, "swap.key"); shutil.copy(self.good.key, key); os.chmod(key, 0o600)
        p = subprocess.Popen(
            [sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert,
             "--key", key, "--wwdr", self.good.inter, "--out", out],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertTrue(MakeVerifyTests._wait_for(lambda: os.path.exists(mark)))
        self._swap_to_644_symlink(key)
        so, _ = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, so)
        # Signed with the original key (matches good cert); verify OK-TEST-UNPINNED
        self.assertEqual(self.verify(out, None, "--cert", self.good.cert).returncode, 3)

    def test_finish_signs_with_opened_fd_when_key_swapped_mid_run(self):
        env, _, mark = self._shim(delay_smime=2)
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        p = subprocess.Popen(self.finish_args(keys, out), env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        self.assertTrue(MakeVerifyTests._wait_for(lambda: os.path.exists(mark)))
        self._swap_to_644_symlink(os.path.join(keys, "pass-signing.key"))
        so, _ = p.communicate(timeout=60)
        self.assertEqual(p.returncode, TEST_BUILD, so)
        self.assertEqual(self.verify(tgt(out), None, "--cert", self.good.cert).returncode, 3)

    def test_openssl_never_gets_the_key_path(self):
        env, log, _ = self._shim()
        keys, out = self.keydir(), os.path.join(self.w, "out", "card.pkpass")
        r = self.finish(keys, out, env=env)
        self.assertEqual(r.returncode, TEST_BUILD, r.stdout)
        with open(log) as f:
            argv = f.read().splitlines()
        self.assertFalse([a for a in argv if "pass-signing.key" in a], "openssl was given the key by path")
        self.assertGreaterEqual(sum(a.startswith("/dev/fd/") for a in argv), 2)  # pubkey match + signing


class ExampleCardTests(Base):
    """NIC-61: example templates build, and every string field is allowlisted fake data (no personal denylist)."""

    # Allowlist only: every string leaf (and every dict key) must be an explicit fake value below or match one of
    # the documented fake shapes. There is deliberately no list of "bad" words or names.
    WIFI_OK = "WIFI:T:WPA;S:ExampleGuest;P:not-a-real-password;;"
    ALLOWED_GIVENS = {"Jordan", "Alex", "Sam", "Casey", "Robin", "Jane"}
    ALLOWED_SURNAMES = {"Sample", "Example"}
    SCHEMA_KEYS = {"_comment", "description", "organizationName", "serialNumber", "logoText", "sharingProhibited",
                   "colors", "background", "foreground", "label", "header", "primary", "secondary", "auxiliary",
                   "back", "barcode", "format", "message", "altText", "messageEncoding", "key", "value"}
    FIELD_KEYS = {"plan", "member", "memberId", "coverage", "effective", "website", "note", "company", "name",
                  "title", "phone", "email", "web", "tier", "memberNumber", "since", "blood", "allergy", "id",
                  "emergency", "disclaimer", "meds", "species", "pet", "breed", "microchip", "vet", "rabies",
                  "owner", "vetBack", "care", "network", "ssid", "security", "guest", "howto"}
    LABELS = {"PLAN", "MEMBER", "MEMBER ID", "COVERAGE", "EFFECTIVE DATE", "Website", "Note", "COMPANY", "NAME",
              "TITLE", "PHONE", "Email", "Web", "TIER", "MEMBER NO.", "MEMBER SINCE", "BLOOD TYPE", "ALLERGIES",
              "ID", "EMERGENCY", "Disclaimer", "Medications", "SPECIES", "PET", "BREED", "MICROCHIP (EXAMPLE)",
              "VET", "RABIES TAG", "Owner", "Vet", "Care notes", "NETWORK", "SSID", "SECURITY", "GUEST OF",
              "How to join"}
    FAKE_TEXT = {
        "Dental", "Individual", "2026-01-01", "2026", "Gold", "Rewards", "Designer", "O+", "Dog", "Mixed",
        "Pickles", "WPA2", "ExampleGuest", "Example House", "None listed (example)", WIFI_OK,
        "ExampleGuest (guest Wi-Fi)", "Example Animal Clinic 555-0102",
        "Example Dental Plan", "Example Dental Plan member card", "Example Corner Market",
        "Example Corner Market rewards card", "Example Studio", "Example business card for Alex Example",
        "Example Guest Wi-Fi", "Example guest Wi-Fi card", "Example Medical Info",
        "Example emergency medical info card", "Example Pet Reference", "Example pet reference card for Pickles",
        "Friendly. No known allergies. Feeds twice a day (example).",
        "Scan the QR code to join ExampleGuest. The password is inside the code.",
        "Informational only. This is not a medical record and not medical advice.",
        "Sample card with made-up data. Not a real plan.",
        "Sample card with made-up data. Not a real person or company.",
        "Sample card with made-up data. Not a real person.",
        "Sample card with made-up data. Not a real pet, microchip or clinic.",
        "Sample card with made-up data. Not a real store or loyalty program.",
        "Sample card with made-up data. Not a real network or password.",
        "SAMPLE with fake data. Copy, edit values, keep keys unique. Sections: header, primary, secondary, "
        "auxiliary (front), back.",
        "SAMPLE business card with fake data. A starting template: copy it to cards/, edit values, keep keys "
        "unique. 555-01xx numbers are reserved for fiction.",
        "SAMPLE emergency medical info card with fake data. A starting template: copy it to cards/, edit values, "
        "keep keys unique. Not a medical record.",
        "SAMPLE loyalty card with fake data. A starting template: copy it to cards/, edit values, keep keys unique.",
        "SAMPLE pet reference card with fake data. A starting template: copy it to cards/, edit values, keep keys "
        "unique.",
        "SAMPLE Wi-Fi guest card with fake data. A starting template: copy it to cards/, edit values, keep keys "
        "unique.",
    }
    FAKE_PHONE = r"555-01\d\d"  # reserved for fiction
    FAKE_SHAPES = (
        FAKE_PHONE,
        r"(?:EXAMPLE|SAMPLE)(?:-[A-Z]+)*-?0+1?",  # EXAMPLE000001, SAMPLE-MEDICAL-0000
        r"0+(?: \(EXAMPLE\))?",  # all-zero IDs
        r"(?:https?://)?(?:www\.)?example\.(?:com|org|net)(?:/[a-z]+)*",
    )
    # Shapes that are fake only at one place in the card
    PATH_SHAPES = {
        "serialNumber": r"00000000-0000-4000-8000-00000000000[1-6]",  # fixed template serials
        "colors.background": r"rgb\(\d{1,3},\d{1,3},\d{1,3}\)",
        "colors.foreground": r"rgb\(\d{1,3},\d{1,3},\d{1,3}\)",
        "colors.label": r"rgb\(\d{1,3},\d{1,3},\d{1,3}\)",
        "barcode.format": r"PKBarcodeFormat(?:QR|PDF417|Aztec|Code128)",
        "barcode.messageEncoding": r"iso-8859-1|utf-8",
    }

    def _load(self, name):
        path = os.path.join(EXAMPLES, f"{name}-card.json")
        with open(path) as f:
            return path, json.load(f)

    def _leaves(self, node, where=""):
        """Every leaf of the card, recursively, with its dotted path (list indexes dropped)."""
        if isinstance(node, dict):
            for k, v in node.items():
                self.assertIn(k, self.SCHEMA_KEYS, f"{where or '<top>'}: key {k!r} is not an allowlisted card key")
                yield from self._leaves(v, f"{where}.{k}" if where else k)
        elif isinstance(node, list):
            for v in node:
                yield from self._leaves(v, where)
        else:
            yield where, node

    def _fake_value(self, where, val):
        if where in self.PATH_SHAPES:
            return re.fullmatch(self.PATH_SHAPES[where], val) is not None
        if where.endswith(".key"):
            return val in self.FIELD_KEYS
        if where.endswith(".label"):
            return val in self.LABELS
        if val in self.FAKE_TEXT or any(re.fullmatch(sh, val) for sh in self.FAKE_SHAPES):
            return True
        givens = "|".join(sorted(self.ALLOWED_GIVENS | {g.upper() for g in self.ALLOWED_GIVENS}))
        surnames = "|".join(sorted(self.ALLOWED_SURNAMES | {n.upper() for n in self.ALLOWED_SURNAMES}))
        if re.fullmatch(rf"(?:{givens}) (?:{surnames})(?: {self.FAKE_PHONE})?", val):
            return True
        hosts = r"example\.(?:com|org|net)"
        return re.fullmatch(rf"(?:{'|'.join(g.lower() for g in self.ALLOWED_GIVENS)})@{hosts}", val) is not None

    def _assert_fake(self, card, where_prefix=""):
        for where, val in self._leaves(card):
            loc = f"{where_prefix}{where}"
            if isinstance(val, bool):
                self.assertEqual(where, "sharingProhibited", f"{loc}: unexpected boolean")
                continue
            self.assertIsInstance(val, str, f"{loc}: non-string leaf {type(val).__name__} is not allowlisted")
            self.assertTrue(self._fake_value(where, val), f"{loc}: value is not on the fake-data allowlist")

    def test_examples_build_and_verify(self):
        for n in EXAMPLE_NAMES:
            path, card = self._load(n)
            logo = os.path.join(EXAMPLES, f"{n}-logo.png")
            self.assertTrue(os.path.isfile(logo), logo)
            # logo size
            from PIL import Image
            im = Image.open(logo)
            self.assertEqual(im.size, (320, 100), n)
            out = os.path.join(self.w, f"{n}.pkpass")
            r = sh(sys.executable, MAKEPASS, "--card", path, "--logo", logo,
                   "--cert", self.good.cert, "--key", self.good.key, "--wwdr", self.good.inter, "--out", out)
            self.assertEqual(r.returncode, 0, r.stdout)
            v = self.verify(out, None, "--cert", self.good.cert)
            self.assertEqual(v.returncode, 3, v.stdout)
            self.assertIn("RESULT OK-TEST-UNPINNED", v.stdout)
            # barcode format sanity
            bc = card.get("barcode") or {}
            if n == "loyalty":
                self.assertEqual(bc.get("format"), "PKBarcodeFormatCode128")

    def test_examples_hold_only_fake_data(self):
        for n in EXAMPLE_NAMES:
            _, card = self._load(n)
            self._assert_fake(card, where_prefix=f"{n}:")
            # medical disclaimer
            if n == "medical":
                back = " ".join(f.get("value", "") for f in card.get("back", []))
                self.assertIn("This is not a medical record and not medical advice.", back)
            # made-up note on every card
            back = " ".join(f.get("value", "") for f in card.get("back", []))
            self.assertIn("made-up data", back.lower())

    def test_examples_gitignore_tracks_only_named_files(self):
        g = os.path.join(self.w, "scratch")
        os.makedirs(os.path.join(g, "cards", "examples"))
        git = lambda *a: sh("git", "-C", g, "-c", "core.excludesFile=/dev/null", *a)
        self.assertEqual(git("init", "-q").returncode, 0)
        shutil.copy(os.path.join(REPO, ".gitignore"), g)
        for n in EXAMPLE_NAMES:
            for suf in ("-card.json", "-logo.png"):
                src = os.path.join(EXAMPLES, f"{n}{suf}")
                shutil.copy(src, os.path.join(g, "cards", "examples", f"{n}{suf}"))
        shutil.copy(os.path.join(EXAMPLES, "make_logos.py"), os.path.join(g, "cards", "examples", "make_logos.py"))
        # extras must stay ignored
        Path = __import__("pathlib").Path; Path(os.path.join(g, "cards", "examples", "my-card.json")).write_text("{}")
        open(os.path.join(g, "cards", "examples", "loyalty-card.json.bak"), "w").write("{}")
        r = git("status", "--porcelain", "--ignored", "cards")
        tracked_ok = {f"cards/examples/{n}{s}" for n in EXAMPLE_NAMES for s in ("-card.json", "-logo.png")}
        tracked_ok.add("cards/examples/make_logos.py")
        # use check-ignore
        for n in EXAMPLE_NAMES:
            for suf in ("-card.json", "-logo.png"):
                rel = f"cards/examples/{n}{suf}"
                self.assertNotEqual(git("check-ignore", "-q", rel).returncode, 0, rel)
        self.assertNotEqual(git("check-ignore", "-q", "cards/examples/make_logos.py").returncode, 0)
        self.assertEqual(git("check-ignore", "-q", "cards/examples/my-card.json").returncode, 0)
        self.assertEqual(git("check-ignore", "-q", "cards/examples/loyalty-card.json.bak").returncode, 0)

    def test_sample_card_holds_only_fake_data(self):
        with open(CARD) as f:
            self._assert_fake(json.load(f), where_prefix="sample:")

    def test_fake_data_allowlist_rejects_altered_cards(self):
        """Negative cases: each altered card must be caught by _assert_fake. Fixture values are invented."""
        cards = {n: self._load(n)[1] for n in EXAMPLE_NAMES}
        for n, c in cards.items():
            self._assert_fake(c, where_prefix=f"{n}:")  # the unaltered base passes

        def alt(name, edit):
            c = json.loads(json.dumps(cards[name])); edit(c); return c

        def setf(sec, key, field="value", v=None):
            def edit(c):
                f = next(f for f in c[sec] if f["key"] == key); f[field] = v
            return edit

        cases = {
            "two-word name, not a name key": alt("business", setf("secondary", "title", v="Tavor Quillenby")),
            "two-word name, name key": alt("business", setf("primary", "name", v="Tavor Quillenby")),
            "lowercase name": alt("business", setf("secondary", "title", v="tavor quillenby")),
            "allowed given + other surname": alt("business", setf("primary", "name", v="Alex Quillenby")),
            "single-word pet name": alt("pet", setf("primary", "pet", v="Rufus")),
            "5-digit ID": alt("loyalty", setf("secondary", "memberNumber", v="48213")),
            "6-digit ID": alt("loyalty", setf("secondary", "memberNumber", v="123456")),
            "letter-prefixed ID": alt("loyalty", setf("secondary", "memberNumber", v="ABC123456789")),
            "Wi-Fi password in back": alt("wifi-guest", setf("back", "howto", v="Password: quill-guest-42")),
            "Wi-Fi password in barcode": alt("wifi-guest", lambda c: c["barcode"].update(
                message="WIFI:T:WPA;S:ExampleGuest;P:s3cret-real;;")),
            "non-555 phone in barcode": alt("business", lambda c: c["barcode"].update(message="555-2368")),
            "+44 phone in altText": alt("business", lambda c: c["barcode"].update(altText="+44 20 7946 0000")),
            "+1 phone in a field": alt("business", setf("secondary", "phone", v="+1 555-0100")),
            "name in altText": alt("medical", lambda c: c["barcode"].update(altText="Tavor Quillenby")),
            "name in attributedValue": alt("business", lambda c: c["back"][0].update(
                attributedValue="<a href='mailto:alex@example.com'>Tavor Quillenby</a>")),
            "new top-level field": alt("loyalty", lambda c: c.update(memberAddress="12 Quill Lane")),
            "new top-level field, fake value": alt("loyalty", lambda c: c.update(groupNumber="EXAMPLE000001")),
            "street address": alt("pet", setf("back", "owner", v="Robin Sample, 12 Quill Lane")),
            "SSN shape": alt("medical", setf("secondary", "id", v="123-45-6789")),
            "date of birth": alt("medical", setf("secondary", "allergy", v="1984-03-12")),
            "_comment": alt("medical", lambda c: c.update(_comment="Card for Tavor Quillenby")),
            "non-example host": alt("loyalty", setf("back", "website", v="https://acme-corp.test/rewards")),
            "email at another host": alt("business", setf("back", "email", v="alex@acme-corp.test")),
            "email with another name": alt("business", setf("back", "email", v="tavor@example.com")),
            "changed label": alt("business", setf("secondary", "title", field="label", v="Tavor Quillenby")),
            "changed field key": alt("business", setf("secondary", "title", field="key", v="tavorQuillenby")),
            "non-template serial": alt("business", lambda c: c.update(
                serialNumber="5f1c2e9a-3b4d-4c6e-8f70-1a2b3c4d5e6f")),
            "numeric leaf": alt("loyalty", setf("secondary", "memberNumber", v=48213)),
            "deeply nested": alt("pet", lambda c: c["colors"].update(extra={"deep": ["Rufus"]})),
            "logoText": alt("loyalty", lambda c: c.update(logoText="Quillenby Rewards")),
            "chip in barcode": alt("pet", lambda c: c["barcode"].update(message="981020000000000")),
        }
        for label, card in cases.items():
            with self.assertRaises(AssertionError, msg=label):
                self._assert_fake(card, where_prefix=f"neg-{label}:")


class KeyWalkTests(Base):
    """NIC-62: open_key in-process. The kernel answers some of these through mocks (uid, a race) because a real
    root-owned link or another user's file needs root."""

    def setUp(self):
        super().setUp()
        self.mp = load_tool("makepass")
        self.kdir = os.path.join(self.w, "keys"); os.mkdir(self.kdir, 0o700)
        self.k = os.path.join(self.kdir, "pass-signing.key")
        shutil.copy(self.good.key, self.k); os.chmod(self.k, 0o600)

    def _opens(self, path):
        fd = self.mp.open_key(path)
        try:
            self.assertEqual(os.fstat(fd).st_ino, os.stat(self.k).st_ino)
        finally:
            os.close(fd)
        self.assertIsNone(self.mp.open_key(path, open_file=False))

    def _refused(self, path):
        for of in (True, False):
            with self.assertRaises(self.mp.KeyRefused, msg=f"{path} open_file={of}"):
                fd = self.mp.open_key(path, open_file=of)
                if fd is not None:
                    os.close(fd)

    def _owned_by(self, path, uid):
        """Make the kernel report `path`'s inode as owned by `uid` to stat/fstat."""
        t = os.lstat(path)
        real_stat, real_fstat = os.stat, os.fstat
        fix = lambda r: (os.stat_result(tuple(r[:4]) + (uid,) + tuple(r[5:10]))
                         if (r.st_dev, r.st_ino) == (t.st_dev, t.st_ino) else r)
        return mock.patch.multiple(os, stat=lambda *a, **kw: fix(real_stat(*a, **kw)),
                                   fstat=lambda *a, **kw: fix(real_fstat(*a, **kw)))

    def test_open_key_good_path(self):
        self._opens(self.k)
        self._opens(os.path.relpath(self.k))

    def test_open_key_refuses_trailing_slash(self):
        self._refused(self.k + "/")
        self._refused(self.k + "//")

    def test_open_key_closes_directory_fds(self):
        before = open_fds()
        os.close(self.mp.open_key(self.k))
        self.mp.open_key(self.k, open_file=False)
        for bad in (self.k + "/", os.path.join(self.kdir, "missing.key"), os.path.join(self.w, "no", "x.key"),
                    os.path.join(self.k, "x.key")):
            self._refused(bad)
        self.assertEqual(open_fds(), before)

    def test_open_key_closes_key_fd_when_refused(self):
        os.chmod(self.k, 0o640)
        before = open_fds()
        with self.assertRaises(self.mp.KeyRefused):
            self.mp.open_key(self.k)
        self.assertEqual(open_fds(), before)

    def test_precheck_refuses_group_readable_key(self):
        for mode in (0o640, 0o604, 0o700 | 0o060):
            os.chmod(self.k, mode)
            with self.assertRaises(self.mp.KeyRefused, msg=oct(mode)):
                self.mp.open_key(self.k, open_file=False)

    def test_open_key_returns_blocking_fd(self):
        fd = self.mp.open_key(self.k)
        try:
            self.assertFalse(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK)
        finally:
            os.close(fd)

    def test_open_key_checks_the_opened_file_not_the_path(self):
        os.chmod(self.k, 0o644)
        good600 = os.path.join(self.w, "good600.key"); shutil.copy(self.good.key, good600); os.chmod(good600, 0o600)
        real_open = os.open

        def swap_after_open(p, flags, mode=0o777, *, dir_fd=None):
            fd = real_open(p, flags, mode, dir_fd=dir_fd)
            if p == "pass-signing.key" and not flags & os.O_DIRECTORY:
                os.replace(good600, self.k)  # the path now names a 600 file; the fd is still the 644 one
            return fd
        with mock.patch("os.open", swap_after_open):
            with self.assertRaises(self.mp.KeyRefused):
                os.close(self.mp.open_key(self.k))

    def test_directory_swapped_for_symlink_after_lstat_is_refused(self):
        moved = os.path.join(self.w, "keys-moved")
        real_open = os.open

        def racing_open(p, flags, mode=0o777, *, dir_fd=None):
            if p == "keys" and dir_fd is not None and not os.path.lexists(moved):
                os.rename(self.kdir, moved); os.symlink(moved, self.kdir)  # after the lstat, before the open
            return real_open(p, flags, mode, dir_fd=dir_fd)
        for of in (True, False):
            if os.path.lexists(moved):
                os.remove(self.kdir); os.rename(moved, self.kdir)
            with mock.patch("os.open", racing_open):
                with self.assertRaises(self.mp.KeyRefused, msg=f"open_file={of}"):
                    fd = self.mp.open_key(self.k, open_file=of)
                    if fd is not None:
                        os.close(fd)

    def test_key_owned_by_another_uid_refused(self):
        with self._owned_by(self.k, os.geteuid() + 4242):
            self._refused(self.k)
        with self._owned_by(self.k, 0):
            self._refused(self.k)

    def test_key_directory_must_be_ours(self):
        for uid in (0, os.geteuid() + 4242):
            with self._owned_by(self.kdir, uid):
                self._refused(self.k)

    def test_parent_directories_owned_by_root_or_us(self):
        with self._owned_by(self.w, 0):
            self._opens(self.k)
        with self._owned_by(self.w, os.geteuid() + 4242):
            self._refused(self.k)

    def test_system_link_rule(self):
        fake = lambda uid: os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, uid, 0, 0, 0, 0, 0))
        with mock.patch("os.geteuid", return_value=1000):
            self.assertTrue(self.mp._system_link(fake(0)))  # root-owned, e.g. macOS /var
            self.assertFalse(self.mp._system_link(fake(1000)))  # anything a user could plant
            self.assertFalse(self.mp._system_link(fake(1001)))
        with mock.patch("os.geteuid", return_value=0):
            self.assertFalse(self.mp._system_link(fake(0)))  # never when we are root

    def test_system_link_target_is_walked(self):
        """A root-owned link is followed by reading it and walking its target with the same checks, so a
        user-planted link behind it is still refused."""
        mk = lambda name, target: (os.symlink(target, os.path.join(self.w, name)), os.path.join(self.w, name))[1]
        rel, absl = mk("sys", "keys"), mk("sysabs", self.kdir)
        user = mk("user", "keys")
        chain = mk("chain", "user")
        to_abs_user = mk("sys2", user)
        klink = os.path.join(self.kdir, "link.key"); os.symlink("pass-signing.key", klink)
        system = {os.lstat(p).st_ino for p in (rel, absl, chain, to_abs_user, klink)}
        fake = lambda st: stat.S_ISLNK(st.st_mode) and st.st_ino in system and os.geteuid() != 0
        with mock.patch.object(self.mp, "_system_link", fake):
            self._opens(os.path.join(rel, "pass-signing.key"))
            self._opens(os.path.join(absl, "pass-signing.key"))
            self._refused(os.path.join(user, "pass-signing.key"))
            self._refused(os.path.join(chain, "pass-signing.key"))
            self._refused(os.path.join(to_abs_user, "pass-signing.key"))
            self._refused(klink)  # a root-owned link is never allowed as the key itself
            with self._owned_by(self.kdir, os.geteuid() + 4242):
                self._refused(os.path.join(rel, "pass-signing.key"))
            with mock.patch("os.geteuid", return_value=0):
                self._refused(os.path.join(rel, "pass-signing.key"))

    def test_system_link_loop_is_bounded(self):
        loop = os.path.join(self.w, "loop"); os.symlink("loop", loop)
        code = ("import importlib.util, os, stat, sys\n"
                "spec = importlib.util.spec_from_file_location('mp', sys.argv[1])\n"
                "mp = importlib.util.module_from_spec(spec); spec.loader.exec_module(mp)\n"
                "ino = os.lstat(sys.argv[2]).st_ino\n"
                "mp._system_link = lambda st: stat.S_ISLNK(st.st_mode) and st.st_ino == ino\n"
                "for of in (True, False):\n"
                "    try:\n"
                "        mp.open_key(os.path.join(sys.argv[2], 'pass-signing.key'), open_file=of)\n"
                "    except mp.KeyRefused:\n"
                "        print('refused')\n")
        try:
            r = sh(sys.executable, "-c", code, MAKEPASS, loop, timeout=20)
        except subprocess.TimeoutExpired:
            self.fail("a root-owned symlink loop made open_key spin")
        self.assertEqual(r.stdout.split(), ["refused", "refused"], r.stdout)

    def test_makepass_mismatched_key_never_signs(self):
        shim = os.path.join(self.w, "shim"); os.mkdir(shim)
        log = os.path.join(self.w, "argv.log")
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write(f"#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >>'{log}'; done\nexec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        k = os.path.join(self.w, "other.key"); shutil.copy(self.other.key, k); os.chmod(k, 0o600)
        out = os.path.join(self.w, "p.pkpass")
        r = sh(sys.executable, MAKEPASS, "--card", CARD, "--logo", LOGO, "--cert", self.good.cert, "--key", k,
               "--wwdr", self.good.inter, "--out", out, env=dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertFalse(os.path.exists(out))
        with open(log) as f:
            argv = f.read().splitlines()
        self.assertIn("-pubout", argv)  # the key's public half was compared...
        self.assertNotIn("-sign", argv)  # ...and nothing was ever signed with a mismatched key

    def test_makepass_abbreviated_flag_rejected(self):
        out = os.path.join(self.w, "p.pkpass")
        r = sh(sys.executable, MAKEPASS, "--car", CARD, "--logo", LOGO, "--cert", self.good.cert, "--key", self.k,
               "--wwdr", self.good.inter, "--out", out)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertFalse(os.path.exists(out))


class OpenSSLVersionTests(Base):
    """F3: OpenSSL 3 is required; LibreSSL (macOS /usr/bin/openssl) and OpenSSL 1.x are refused."""

    BAD = ("LibreSSL 3.3.6", "LibreSSL 2.8.3", "OpenSSL 1.1.1w  11 Sep 2023", "OpenSSL 1.0.2k-fips  26 Jan 2017", "")

    def test_version_strings(self):
        mp = load_tool("makepass")
        for ok in ("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", "OpenSSL 3.5.9 29 Sep 2026",
                   "OpenSSL 4.0.0 1 Jan 2027"):
            self.assertIsNone(mp.openssl3_error(ok), ok)
        for bad in self.BAD:
            err = mp.openssl3_error(bad)
            self.assertIsNotNone(err, bad)
            self.assertIn("openssl@3", err)
        self.assertIsNone(mp.openssl3_error())  # this machine's openssl

    def _env(self, version):
        shim = os.path.join(self.w, "shim"); os.makedirs(shim, exist_ok=True)
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write(f"#!/bin/sh\nprintf '%s\\n' \"$1\" >>'{shim}/calls.log'\n"
                    f"if [ \"$1\" = version ]; then echo '{version}'; exit 0; fi\nexec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        return dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"])

    def test_tools_refuse_old_or_libressl(self):
        _, good = self.make()
        keys = self.keydir()
        for version in ("LibreSSL 3.3.6", "OpenSSL 1.1.1w  11 Sep 2023"):
            env = self._env(version)
            out = os.path.join(self.w, "x.pkpass")
            r, _ = self.make(out=out, extra_env=env)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertFalse(os.path.exists(out))
            v = self.verify(good, env=env)
            self.assertEqual(v.returncode, 1, v.stdout)
            self.assertNotIn("RESULT OK", v.stdout)
            fo = os.path.join(self.w, "fout", "card.pkpass")
            calls = os.path.join(self.w, "shim", "calls.log")
            if os.path.exists(calls):
                os.remove(calls)
            f = self.finish(keys, fo, env=env)
            self.assertEqual(f.returncode, 1, f.stdout)
            self.assertFalse(os.path.exists(fo) or os.path.exists(tgt(fo)))
            with open(calls) as fh:
                self.assertEqual(set(fh.read().split()), {"version"})  # refused before any other openssl use
        r, out = self.make(out=os.path.join(self.w, "ok.pkpass"), extra_env=self._env("OpenSSL 3.0.13 30 Jan 2024"))
        self.assertEqual(r.returncode, 0, r.stdout)


class VerifyArchiveTests(Base):
    """verifypass stops before extracting an archive that is not flat or is too big (untrusted .pkpass)."""

    def _rezip(self, src, dst, extra):
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
            for n in zin.namelist():
                zout.writestr(n, zin.read(n))
            for n, data in extra:
                zout.writestr(n, data)
        return dst

    def _in_process(self, pkpass):
        """Run verifypass.main() in-process and report (exit code, extractall calls)."""
        vp = load_tool("verifypass")
        saved = {sg: signal.getsignal(sg) for sg in vp.SIGNALS}
        calls = []
        real = zipfile.ZipFile.extractall
        def spy(zself, *a, **kw):
            calls.append(a)
            return real(zself, *a, **kw)
        argv = ["verifypass.py", pkpass, "--root", self.good.root, "--wwdr", self.good.inter, "--test-unpinned-chain"]
        try:
            with mock.patch.object(zipfile.ZipFile, "extractall", spy), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(io.StringIO()) as so:
                with self.assertRaises(SystemExit) as cm:
                    vp.main()
        finally:
            for sg, h in saved.items():
                signal.signal(sg, h)
        return cm.exception.code, calls, so.getvalue()

    def test_good_pass_is_extracted(self):
        _, out = self.make()
        code, calls, so = self._in_process(out)
        self.assertEqual(code, 3, so)
        self.assertEqual(len(calls), 1)

    def test_non_flat_archive_not_extracted(self):
        _, out = self.make()
        parent = os.path.dirname(self.w)
        before = set(os.listdir(parent))
        for i, name in enumerate(("../evil.txt", "sub/evil.txt", "../../evil.txt", "..\\evil.txt", "/evil.txt")):
            bad = self._rezip(out, os.path.join(self.w, f"bad{i}.pkpass"), [(name, b"planted")])
            v = self.verify(bad)
            self.assertEqual(v.returncode, 1, v.stdout)
            self.assertIn("RESULT FAILED", v.stdout)
            code, calls, so = self._in_process(bad)
            self.assertEqual(code, 1, so)
            self.assertEqual(calls, [], f"{name}: extractall ran after a failed flat-archive check")
        self.assertEqual(set(os.listdir(parent)), before)
        self.assertFalse(glob.glob(os.path.join(self.w, "**", "evil.txt"), recursive=True))
        self.assertEqual(self.leftovers(self.w), [])

    def test_oversized_archive_not_extracted(self):
        _, out = self.make()
        bad = self._rezip(out, os.path.join(self.w, "big.pkpass"), [("big.png", b"\0" * (33 * 1024 * 1024))])
        self.assertLess(os.path.getsize(bad), 1024 * 1024)  # a small file that inflates past the cap
        code, calls, so = self._in_process(bad)
        self.assertEqual(code, 1, so)
        self.assertEqual(calls, [])
        many = self._rezip(out, os.path.join(self.w, "many.pkpass"), [(f"x{i}.png", b"x") for i in range(80)])
        code, calls, so = self._in_process(many)
        self.assertEqual(code, 1, so)
        self.assertEqual(calls, [])


class FinishGateTests(Base):
    """finish.sh installs only on the one verifypass exit code it wants (0 pinned, 3 test build)."""

    def _tool(self, code):
        where = tempfile.mkdtemp(dir=self.w)
        tool = patched_tool(where, self.good)
        p = os.path.join(tool, "verifypass.py")
        with open(p, "w") as f:
            f.write(f"#!{sys.executable}\nimport sys\nsys.exit({code})\n")
        os.chmod(p, 0o755)
        return tool, where

    def test_finish_installs_only_on_the_wanted_verify_exit(self):
        keys = self.keydir()
        for pinned in (True, False):
            want = 0 if pinned else 3
            for code in (0, 1, 2, 3, 4, 129, 255):
                tool, where = self._tool(code)
                out = os.path.join(where, "out", "card.pkpass")
                args = ["bash", os.path.join(tool, "finish.sh")] + ([] if pinned else ["--test-unpinned-chain"])
                r = sh(*args, "--card", CARD, "--logo", LOGO, "--keys", keys, "--out", out)
                case = f"pinned={pinned} verify exit {code}: {r.stdout[-400:]}"
                if code == want:
                    self.assertEqual(r.returncode, 0 if pinned else TEST_BUILD, case)
                    self.assertTrue(os.path.isfile(out if pinned else tgt(out)), case)
                else:
                    self.assertEqual(r.returncode, 1, case)
                    self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)), case)
                    self.assertEqual(self.leftovers(os.path.dirname(out)), [], case)

    def test_finish_signal_exit_codes(self):
        keys = self.keydir()
        shim = os.path.join(self.w, "shim"); os.mkdir(shim)
        with open(os.path.join(shim, "openssl"), "w") as f:
            f.write(f"#!/bin/sh\nsleep 0.3\nexec '{OPENSSL}' \"$@\"\n")
        os.chmod(os.path.join(shim, "openssl"), 0o755)
        env = dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"])
        for sg, code in ((signal.SIGHUP, 129), (signal.SIGINT, 130), (signal.SIGQUIT, 131)):
            outdir = os.path.join(self.w, f"out{code}")
            out = os.path.join(outdir, "card.pkpass")
            p = subprocess.Popen(self.finish_args(keys, out), env=env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            self.assertTrue(MakeVerifyTests._wait_for(lambda: glob.glob(os.path.join(outdir, ".finish-*"))))
            p.send_signal(sg)
            p.wait(timeout=30)
            self.assertEqual(p.returncode, code, sg)
            self.assertEqual(self.leftovers(outdir), [], sg)
            self.assertFalse(os.path.exists(out) or os.path.exists(tgt(out)))


class FetchTests(Base):
    """fetch-apple-certs.sh checks the SHA-256 before giving a file its final name or mode (no network: curl is
    a shim)."""

    def _run(self, keys, curl_mode, pinned_tool=None):
        shim = os.path.join(self.w, "curlshim"); os.makedirs(shim, exist_ok=True)
        with open(os.path.join(shim, "curl"), "w") as f:
            f.write("#!/bin/bash\nout= url=\n"
                    "while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done\n"
                    "case $CURL_MODE in fail) exit 6 ;; wrong) echo wrong >\"$out\" ;;\n"
                    "  good) case $url in *WWDR*) cp \"$WWDR_SRC\" \"$out\" ;; *) cp \"$ROOT_SRC\" \"$out\" ;; esac ;; esac\n")
        os.chmod(os.path.join(shim, "curl"), 0o755)
        env = dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"], CURL_MODE=curl_mode,
                   WWDR_SRC=self.good.inter, ROOT_SRC=self.good.root)
        script = os.path.join(pinned_tool or REPO, "fetch-apple-certs.sh")
        return sh("bash", script, keys, env=env)

    def test_wrong_existing_file_is_not_chmodded_or_accepted(self):
        keys = os.path.join(self.w, "keys"); os.mkdir(keys, 0o700)
        f = os.path.join(keys, "AppleWWDRCAG4.cer")
        with open(f, "w") as fh:
            fh.write("not the cert")
        os.chmod(f, 0o644)
        r = self._run(keys, "fail")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o644)
        with open(f) as fh:
            self.assertEqual(fh.read(), "not the cert")

    def test_wrong_download_leaves_nothing(self):
        keys = os.path.join(self.w, "keys"); os.mkdir(keys, 0o700)
        r = self._run(keys, "wrong")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(os.listdir(keys), [])

    def test_curl_failure_passes_its_exit_code(self):
        keys = os.path.join(self.w, "keys"); os.mkdir(keys, 0o700)
        r = self._run(keys, "fail")
        self.assertEqual(r.returncode, 6, r.stdout)
        self.assertEqual(os.listdir(keys), [])

    def test_good_download_is_pinned_and_private(self):
        tool = patched_tool(self.w, self.good)
        keys = os.path.join(self.w, "keys"); os.mkdir(keys, 0o700)
        r = self._run(keys, "good", pinned_tool=tool)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(sorted(os.listdir(keys)), ["AppleIncRootCertificate.cer", "AppleWWDRCAG4.cer"])
        for n, src in (("AppleWWDRCAG4.cer", self.good.inter), ("AppleIncRootCertificate.cer", self.good.root)):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(keys, n)).st_mode), 0o600)
            self.assertEqual(sha256(os.path.join(keys, n)), sha256(src))


if __name__ == "__main__":
    unittest.main()
