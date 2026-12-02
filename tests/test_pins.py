"""Offline tests for tools/verify_pins.py: this setup's committed pins for NVIDIA's gateway and supervisor, and the
check that a pinned backend adapter archive is the one its release workflow built and signed for that version."""
import copy
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import unittest
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import verify_pins  # noqa: E402


class PinsTest(unittest.TestCase):
    def setUp(self):
        self.pins = verify_pins.load()

    def test_the_committed_pins_are_well_formed(self):
        self.assertEqual(verify_pins.shape_errors(self.pins), [])

    def test_a_tag_instead_of_a_digest_is_refused(self):
        p = copy.deepcopy(self.pins)
        p["gateway"]["image"] = "ghcr.io/nvidia/openshell/gateway:0.1.3"
        self.assertIn("gateway.image is not pinned by digest (ghcr.io/nvidia/openshell/...@sha256:<64 hex>)",
                      verify_pins.shape_errors(p))

    def test_a_short_checksum_is_refused(self):
        p = copy.deepcopy(self.pins)
        p["supervisor"]["platforms"]["aarch64"]["binary_sha256"] = "2c5cb2e8"
        self.assertIn("supervisor.platforms.aarch64.binary_sha256 is not 64 lowercase hex", verify_pins.shape_errors(p))

    def test_each_processor_type_is_pinned_and_no_other(self):
        p = copy.deepcopy(self.pins)
        del p["gateway"]["platforms"]["aarch64"]
        self.assertIn("gateway.platforms is not exactly aarch64, x86_64", verify_pins.shape_errors(p))
        p = copy.deepcopy(self.pins)
        p["gateway"]["platforms"]["riscv64"] = p["gateway"]["platforms"]["x86_64"]
        self.assertIn("gateway.platforms is not exactly aarch64, x86_64", verify_pins.shape_errors(p))

    def test_a_tarball_of_another_processor_type_is_refused(self):
        p = copy.deepcopy(self.pins)
        p["supervisor"]["platforms"]["aarch64"]["release_asset"] = "openshell-supervisor-x86_64-unknown-linux-gnu.tar.gz"
        self.assertIn("supervisor.platforms.aarch64.release_asset is not NVIDIA's aarch64 tarball",
                      verify_pins.shape_errors(p))

    def test_two_processor_types_cannot_share_one_checksum(self):
        p = copy.deepcopy(self.pins)
        p["supervisor"]["platforms"]["aarch64"]["binary_sha256"] = p["supervisor"]["platforms"]["x86_64"]["binary_sha256"]
        self.assertIn("supervisor: two processor types pin the same sha256", verify_pins.shape_errors(p))

    def test_a_release_url_that_is_not_nvidias_for_the_version_is_refused(self):
        p = copy.deepcopy(self.pins)
        p["release"] = "https://example.com/openshell/v0.1.3"
        self.assertIn("release is not NVIDIA's download URL for this version", verify_pins.shape_errors(p))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tarball(files):
    """A gzip tarball of (name, bytes) regular files, or (name, "->target") symbolic links. The same files always
    make the same bytes: the gzip header carries no time."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files:
            info = tarfile.TarInfo(name)
            if isinstance(data, str):
                info.type, info.linkname = tarfile.SYMTYPE, data[2:]
                t.addfile(info)
            else:
                info.size, info.mode = len(data), 0o755
                t.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)


class FakeCosign:
    """Stands in for `docker run <cosign image> verify-blob ...` and decides as cosign does. A bundle here is JSON
    naming the identity and issuer its certificate carries and the sha256 of the blob it signed. cosign accepts
    when the bundle covers the blob, the identity equals --certificate-identity (or matches
    --certificate-identity-regexp), and the issuer equals --certificate-oidc-issuer (or matches its -regexp)."""

    def __init__(self, image):
        self.image, self.calls = image, []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)

        def refuse(why):
            return subprocess.CompletedProcess(argv, 1, "", f"Error: {why}\nerror during command execution: {why}\n")
        mount = argv[argv.index("--mount") + 1]
        folder = dict(kv.split("=", 1) for kv in mount.split(",") if "=" in kv)["source"]
        if argv[:2] != ["docker", "run"] or "readonly" not in mount.split(","):
            return refuse("not a read-only docker run")
        verb = argv.index("verify-blob")
        if argv[verb - 1] != self.image:
            return refuse("not the pinned cosign image")
        args, flags = argv[verb + 1:], {}
        while args[0].startswith("--"):
            flags[args[0]], args = args[1], args[2:]
        [blob] = args

        def read(path):
            with open(os.path.join(folder, path.removeprefix("/blobs/")), "rb") as f:
                return f.read()
        bundle = json.loads(read(flags["--bundle"]))
        if bundle["sha256"] != sha256(read(blob)):
            return refuse("invalid signature when validating ASN.1 encoded signature")
        for want, exact in ((bundle["identity"], "--certificate-identity"),
                            (bundle["issuer"], "--certificate-oidc-issuer")):
            pattern = exact + "-regexp"
            if exact not in flags and pattern not in flags:
                return refuse(f"{exact} or {pattern} is required")
            if (exact in flags and want != flags[exact]) or (pattern in flags and not re.search(flags[pattern], want)):
                return refuse(f"none of the expected identities matched what was in the certificate, got {want}")
        return subprocess.CompletedProcess(argv, 0, "", "Verified OK\n")


class AdapterArchiveTest(unittest.TestCase):
    """A pinned adapter archive must be ekka-backend's release, signed by its release workflow for exactly the
    pinned version. Each test serves a fake release (network and cosign faked) with one planted mismatch."""
    WHERE, VERSION = "linux.x86_64", "0.1.10"
    ASSET = "ekka-backend-x86_64-unknown-linux-musl.tar.gz"
    RELEASE = "https://github.com/ekka-labs/ekka-backend/releases/download"
    SIGNER = "https://github.com/ekka-labs/ekka-backend/.github/workflows/release.yml@refs/tags/v0.1.10"
    ISSUER = "https://token.actions.githubusercontent.com"
    PROGRAM = b"\x7fELF the adapter"

    def setUp(self):
        self.files = [("ekka-backend", self.PROGRAM), ("LICENSE", b"license"), ("NOTICE", b"notice"),
                      ("THIRD-PARTY-NOTICES.md", b"notices")]
        self.signer, self.issuer = self.SIGNER, self.ISSUER
        self.signed = None      # None: the bundle signs the served archive; else these bytes
        self.sum_lines = None   # None: the release's own lines, built from the archive
        self.doc = verify_pins.load_all()
        self.pin_overrides = {}

    def release(self):
        """The archive and the files this test's release serves; pins them in self.doc, with any override set."""
        archive = tarball(self.files)
        other = sha256(b"the aarch64 archive")
        lines = self.sum_lines if self.sum_lines is not None else [
            f"{sha256(archive)}  {self.ASSET}", f"{other}  ekka-backend-aarch64-unknown-linux-musl.tar.gz"]
        base = f"{self.RELEASE}/v{self.VERSION}"
        bundle = {"identity": self.signer, "issuer": self.issuer, "sha256": sha256(self.signed or archive)}
        served = {f"{base}/{self.ASSET}": archive,
                  f"{base}/{self.ASSET}.cosign.bundle": json.dumps(bundle).encode(),
                  f"{base}/ekka-backend-checksums-sha256.txt": ("\n".join(lines) + "\n").encode()}
        pin = self.doc["linux"]["x86_64"]["ekka_backend"]
        pin.update(version=self.VERSION, archive_sha256=sha256(archive), binary_sha256=sha256(self.PROGRAM))
        pin.update(self.pin_overrides)
        return archive, served

    def check(self):
        """What the checker says about the served release; also records the URLs it asked for."""
        _, served = self.release()
        self.asked, self.cosign = [], FakeCosign(self.doc["ekka_backend"]["cosign_image"])

        def fetch(url):
            self.asked.append(url)
            if url not in served:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return served[url]
        self.assertEqual(verify_pins.adapter_shape_errors(self.doc), [])
        return verify_pins.adapter_archive_error(self.doc, self.WHERE, fetch=fetch, run=self.cosign)

    def test_the_pinned_signed_release_passes(self):
        self.assertIsNone(self.check())
        base = f"{self.RELEASE}/v{self.VERSION}/"
        self.assertEqual(sorted(self.asked), sorted(base + n for n in (
            self.ASSET, self.ASSET + ".cosign.bundle", "ekka-backend-checksums-sha256.txt")))
        [argv] = self.cosign.calls
        self.assertEqual(argv[argv.index("--certificate-identity") + 1], self.SIGNER)
        self.assertEqual(argv[argv.index("--certificate-oidc-issuer") + 1], self.ISSUER)
        self.assertNotIn("--certificate-identity-regexp", argv)

    def test_an_archive_other_than_the_pinned_one_is_refused(self):
        self.pin_overrides = {"archive_sha256": sha256(b"the archive the pin was made from")}
        why = self.check()
        self.assertRegex(why or "",
                         rf"^{re.escape(self.ASSET)} has sha256 [0-9a-f]{{64}}, not the pinned archive_sha256 ")
        self.assertEqual(self.cosign.calls, [], "an archive that is not the pinned one is never handed to cosign")

    def test_a_checksum_line_for_another_file_is_refused(self):
        archive = self.release()[0]
        right, other = sha256(archive), sha256(b"another file")
        planted = {
            "the archive's sha256 listed under another archive's name only": (
                [f"{right}  ekka-backend-aarch64-unknown-linux-musl.tar.gz"], "lists .* 0 times, not once"),
            "this archive's line carries another file's sha256": (
                [f"{other}  {self.ASSET}", f"{right}  ekka-backend-aarch64-unknown-linux-musl.tar.gz"],
                f"lists .* as {other}, not its sha256 {right}"),
            "the archive's sha256 listed under a name that only ends with this one": (
                [f"{right}  old-{self.ASSET}"], "lists .* 0 times, not once"),
            "this archive listed twice": ([f"{right}  {self.ASSET}", f"{other}  {self.ASSET}"], "lists .* 2 times"),
        }
        for what, (lines, refusal) in planted.items():
            with self.subTest(what):
                self.sum_lines = lines
                self.assertRegex(self.check() or "", "^ekka-backend-checksums-sha256.txt " + refusal)

    def test_a_signature_for_another_tag_is_refused(self):
        planted = {
            "the same workflow for another tag": (self.SIGNER.replace("@refs/tags/v0.1.10", "@refs/tags/v0.1.9"), None),
            "a tag that only starts with the version": (self.SIGNER + "1", None),
            "the same workflow on a branch": (self.SIGNER.replace("@refs/tags/v0.1.10", "@refs/heads/main"), None),
            "another workflow of the same repository": (self.SIGNER.replace("release.yml", "ci.yml"), None),
            "the same workflow in another repository": (self.SIGNER.replace("ekka-labs/", "someone-else/"), None),
            "the right identity from another issuer": (self.SIGNER, "https://accounts.google.com"),
        }
        for what, (identity, issuer) in planted.items():
            with self.subTest(what):
                self.signer, self.issuer = identity, issuer or self.ISSUER
                why = self.check() or ""
                self.assertTrue(why.startswith(f"{self.ASSET} is not signed by {self.SIGNER}: "), why)
        with self.subTest("the right identity's signature of another archive"):
            self.signer, self.issuer, self.signed = self.SIGNER, self.ISSUER, b"another archive"
            why = self.check() or ""
            self.assertTrue(why.startswith(f"{self.ASSET} is not signed by {self.SIGNER}: "), why)

    def test_the_signer_is_the_release_workflow_the_pins_declare(self):
        self.doc["ekka_backend"]["release_workflow"] = ".github/workflows/publish.yml"
        declared = self.SIGNER.replace("release.yml", "publish.yml")
        self.assertTrue((self.check() or "").startswith(f"{self.ASSET} is not signed by {declared}: "))
        self.signer = declared
        self.assertIsNone(self.check())

    def test_a_program_other_than_the_pinned_one_is_refused(self):
        self.pin_overrides = {"binary_sha256": sha256(b"the program the pin was made from")}
        why = self.check() or ""
        self.assertRegex(why, rf"^the ekka-backend in {re.escape(self.ASSET)} has sha256 {sha256(self.PROGRAM)}, "
                              "not the pinned binary_sha256 ")
        self.pin_overrides = {}
        for what, files in {
            "a link named ekka-backend": [("LICENSE", self.PROGRAM), ("ekka-backend", "->LICENSE")],
            "the program in a folder": [("bin/ekka-backend", self.PROGRAM)],
            "two files named ekka-backend": [("ekka-backend", self.PROGRAM), ("ekka-backend", self.PROGRAM)],
        }.items():
            with self.subTest(what):
                self.files = files
                self.assertEqual(self.check(), f"{self.ASSET} holds no single regular file named ekka-backend")

    def test_a_malformed_adapter_pin_is_refused(self):
        at = "linux.x86_64.ekka_backend"
        for key, value, error in (
                ("version", "v0.1.10", f"{at}.version is not MAJOR.MINOR.PATCH"),
                ("version", "0.1.*", f"{at}.version is not MAJOR.MINOR.PATCH"),
                ("release", "https://github.com/someone-else/ekka-backend/releases/download",
                 f"{at}.release is not ekka-backend's download URL"),
                ("release_asset", "ekka-backend-aarch64-unknown-linux-musl.tar.gz",
                 f"{at}.release_asset is not ekka-backend's x86_64-unknown-linux-musl archive"),
                ("release_asset", "../ekka-backend-x86_64-unknown-linux-musl.tar.gz",
                 f"{at}.release_asset is not ekka-backend's x86_64-unknown-linux-musl archive"),
                ("binary", "../ekka-backend", f"{at}.binary is not ekka-backend"),
                ("binary_sha256", None, f"{at}.binary_sha256 is not 64 lowercase hex")):
            with self.subTest(key=key, value=value):
                doc = copy.deepcopy(self.doc)
                doc["linux"]["x86_64"]["ekka_backend"].update(
                    version="0.1.10", archive_sha256="a" * 64, binary_sha256="b" * 64)
                doc["linux"]["x86_64"]["ekka_backend"][key] = value
                self.assertIn(error, verify_pins.adapter_shape_errors(doc))
        for key, value, error in (
                ("release_workflow", ".github/workflows/release.yml@refs/heads/main",
                 "ekka_backend.release_workflow is not .github/workflows/<name>.yml"),
                ("release_workflow", ".github/workflows/.*",
                 "ekka_backend.release_workflow is not .github/workflows/<name>.yml"),
                ("cosign_image", "gcr.io/projectsigstore/cosign:v2.6.5",
                 "ekka_backend.cosign_image is not gcr.io/projectsigstore/cosign:v<version>@sha256:<64 hex>")):
            with self.subTest(key=key, value=value):
                doc = copy.deepcopy(self.doc)
                doc["ekka_backend"][key] = value
                self.assertIn(error, verify_pins.adapter_shape_errors(doc))

    def test_the_committed_adapter_pins_are_well_formed(self):
        self.assertEqual(verify_pins.adapter_shape_errors(verify_pins.load_all()), [])


if __name__ == "__main__":
    unittest.main()
