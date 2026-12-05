"""Release candidates for ekka-desk-host: tools/release_tag.py, and the release workflow's real publish step.

A tag host-vX.Y.Z-rc.N is a candidate: built, signed and verified like a release, published as a GitHub
pre-release that is never Latest. A final tag behaves exactly as before. The publish step itself is run here, with
a stand-in `gh` that records what it was asked, so what a tag would publish is shown, not described.
"""
import importlib.util
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("release_tag", ROOT / "tools" / "release_tag.py")
release_tag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_tag)
WORKFLOW = (ROOT / ".github" / "workflows" / "release-host.yml").read_text().splitlines()


def step(job, name):
    """The named step's `run: |` script, read from the workflow text by indentation (no YAML library in CI)."""
    start = WORKFLOW.index(f"  {job}:")
    rest = WORKFLOW[start + 1:]
    end = next((i for i, l in enumerate(rest) if l.startswith("  ") and not l.startswith("   ") and l.strip()), len(rest))
    lines = rest[:end]
    at = [i for i, l in enumerate(lines) if l.strip() == f"- name: {name}"]
    assert len(at) == 1, f"{job}: no single step named {name!r}"
    i = at[0] + 1
    while lines[i].strip() != "run: |":
        assert not lines[i].lstrip().startswith("- "), f"{name}: no run block"
        i += 1
    indent = len(lines[i]) - len(lines[i].lstrip()) + 2
    body = []
    for l in lines[i + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) < indent:
            break
        body.append(l[indent:])
    return {"run": "\n".join(body) + "\n"}


class ReleaseTag(unittest.TestCase):
    def test_a_final_tag_on_its_version_is_final(self):
        self.assertEqual(release_tag.kind("host-v0.2.5", "0.2.5"), "final")

    def test_a_candidate_tag_on_its_exact_version_is_rc(self):
        self.assertEqual(release_tag.kind("host-v0.2.5-rc.1", "0.2.5-rc.1"), "rc")

    def test_every_tag_that_could_leak_a_candidate_or_lie_is_refused(self):
        for tag, cargo in [
            ("host-v0.2.5-rc.1", "0.2.5"),      # a candidate tag on a final version
            ("host-v0.2.5", "0.2.5-rc.1"),      # a final tag on a candidate version
            ("host-v0.2.5-rc.1", "0.2.5-rc.2"),  # another candidate number
            ("host-v0.2.5-rc1", "0.2.5-rc1"),    # not exactly -rc.N
            ("host-v0.2.5-rc.1-x", "0.2.5-rc.1-x"),
            ("host-v0.2.5-beta.1", "0.2.5-beta.1"),
            ("v0.2.5", "0.2.5"),                 # not a host tag
            ("host-v0.2", "0.2"),
            ("host-v0.2.6", "0.2.5"),            # disagrees with host/Cargo.toml
            ("host-v1.2.3-rc.\u0661", "1.2.3-rc.\u0661"),  # a non-ASCII digit
        ]:
            with self.subTest(tag=tag):
                with self.assertRaises(ValueError):
                    release_tag.kind(tag, cargo)

    def test_the_command_writes_the_kind_for_the_workflow_and_exits_1_on_a_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "out"
            ok = subprocess.run(["python3", str(ROOT / "tools" / "release_tag.py"), "host-v1.0.0-rc.3", "1.0.0-rc.3"],
                                env={**os.environ, "GITHUB_OUTPUT": str(out)}, capture_output=True, text=True)
            self.assertEqual((ok.returncode, ok.stdout.strip(), out.read_text()), (0, "rc", "kind=rc\n"))
            bad = subprocess.run(["python3", str(ROOT / "tools" / "release_tag.py"), "host-v1.0.0-rc.3", "1.0.0"],
                                 capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)


class Workflow(unittest.TestCase):
    def test_both_jobs_classify_the_tag_with_the_tool(self):
        self.assertIn("python3 tools/release_tag.py", step("build", "The tag is the version host/Cargo.toml declares")["run"])
        self.assertIn("python3 tools/release_tag.py",
                      step("publish", "Final release or release candidate (the same check the build ran)")["run"])

    def published(self, kind):
        """Run the workflow's own publish step with a stand-in gh; return the arguments gh received."""
        run = step("publish", "Publish the release")["run"]
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "bin").mkdir()
            gh = d / "bin" / "gh"
            gh.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$GH_ARGS"\n')
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            (d / "out").mkdir()
            (d / "out" / "ekka-desk-host-0.2.5-x.tar.gz").write_text("x")
            env = {"PATH": f"{d / 'bin'}:/usr/bin:/bin", "GH_ARGS": str(d / "args"), "GH_TOKEN": "t",
                   "TAG": "host-v0.2.5-rc.1" if kind == "rc" else "host-v0.2.5", "KIND": kind,
                   "GITHUB_REPOSITORY": "owner/repo"}
            r = subprocess.run(["bash", "-c", run], cwd=d / "out", env=env, capture_output=True, text=True)
            args = (d / "args").read_text().splitlines() if (d / "args").exists() else None
            return r.returncode, args

    def test_a_candidate_is_published_as_a_prerelease_never_latest(self):
        code, args = self.published("rc")
        self.assertEqual(code, 0)
        self.assertIn("--prerelease", args)
        self.assertIn("--latest=false", args)

    def test_a_final_release_is_published_exactly_as_before(self):
        code, args = self.published("final")
        self.assertEqual(code, 0)
        self.assertEqual(args[:6], ["release", "create", "host-v0.2.5", "--repo", "owner/repo", "--verify-tag"])
        self.assertIn("ekka-desk-host-0.2.5-x.tar.gz", args)                     # the release's files, as before
        self.assertNotIn("--prerelease", args)
        self.assertFalse([a for a in args if a.startswith("--latest")])

    def test_an_unknown_kind_publishes_nothing(self):
        code, args = self.published("beta")
        self.assertNotEqual(code, 0)
        self.assertIsNone(args)


if __name__ == "__main__":
    unittest.main()
