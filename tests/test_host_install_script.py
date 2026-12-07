"""host/install.sh, the placement script a person pipes to a root shell, refuses what it must and cannot half-run.

    curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh

These run the script itself, as written, without root and without the network: every case here must stop before the
script downloads or places anything. What it places, with real downloads and a real signature, is proven on a server
before each release.
"""
import os
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "host" / "install.sh"
README = ROOT / "host" / "README.md"
LINUX = os.path.exists("/usr/bin/grep") and os.path.exists("/usr/bin/wc") and os.path.exists("/usr/bin/id")


def sh(text, *args):
    """The script text piped to sh, as `curl | sh -s -- <args>` does it."""
    return subprocess.run(["/bin/sh", "-s", "--", *args], input=text, capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin"})


class Shape(unittest.TestCase):
    def test_it_is_valid_shell(self):
        r = subprocess.run(["/bin/sh", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_only_top_level_command_is_the_last_line_in_braces(self):
        lines = SCRIPT.read_text().rstrip("\n").split("\n")
        self.assertEqual(lines[-1], '{ main "$@"; }', "a cut just after `main` would run it with its options lost")
        body = "\n".join(lines[:-1])
        # Outside function bodies there is only `set -eu`: nothing else runs before the last line arrives.
        top = [l for l in re.sub(r"(?ms)^[a-z_]+\(\) \{.*?^\}$", "", re.sub(r"(?m)^[a-z_]+\(\) \{.*\}$", "", body)).split("\n")
               if l.strip() and not l.startswith("#")]
        self.assertEqual(top, ["set -eu"], top)

    def test_it_makes_the_readme_blocks_checks_with_the_same_pins(self):
        script, readme = SCRIPT.read_text(), README.read_text()
        block = readme[readme.index("### On a Linux server"):readme.index("## Install and check")]
        for pin in re.findall(r"s=([0-9a-f]{64})", block):
            self.assertIn(pin, script, "the cosign pin in the README block and in the script must be the same")
        self.assertEqual(len(re.findall(r"s=([0-9a-f]{64})", script)), 2)
        for same in ("release-host.yml", "https://token.actions.githubusercontent.com", "/usr/local/libexec/ekka-desk-host",
                     "/usr/local/sbin", "cosign/releases/download/v2.6.5", "has an access control list",
                     "is not a link to this installer"):
            self.assertIn(same, block)
            self.assertIn(same, script)

    def test_nothing_in_it_can_be_redirected_by_the_environment(self):
        script = SCRIPT.read_text()
        self.assertNotRegex(script, r"\$\{[A-Z_]+:-", "no default-from-environment: a root script takes no knobs from its caller")
        self.assertIn("PATH=/usr/bin:/bin", script)
        self.assertNotIn("sudo ", "\n".join(l for l in script.split("\n") if not l.lstrip().startswith(("#", "echo", "[ ", "stop"))),
                         "sudo is only at the outer boundary, never inside the script")


@unittest.skipUnless(LINUX, "the script names Linux's own programs by path")
class Refusals(unittest.TestCase):
    def test_a_download_cut_anywhere_near_the_end_runs_nothing(self):
        text = SCRIPT.read_text()
        for cut in range(2, 120):
            with self.subTest(cut=cut):
                r = sh(text[:-cut], "--version", "0.2.7")
                # Either the shell refuses an unfinished command, or the text ends between two whole definitions and
                # there is nothing to run. Never a line from main: the person sees no "placed" and no "Next:".
                self.assertNotIn("ekka-desk-host:", r.stdout + r.stderr, "no line of main ran")
                self.assertNotIn("Next:", r.stdout)

    def test_a_download_cut_in_the_middle_runs_nothing(self):
        text = SCRIPT.read_text()
        for at in range(200, len(text) - 120, 97):
            with self.subTest(at=at):
                r = sh(text[:at], "--version", "0.2.7")
                self.assertNotIn("placing", r.stdout + r.stderr)
                self.assertNotIn("placed", r.stdout + r.stderr)

    def test_an_option_it_does_not_know_stops_it(self):
        r = sh(SCRIPT.read_text(), "--yolo")
        self.assertEqual(r.returncode, 1)
        self.assertIn("unknown option '--yolo'", r.stderr)

    def test_a_version_that_is_not_one_stops_it_before_anything_else(self):
        for bad in ("", "latest", "0.2", "0.2.7;id", "0.2.7 x", "0.2.7\n0.2.6", "../0.2.7", "v0.2.7", "0.2.7-rc1", "0.2.7-beta.1"):
            with self.subTest(bad=bad):
                r = sh(SCRIPT.read_text(), "--version", bad)
                self.assertEqual(r.returncode, 1, bad)
                self.assertIn("that is not a version", r.stderr)
                self.assertNotIn("placing", r.stdout + r.stderr)

    def test_version_with_nothing_after_it_stops_it(self):
        r = sh(SCRIPT.read_text(), "--version")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--version needs a version", r.stderr)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "run without root")
    def test_without_root_it_stops_and_says_the_command(self):
        for args in ((), ("--version", "0.2.7"), ("--version", "0.2.7-rc.1")):
            r = sh(SCRIPT.read_text(), *args)
            self.assertEqual(r.returncode, 1)
            self.assertIn("run it as root: curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh", r.stderr)
            self.assertNotIn("placing", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
