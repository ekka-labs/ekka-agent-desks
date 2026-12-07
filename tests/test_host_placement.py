"""The Linux placement block in host/README.md links ekka-desk-host's short name on sudo's path, safely.

The block's own short-name lines are run here, as written, with its two folders pointed at temporary ones: it makes
the link where nothing is, keeps its own link, and stops on anything else at that name, leaving it as it was. The
folder it links in is checked like the others the block checks.
"""
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

README = pathlib.Path(__file__).resolve().parent.parent / "host" / "README.md"


def linux_block():
    text = README.read_text()
    start = text.index("### On a Linux server")
    return text[start:text.index("## Install and check", start)]


def short_name_lines():
    block = linux_block()
    return block[block.index("# short name:"):block.index("# end short name")]


@unittest.skipUnless(os.path.exists("/usr/bin/ln") and os.path.exists("/usr/bin/readlink"),
                     "the block names Linux's /usr/bin/ln and /usr/bin/readlink")
class ShortNameLink(unittest.TestCase):
    def run_lines(self, sbin, libexec):
        env = {"PATH": "/usr/bin:/bin", "S": str(sbin), "L": str(libexec)}
        return subprocess.run(["/bin/sh", "-euc", short_name_lines()], env=env, capture_output=True, text=True)

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.sbin, self.libexec = self.tmp / "sbin", self.tmp / "libexec"
        self.sbin.mkdir()
        self.libexec.mkdir()
        self.link = self.sbin / "ekka-desk-host"
        self.program = str(self.libexec / "ekka-desk-host")

    def test_it_links_where_nothing_is_and_keeps_its_own_link(self):
        for _ in range(2):
            r = self.run_lines(self.sbin, self.libexec)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(self.link.is_symlink())
            self.assertEqual(os.readlink(self.link), self.program)

    def test_anything_else_at_that_name_stops_it_and_is_left_as_it_was(self):
        cases = [("a link elsewhere", lambda: os.symlink("/usr/bin/true", self.link)),
                 ("a file", lambda: self.link.write_text("mine")),
                 ("a dangling link", lambda: os.symlink(str(self.tmp / "gone"), self.link))]
        for what, make in cases:
            with self.subTest(what):
                make()
                before = os.readlink(self.link) if self.link.is_symlink() else self.link.read_text()
                r = self.run_lines(self.sbin, self.libexec)
                self.assertEqual(r.returncode, 1, what)
                self.assertIn("is not a link to this installer", r.stderr)
                after = os.readlink(self.link) if self.link.is_symlink() else self.link.read_text()
                self.assertEqual(after, before, what)
                self.link.unlink()


class WholeBlock(unittest.TestCase):
    def test_the_whole_fenced_command_is_valid_shell_and_its_quoted_script_too(self):
        block = linux_block()
        # The section opens with the one-line placement; the block to place by hand is the fenced command that
        # carries its own script.
        fenced = [part.split("\n```", 1)[0] for part in block.split("```sh\n")[1:]]
        command = next(c for c in fenced if "-euc '" in c)
        self.assertIn("curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh", fenced[0])
        r = subprocess.run(["/bin/sh", "-n", "-c", command], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        script = command.split("-euc '", 1)[1]
        self.assertTrue(script.endswith("'"))
        self.assertNotIn("'", script[:-1], "a quote inside the script ends the sh -euc argument early")
        r = subprocess.run(["/bin/sh", "-n", "-c", script[:-1]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class FolderChecks(unittest.TestCase):
    def test_the_link_folder_is_checked_like_the_program_folder(self):
        block = linux_block()
        self.assertIn("S=/usr/local/sbin", block)
        loop = re.search(r'for p in ([^;]*); do', block).group(1).split()
        self.assertIn('"$S"', loop, "the folder the link goes in is checked: root's, no group or other write, no ACL")
        self.assertIn('"$L"', loop)
        self.assertLess(block.index("for p in"), block.index("# short name:"), "checked before the link is made")


if __name__ == "__main__":
    unittest.main()
