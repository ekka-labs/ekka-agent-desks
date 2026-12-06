"""The starter desks repository in examples/desks-repo stays a working example.

Its desk file is read here with Python's TOML reader and held to the rules a create holds a desk file to that can be
checked from the file alone: every rule file it names is in the folder, each provider is named after its profile,
each kind attaches only providers the file defines, and each repository's provider is attached to its kind. The rule
files themselves are checked by the desks server's own reader, in host/src/profiles.rs. Offline; standard library only.
"""

import os
import re
import tomllib
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.join(ROOT, "examples", "desks-repo")
SHIPPED = {"claude-code", "codex", "github", "bitbucket", "npm-registries"}
NAME = re.compile(r"^[a-z][a-z0-9-]{0,40}$")


class ExampleDesksRepo(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(REPO, "team.toml"), "rb") as h:
            self.file = tomllib.load(h)

    def test_the_desk_file_is_the_format_a_create_reads(self):
        f = self.file
        self.assertEqual(f["schema"], "ekka.desk/v2")
        self.assertRegex(f["project"], NAME)
        self.assertEqual(f["policy"], {"base": "ekka:baseline", "read": [], "write": []})
        self.assertEqual(f["grant"]["scope"], "this-desk")
        self.assertIn("desks", f["grant"]["job_agents"])
        self.assertTrue(f["desks"], "the example makes no desk")

    def test_each_provider_is_named_after_a_profile_that_is_there(self):
        used = set()
        for name, p in self.file["providers"].items():
            profile = p["profile"]
            if profile.startswith("ekka:"):
                self.assertIn(profile[5:], SHIPPED, name)
                self.assertEqual(profile[5:], name, "a provider is named after its profile")
                continue
            m = re.fullmatch(r"repo:rules/([a-z0-9][a-z0-9._-]{0,62})\.yaml", profile)
            self.assertTrue(m, f"{name}: {profile}")
            self.assertEqual(m.group(1), name, "a provider is named after its rule file")
            self.assertNotIn(name, SHIPPED)
            self.assertTrue(os.path.isfile(os.path.join(REPO, "rules", f"{name}.yaml")), profile)
            used.add(f"{name}.yaml")
            for reference in p["credentials"].values():
                self.assertRegex(reference, r"^vault:services/[a-z0-9-]+$")
        self.assertTrue(used, "the example uses no rule of its own")

    def test_each_kind_uses_only_what_the_file_defines(self):
        providers = self.file["providers"]
        for kind, d in self.file["desks"].items():
            self.assertRegex(kind, NAME)
            self.assertTrue(d["users"] and d["creators"], kind)
            for p in d["providers"]:
                self.assertIn(p, providers, kind)
            for r in d.get("repos", []):
                self.assertIn(r["provider"], d["providers"], f"{kind}: {r['name']}")
                self.assertRegex(r["url"], r"^https://[^@/]+/", f"{kind}: a credential-free HTTPS address")

    def test_the_developer_may_push_and_the_review_desk_only_reads(self):
        desks = self.file["desks"]
        self.assertIn("github-push", desks["developer"]["providers"])
        self.assertNotIn("github", desks["developer"]["providers"], "one Git connection per host in a kind")
        self.assertIn("github", desks["review"]["providers"])
        self.assertFalse([p for p in desks["review"]["providers"] if p.endswith("-push")])

    def test_the_starter_says_how_a_desk_opens_a_pull_request(self):
        with open(os.path.join(REPO, "README.md")) as h:
            readme = h.read()
        self.assertIn("gh api repos/<owner>/<repo>/pulls", readme)
        self.assertIn("not with `gh pr create`", readme)
        for kind, d in self.file["desks"].items():
            self.assertIn("npm-registries", d["providers"], f"{kind}: a Node project needs the npm registry")
        self.assertEqual(self.file["providers"]["npm-registries"]["credentials"], {}, "it takes no key")

    def test_no_file_holds_an_address_outside_the_example_domains(self):
        for folder, _, files in os.walk(REPO):
            for name in files:
                with open(os.path.join(folder, name)) as h:
                    for mail in re.findall(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[a-z]{2,})", h.read()):
                        self.assertRegex(mail, r"(^|\.)example\.(com|net|org)$", name)


if __name__ == "__main__":
    unittest.main()
