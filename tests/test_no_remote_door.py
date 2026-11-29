"""This setup has no remote door: nothing serves a run's answer, receipt or conversation to a laptop.

Answers, receipts and conversations are read on the server with the `ekka` command. The Enclave reports no
download address, and the gateway listens on 127.0.0.1 only (ekka-desk-host writes its configuration from
deploy/gateway/gateway.toml.template and refuses any other address). The docs teach the server-side commands.
"""
import os
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class TheDocs(unittest.TestCase):
    def test_the_docs_teach_the_server_side_commands_not_a_laptop_fetch(self):
        for doc in ("docs/COMMANDS.md", "docs/OPERATIONS.md", "docs/SERVER.md", "docs/ASK-YOUR-CODE.md", "README.md"):
            text = read(*doc.split("/"))
            self.assertNotRegex(text, r"`ekka run fetch <run[^`]*`\s+downloads", doc)
        self.assertIn("ekka run show --output <run-id>", read("docs", "COMMANDS.md"))
        self.assertIn("No remote door", read("docs", "OPERATIONS.md"))


class TheGatewayTemplate(unittest.TestCase):
    def test_the_gateway_health_listener_is_untouched(self):
        self.assertIn('health_bind_address = "0.0.0.0:8081"', read("deploy", "gateway", "gateway.toml.template"))



if __name__ == "__main__":
    unittest.main()
