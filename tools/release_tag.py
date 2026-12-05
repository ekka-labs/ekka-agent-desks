"""The kind of ekka-desk-host release a tag makes: python3 tools/release_tag.py <tag> <host/Cargo.toml version>.

Prints `final` or `rc` and exits 0, or names the refusal and exits 1. When GITHUB_OUTPUT is set, it also writes
`kind=<final|rc>` there for the workflow's later steps.

- host-vX.Y.Z on a host/Cargo.toml of X.Y.Z is a final release: published as before, and GitHub marks it Latest.
- host-vX.Y.Z-rc.N on a host/Cargo.toml of exactly X.Y.Z-rc.N is a release candidate: built, signed and verified
  exactly like a release, published as a pre-release that is never marked Latest.
- Anything else is refused, including an rc-shaped tag that is not exact and a tag that disagrees with
  host/Cargo.toml, so a candidate can never be published as a final release by accident.
"""
import os
import re
import sys

FINAL = re.compile(r"host-v([0-9]+\.[0-9]+\.[0-9]+)")   # ASCII digits only, like the Rust rule
RC = re.compile(r"host-v([0-9]+\.[0-9]+\.[0-9]+-rc\.[0-9]+)")


def kind(tag, cargo_version):
    """`final` or `rc`; raises ValueError naming why the tag is refused."""
    for name, pattern in (("final", FINAL), ("rc", RC)):
        m = pattern.fullmatch(tag)
        if m:
            if m.group(1) != cargo_version:
                raise ValueError(f"tag {tag} but host/Cargo.toml says {cargo_version}")
            return name
    raise ValueError(f"tag {tag} is not host-vX.Y.Z or host-vX.Y.Z-rc.N")


def main(argv):
    if len(argv) != 3:
        print("usage: release_tag.py <tag> <host/Cargo.toml version>", file=sys.stderr)
        return 2
    try:
        k = kind(argv[1], argv[2])
    except ValueError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    print(k)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"kind={k}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
