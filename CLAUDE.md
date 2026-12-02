# Working in this repository

## The rule

A server runs two programs: `ekka` (EKKA's) and `ekka-desk-host` (this repository's, in `host/`). Nothing in this
repository runs Python, a shell script or a Compose file on a customer's machine. Do not add one. The one shell
script that ships, `desk/setup/desk-setup.sh`, runs inside a desk as the example setup plan's command, never on the
host.

## Build and test

- `ekka-desk-host`: `cd host && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked`
- The repository's checks: `python3 -m unittest discover -s tests` (Python's standard library, plus git and jq).
  Python here is for CI and a developer's machine only.

Several tests read the desk image's recipe in `desk/image/`, the policy in `desk/policy.json` and the provider
profiles in `providers/`.

## Gates that stay in CI, and why

- `host` on macOS and `host-linux` on x86_64 and aarch64: formatting, lints and tests, and on Linux the static musl
  release build that `release-host.yml` ships.
- `host-deny`: licenses, sources and advisories for `host/Cargo.lock`.
- `pins`: `python3 tools/verify_pins.py --online --images` reads NVIDIA's releases and the pinned images over the
  network, checks each pinned backend adapter archive is ekka-backend's signed release for exactly its version,
  and each pinned desk image is checked as a signed kit release with cosign.
- `public-check`: this repository is public. Commit messages and PR text carry no private links, no session links and
  no co-author trailers.

`ekka-desk-host install` is the installer, not a check. It needs root and a server.
