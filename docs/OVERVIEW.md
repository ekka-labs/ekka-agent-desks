# Documentation

[Back to the README](../README.md)

EKKA desks on your own Linux server, installed with two programs: `ekka-desk-host` for the machine, and `ekka` for
everything else.

## Start here

- [Set up a server](SERVER.md) if you administer the host and the EKKA organization.
- [Use your assigned desk](SERVER.md#9-use-the-desks-as-yourself) if you have a server login and want to run a first job.

The [repository setup template](SET-UP-YOUR-DESK.md) and [repository question template](ASK-YOUR-CODE.md)
are additional examples for workflow authors.

What comes next is listed in [Coming in later releases](SERVER.md#coming-in-later-releases).

## Understand the integration

| Guide | Purpose |
|---|---|
| [How it works](HOW-IT-WORKS.md) | Components, authorization checks, and the execution flow. |
| [Security and data](SECURITY.md) | Users, confinement, keys, permissions, and trust boundaries. |
| [Provider profiles](../providers/README.md) | Which programs may use a key, and where it may be sent. |

## Run and maintain it

| Guide | Purpose |
|---|---|
| [Commands](COMMANDS.md) | `ekka-desk-host`, sign-in, desk and record commands. |
| [Operations](OPERATIONS.md) | What runs, where things are, upgrades, and troubleshooting. |

## Where data goes

Your code, keys and answers stay on your server. The agent shares code context with the model provider you choose,
and EKKA handles the instructions that start each workflow and its signed record. For the full picture, see
[security and data](SECURITY.md).

## Source and licenses

| Component | Source | License |
|---|---|---|
| This repository, including `ekka-desk-host` | Installation, desk image recipe, policy and provider profiles | [Apache-2.0](../LICENSE) |
| EKKA Enclave (`ekka`) | EKKA's signed release; checked byte for byte by `ekka-desk-host`, then run as a native systemd service | EKKA terms |
| EKKA backend adapter | EKKA's release, checked by sha256, run as a native systemd service | EKKA terms |
| NVIDIA OpenShell gateway | NVIDIA's v0.1.9 release program, checked by sha256, run as a native systemd service | [Apache-2.0 and notices](https://github.com/NVIDIA/OpenShell/blob/v0.1.9/THIRD-PARTY-NOTICES) |
| Desk image | [This repository's recipe](https://github.com/ekka-labs/ekka-agent-desks/tree/main/desk/image), published and signed by its release workflow: Node, git and Claude Code | Per component |

NVIDIA's provider files retain their attribution and license. See [third-party notices](../THIRD-PARTY-NOTICES.md).

## Help and feedback

Start with [troubleshooting](OPERATIONS.md#when-something-fails). When reporting a problem, include the command,
expected result, actual result, and run ID. Remove API keys, passwords, and tokens from shared output.

---

NVIDIA and OpenShell are trademarks of NVIDIA Corporation in the U.S. and other countries. Claude and Claude Code are
trademarks of Anthropic, PBC. EKKA is not affiliated with, sponsored or endorsed by NVIDIA or Anthropic.
