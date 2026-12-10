<p><a href="https://ekka.ai"><img src="docs/assets/ekka-wordmark.png" alt="EKKA" width="180"></a></p>

# EKKA Agent Desks

**Run coding agents on your own Linux server, with EKKA permissions and signed execution records.**

This repository holds `ekka-desk-host`, the program that installs EKKA desks on a server, and the desk base image
every desk starts from. Desks run on [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell).

## Start here

- **I have a desk.** SSH into the server, sign in with your EKKA account, and check the outcome of your first job.
  With EKKA 0.6.37 or later, you can also read the answer with `ekka run show --output <run-id>`.
  [Use your desk](docs/SERVER.md#9-use-the-desks-as-yourself)
- **I am setting up a server.** Install the host, create one desk, and give a teammate access.
  [Set up a server for your team](docs/SERVER.md)
- **I need the architecture or security details.** [How it works](docs/HOW-IT-WORKS.md) · [Security](docs/SECURITY.md)

## What each part does

| Part | Responsibility |
|---|---|
| **NVIDIA OpenShell** | Isolates the agent's workspace, enforces its network policy, and supplies keys to allowed requests. |
| **EKKA** | Checks permission for each workflow step and desk change, runs approved work through its Enclave on your server, and signs the record. |
| **This repository** | `ekka-desk-host`, the desk base image, the desk policy, and the provider profiles. |

A **desk** is the agent's isolated workspace. A **workflow** is the work it runs (in commands and files it is
called a `plan`). A **grant** gives an agent permission to use a resource.

## Scope and data handling

Your code, keys and answers stay on your server. The agent shares code context with the model provider you choose,
and EKKA handles the instructions that start each workflow and its signed record. Ask about the work in plain words:
the code and its keys are already where the agent needs them. For the full picture, read [security and data handling](docs/SECURITY.md).

## Documentation

| Guide | What you will learn |
|---|---|
| [Install a server](docs/SERVER.md) | Prepare the machine, install, check it, and use desks as yourself. |
| [Set up repositories](docs/SET-UP-YOUR-DESK.md) | What the example setup workflow does on a desk. |
| [Ask your code](docs/ASK-YOUR-CODE.md) | What the example ask workflow does, and what it keeps. |
| [How it works](docs/HOW-IT-WORKS.md) | The components, the checks, and how a job runs. |
| [Command reference](docs/COMMANDS.md) | `ekka-desk-host` and `ekka` desk commands. |
| [Operations](docs/OPERATIONS.md) | What runs, where things are, upgrades, and troubleshooting. |
| [Documentation index](docs/OVERVIEW.md) | Component sources and licenses. |

## The desk base image

`desk/image/` builds the container image every desk starts from. It holds the agent's toolchain and nothing else.

What is in it:

| Part | What it is for |
|---|---|
| `node:24-trixie-slim`, pinned by digest | the base: Debian trixie with Node.js 24, without the Debian build tools; Yarn moved to `/usr/local/lib/yarn`, which a desk can read |
| `git`, `gh`, `curl`, `jq`, `less`, `procps`, `ca-certificates` | the tools the agent uses on your code |
| `iproute2`, `nftables` | optional; NVIDIA's reference image lists them for bypass detection |
| Claude Code, the native binary, at `/usr/local/bin/claude` | the agent; a pinned version, checked against its SHA-256 for each architecture |
| `/usr/local/bin/ekka-git-credential` | Git's credential helper for the desk's GitHub and Bitbucket connections |
| `/etc/claude-code/managed-settings.json` | the agent's model and a short list of allowed and refused commands |
| `/sandbox/ekka-workspace`, `/sandbox/.ekka-inputs` | the folders the desk works in, owned by the non-root `node` user |

What is not in it, on purpose: no firewall, no `sudo`, no setuid or setgid program (the build fails if one is left),
no compiler, `make`, Python or SSH client, no EKKA command line, no credentials and no project code. A project that
needs a compiler adds it in its own image. Project code lives in a volume mounted at `/sandbox/ekka-workspace`.

The image alone holds no OpenShell policy and no provider configuration. `ekka-desk-host` supplies both
(`desk/policy.json`, `providers/`). They are what enforce network access and keep keys in the gateway. With a GitHub
provider, the desk sees only a placeholder token, and the gateway swaps in the real key on the way out. Run with plain
Docker, the image has none of those protections, and the Git helper passes on whatever `GITHUB_TOKEN` holds.

Why the native Claude Code binary and not the npm package: OpenShell allows a network connection per program, by the
real path of the executable that opens it. The npm package runs as `node`, so allowing it to reach Anthropic would
allow every Node.js process to. The native binary connects as `/usr/local/bin/claude` and can be allowed on its own.

A server never builds the image. Each release of this repository publishes it, built and signed in CI, and
`ekka-desk-host` pulls it by the digest pinned in `deploy/pins.json`: see
[the published desk image](docs/OPERATIONS.md#the-published-desk-image).

## Development

`ekka-desk-host` is Rust, in `host/`:

```sh
cd host && cargo test
```

The repository's own checks use Python's standard library. They run in CI and on a developer's machine, never on a
server:

```sh
python3 -m unittest discover -s tests
```

These checks validate this repository's configuration. They do not replace a test on a real server.

## License and help

This repository is licensed under [Apache-2.0](LICENSE). Included third-party files retain their
[notices](THIRD-PARTY-NOTICES.md). EKKA services and release binaries have separate terms.

For installation problems, start with [troubleshooting](docs/OPERATIONS.md#when-something-fails). Include the
command, expected result, actual result, and run ID. Remove credentials before sharing output.

[EKKA](https://ekka.ai) · [EKKA documentation](https://docs.ekka.ai)
