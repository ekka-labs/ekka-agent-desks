<p><a href="https://ekka.ai"><img src="docs/assets/ekka-wordmark.png" alt="EKKA" width="180"></a></p>

# EKKA Agent Desks

**Run coding agents on your own Linux server, with EKKA permissions and signed execution records.**

This repository holds `ekka-desk-host`, the program that installs EKKA desks on a server, and the desk base image
every desk starts from. Desks run on [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell).

[Install a server](docs/SERVER.md) · [How it works](docs/HOW-IT-WORKS.md) · [Security](docs/SECURITY.md)

## Two programs

| Program | Who runs it | What it does |
|---|---|---|
| `ekka` | every person, as themselves; and the server's Enclave | every EKKA command |
| `ekka-desk-host` | the server's administrator, with `sudo` | installs, checks, upgrades and removes what runs on the server |

That is the whole installation. Nothing on your server runs a shell script, Python or Compose from this repository.

## What each part does

| Part | Responsibility |
|---|---|
| **NVIDIA OpenShell** | Isolates the agent's workspace, enforces its network policy, and supplies keys to allowed requests. |
| **EKKA** | Checks permission for each plan step and desk change, runs approved work through its Enclave on your server, and signs the record. |
| **This repository** | `ekka-desk-host`, the desk base image, the desk policy, and the provider profiles. |

A **desk** is the agent's isolated workspace. A **plan** is the work it runs. A **grant** gives an agent permission
to use a resource.

## Get started

You need:

- An Ubuntu 24.04 server, x86_64 or aarch64, with Docker Engine, SSH and sudo. Start with 8 GB of memory and 50 GB
  of disk.
- An EKKA organization you own or administer.

Then, on the server:

1. Place `ekka-desk-host` with the one root command in [host/README.md](host/README.md#place-it-once). It checks the
   release's sha256 and signature first.
2. Install `ekka` from EKKA's signed release.
3. Install everything with one command, and sign in once when it asks:

   ```sh
   sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host install --env prod --org <organization id>
   ```

4. Check it, and use the desks as yourself:

   ```sh
   /usr/local/libexec/ekka-desk-host/ekka-desk-host status
   ekka login
   ekka desk backend set /etc/ekka-desk-host/backend.json
   ekka desk login
   ekka desk list
   ```

The **[server guide](docs/SERVER.md)** explains each step, and what is
[not in this release](docs/SERVER.md#not-in-this-release).

## Scope and data handling

Repository copies live on your server. The model provider receives the code context the agent sends. EKKA receives
plan inputs and execution records, never your code or your keys. Read [security and data handling](docs/SECURITY.md)
before using private code.

## Documentation

| Guide | What you will learn |
|---|---|
| [Install a server](docs/SERVER.md) | Prepare the machine, install, check it, and use desks as yourself. |
| [Set up repositories](docs/SET-UP-YOUR-DESK.md) | What the example setup plan does on a desk. |
| [Ask your code](docs/ASK-YOUR-CODE.md) | What the example ask plan does, and what it keeps. |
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
