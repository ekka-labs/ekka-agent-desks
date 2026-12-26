# Security and data

[Back to the start](../README.md)

EKKA governs the work; NVIDIA OpenShell enforces each desk's execution policy. The server's administrator operates
the machine. This page describes a server installed with `ekka-desk-host`.

## Permissions and desk changes

- **Job permission:** EKKA checks each workflow step against the executing agent's grant before it runs.
- **Administration:** a desk change runs as a governed workflow through the Enclave and the backend adapter. EKKA signs the
  authorization for the request; the adapter checks it against its limits, including the allowed image, policy and
  provider digests. Only an organization owner or administrator may run the desk write workflow.
- **Separate identities:** the Enclave's job identity runs approved work. The adapter uses its own key for authorized
  desk changes. A person signs in to the gateway with an EKKA desk pass, issued by EKKA for this server's gateway.
  There is no password store and no sign-in service on the server.
- **The administrator's sign-in is not kept.** Install signs the administrator in once, in the Enclave's home, to
  enroll it and set it up. At the end it signs the administrator out of that home, so the Enclave keeps only its own
  identity.
- **Requester evidence:** receipts verify the identity in EKKA's signed dispatch.
- **Desk identity:** jobs resolve the pinned desk and check it before commands. OpenShell runs a command on a desk by
  its name, so a replacement between that check and the command remains a race.
- **Several jobs on one desk:** a desk can run more than one job at a time (`ekka desk create --max-sessions N`; the default is one). Each job runs inside its own `ekka-session` wall, built on Linux Landlock: it cannot list or read another job's folder or the desk's `.ekka` records, and it cannot read another job's environment, working folder or open files. One thing stays visible: the command lines of the desk's other processes, under `/proc`. NVIDIA OpenShell runs every job on a desk in one sandbox with one shared process list, Landlock cannot hide a process's command line, and narrowing `/proc` further stops Claude Code and Node from starting. EKKA never puts a job's data on a command line, and the desk image's Claude Code settings refuse reads of `/proc`. A program an agent starts can still put data on its own command line, so run work that must stay apart on separate desks, or on a desk that runs one job at a time.

Root and people with sudo on the server remain trusted administrators. Prepare the machine as in
[the server guide](SERVER.md#2-prepare-the-server).

## Credentials and network access

The gateway stores connected keys outside the desk. For the shipped Anthropic profile, Claude Code sees a placeholder;
the gateway supplies the key to its authorized request to `api.anthropic.com`. Provider profiles name the destinations
and programs that may use each key. The [desk create step](SERVER.md#8-make-the-desks) can store a missing key. From EKKA 0.6.37, an organization owner or administrator replaces a saved key from their own login on the server with `ekka desk key set services/<service>` (see [Replacing a saved key](SERVER.md#8-make-the-desks)); EKKA 0.6.36 and earlier cannot.

Public GitHub repositories need no token. The shipped policy lets `git` clone and fetch over HTTPS and blocks Git push.
The GitHub rule permits repository reads across GitHub; it is not a repository-specific allowlist.

Read the profiles in [Provider profiles](../providers/README.md), and the policy behavior in
[How it works](HOW-IT-WORKS.md#what-a-desk-can-reach).

## Files and retained state

Desk programs run as a normal user. The shipped policy keeps system folders read-only and allows writes to the
workspace, `/tmp` and `/dev/shm`. `/dev/shm` is a memory-backed folder that PostgreSQL and Chromium use by default.

The example ask prompt tells the agent to refresh the repository copies before answering. This is a prompt
instruction, not a whole-desk wipe. Agent home state and files outside those copies can persist. Choose which agents
and workloads share a desk accordingly. [Answer storage and refresh](ASK-YOUR-CODE.md#what-was-kept-and-where)
describes what remains.

## Where data goes

| Data | Where it is handled |
|---|---|
| Repository files | Your server; relevant code context goes to your selected model provider for inference |
| Connected API keys | The OpenShell gateway on your server; supplied to authorized provider requests |
| Question and other run inputs | EKKA, as part of the workflow |
| Answer file | The desk, and the Enclave's local run store on your server |
| Run evidence | Signed instructions, requester identity, outcome and output digests in the run's records |
| Optional requester name/email snapshot | Retained in local receipts and exports; it grants no authority |

`ekka receipts verify` checks the signed record chain. The answer shown by `run show` is the Enclave's local copy; its
display does not independently compare its bytes with the signed output digest.

## The server

Three systemd services, each one program as its own user ([Operations](OPERATIONS.md#what-runs)):

- **`ekka-enclave` and `ekka-backend` run as `ekka`**, which is in no Docker or sudo group. The Enclave's home and
  vault are in `/var/lib/ekka-desk-host/enclave`, readable by root and the `ekka` user only.
- **`ekka-gateway` runs as `ekka-gateway`**, the only member of the `docker` group, because OpenShell's Docker driver
  starts and stops desks. Anyone who can use the Docker socket is root-equivalent on the machine, so treat this user as
  root.
- **Each unit is confined by systemd:** no new privileges, an empty capability set, a read-only system, a private
  `/tmp`, no access to home folders, no setuid, and writes only to the folders it names.
- **The gateway reaches the Enclave's interceptor** through one folder, `/var/lib/ekka-desk-host/interceptor`, owned by
  `ekka` and shared with the group `ekka-gateway` only. If the Enclave is not running, the gateway's checked actions
  are refused.
- **Nothing EKKA runs listens on a public address.** The gateway listens on `127.0.0.1:8080`, with TLS from the
  installation's own certificate authority, made for `127.0.0.1` only.
- **The step hook is off unless install is told `--step-hook on`.** Then the Enclave also listens on `127.0.0.1:8082`,
  TLS only, with its own certificate and key. The key is readable by the `ekka` user only, and neither the Enclave nor a
  desk ever holds the key of the installation's certificate authority. The hook answers only callers with a pass signed
  by this gateway. It reads the address of a request and which program sent it, never its body.
- **A server is production class.** EKKA sends production work only to production Enclaves.

## Supply chain

- `ekka-desk-host` is placed by one root command that checks the release's sha256 and its keyless signature by this
  repository's release workflow, for exactly that tag ([the command](../host/README.md#place-it-once)).
- The `ekka` program is checked byte for byte against EKKA's signed release for the version it reports.
- NVIDIA's OpenShell gateway and EKKA's backend adapter are installed from their releases, each archive and program
  checked against its sha256 in [`deploy/pins.json`](../deploy/pins.json).
- The desk image is pulled by digest. Its signature by this repository's release workflow is checked in CI when the
  pin is made, and Docker must report the pinned image id.
- No program on the server is built there.

These controls and signed records support your security and audit processes. Compliance depends on your
organization's configuration, operations and obligations.

## A developer's Mac

`ekka-desk-host` can also install a desk host on one developer's Apple Silicon Mac. There the Enclave, NVIDIA's gateway
and EKKA's backend adapter all run as that developer's own user, started at login, and the desks run in Docker Desktop's
Linux VM. The trust boundary is different from a server's, and this is what it is:

- **Root's part is small and checked.** The host tool asks for the password only when run from its root-owned copy at
  `/usr/local/libexec/ekka-desk-host/ekka-desk-host`, placed by one root command that checks the release's sha256
  and its signature by this repository's release workflow inside a folder only root can write
  ([the command](../host/README.md#place-it-once)). The `ekka` program the Enclave runs is checked byte for byte
  against EKKA's signed release for the version it reports. Root writes the programs, the gateway configuration, the
  installation's certificate authority and the desk records; nothing running as the developer can replace them, and an
  access control list that would let it is refused. The gateway trusts sign-in only from EKKA for the bound organization,
  a desk's CPU and memory never exceed fixed maxima and go up only when asked by name, and the gateway runs only with a
  registration made for this installation.
- **The developer's own user is one boundary.** The Enclave's sockets admit only that user, so another account on the Mac
  cannot reach them. Code already running as that developer can: it can stop the Enclave and answer the gateway in its
  place, and so approve desk changes on that Mac. Nothing on the Mac can prevent that, because the operating system cannot
  tell one of the developer's programs from another.
- **So a developer's Mac is a development machine.** It holds development identities and development keys only. What it
  could reach, if code running as that developer turned against it, is that developer's own development desks. Production
  work, production credentials and production Enclaves are never placed on it, and EKKA keeps them away centrally: a run
  lands only on an Enclave of its agent's class.
