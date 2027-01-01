# Running a server

[Back to the start](../README.md)

How a server installed with `ekka-desk-host` runs, how to check it, and what to do when something fails. In the
commands below, `ekka-desk-host` is `/usr/local/libexec/ekka-desk-host/ekka-desk-host`, the root-owned copy placed as
in [the server guide](SERVER.md#3-place-ekka-desk-host).

## What runs

Three systemd services. Each runs one program as its own user, confined by systemd: no new privileges, an empty
capability set, the system read-only, a private `/tmp`, no access to home folders, and writes only to its own
folders.

| Service | Program | User | Docker |
|---|---|---|---|
| `ekka-enclave` | `ekka enclave start`, EKKA's Enclave | `ekka` | no |
| `ekka-gateway` | `openshell-gateway`, NVIDIA's OpenShell gateway v0.1.9 | `ekka-gateway` | yes: it starts and stops desks |
| `ekka-backend` | `ekka-backend serve`, EKKA's backend adapter | `ekka` | no |

Desks run in Docker Engine. `ekka-gateway` is the only user in the `docker` group.

## Where things are

| Path | What it holds |
|---|---|
| `/usr/local/libexec/ekka-desk-host/ekka-desk-host` | the host tool itself, root's |
| `/opt/ekka-desk-host/releases/<release>/` and `current` | the installed programs, one folder per release |
| `/usr/local/bin/ekka` | a link to the current release's `ekka`, for everyone |
| `/var/lib/ekka-desk-host/` | the Enclave's home and vault, the gateway's state, the adapter's key, the installation's CA |
| `/var/lib/ekka-agent-desks/backend/` | the records EKKA's desk commands read: the desk image, the policy, the limits |
| `/etc/ekka-desk-host/backend.json` | what a person's `ekka` needs to reach this server's desks |
| `/var/log/ekka-desk-host/` | `enclave.log`, `gateway.log` and `backend.log`. From 0.2.14, each one starts a new file at 100 MB, checked once a day, and five old ones are kept (`gateway.log.1`, `gateway.log.2.gz`) |
| `/etc/logrotate.d/ekka-desk-host` | the rule for that. Install writes it again, so do not edit it |

## Everyday checks

```sh
sudo ekka-desk-host status       # what the server observes, with a reason for each failure
sudo ekka-desk-host doctor       # status, plus live checks that change nothing
systemctl status ekka-enclave ekka-gateway ekka-backend
sudo tail -n 100 /var/log/ekka-desk-host/gateway.log
```

Add `--json` to `status` or `doctor` for a machine-readable answer. systemd restarts a service that stops.

## Run install again

On a fresh server, use `sudo ekka-desk-host install`. If an initial installation failed before any desks
were created, correct the reported problem before retrying.

## Upgrades

Install restarts existing desks: run it when no desk is working.

Restarting the gateway while a desk is starting can leave that desk unusable for good: OpenShell 0.1.9 then refuses to
stop, start or delete it, and no supported step repairs it. So install checks first, and again just before the restart:

- **Install stops and changes nothing** when a desk is part way through a start or a stop, when work holds a desk
  (`ekka desk locks`), or when the Enclave cannot say whether work holds one. The message names the desk. `uninstall`
  without `--purge` checks the same. If the job that holds the desk has already failed, see
  [A desk stays held after its job ended](#a-desk-stays-held-after-its-job-ended).
- `install --step-hook off` also refuses while any desk runs. Stop each one with `ekka desk stop` first, while the
  gateway runs. Install then stops the gateway before it changes a setting, and starts it at the end. If the install
  ends before that, the gateway stays stopped, also after a server restart: run install again.
- Install refuses to end without the step hook while the Enclave enforces step grants, because the Enclave does not start
  without it. The message names the setting.
- If the state changes during the install, the gateway keeps running with its old settings and install ends
  `not ready`. Run install again when the desk is ready.
- If an install is cut off, for example by a lost connection, run install again. It restarts every service, so that none
  keeps running an old program.
- After a restart, install waits for the desks that ran before. It ends `not ready` and names each one that did not
  come back, or that the gateway now refuses to handle.
- A desk that was not running stays as it was. Install lists it, and `ready` says nothing about it: check it with
  `ekka desk status <name>`.

If a desk still shows as starting after ten minutes, do not restart the gateway or the server. Leave everything as it
is and ask EKKA for help.

These checks protect only the installs that have them. An older release restarts the gateway without looking, and so do
a server restart and `systemctl restart ekka-gateway`. Install does not repair a desk that is already unusable.

From host 0.2.10 (EKKA 0.6.38), install keeps a desks grant that a desk create raised, and loads any new rule file
placed in `/etc/ekka-desk-host/profiles/`. It writes, reads back and removes nothing in that grant. It ends `ready`
only if this server's own default desk create still passes the grant. If not, it ends `not ready` with
`DESK_GRANT_KEPT_CANNOT_SERVE` and the reason, and an administrator approves the change as shown below. Your desks keep
working either way. Host 0.2.9 and earlier ended `not ready` once a desk create had raised the grant.

From host 0.2.11 (EKKA 0.6.39), the desk file names the agents whose workflows may run jobs on each desk, and a desk
kind may name its own (see the [server guide](SERVER.md), "Who may run jobs on a desk"). An upgrade changes no job
grant: a desk made before keeps the grants it has, so the desks agent can still run jobs on it. To end that on one
desk, an owner or admin finds the grant with `ekka gate grant list` (capability `job.run`, resource `desks/<desk>`)
and runs `ekka gate grant revoke <grant id>`. After that `ekka desk ask` is refused on that desk.
See the [server guide](SERVER.md#coming-in-later-releases).

From host 0.2.12 (EKKA 0.6.40), the server's Enclave can trust EKKA's certificate authorities as well as EKKA's current
certificate. A new server does this from its first install. **A server installed with an earlier host needs one more
step after the upgrade.** `ready` does not say whether it was done. Without it, the Enclave cannot connect after EKKA
replaces its certificate, and no job runs on the server's desks. Do it before February 2027.

From host 0.2.14 (EKKA 0.6.43), an administrator can let a connection prove its calls to a service on another machine, with
`ekka api connect <name> --call-proof`. It is off until you turn it on, and the service must check the proof. The services'
own logs keep a fixed size. An upgrade from 0.2.12 or 0.2.13 needs no extra step. Start it when no job runs: the desks
restart and keep their files.

From host 0.2.13 (EKKA 0.6.41), a desk whose memory holds only old file cache takes new jobs again, and an organization
owner or administrator can connect and remove an API on the server from their own login. An upgrade from 0.2.12 needs no
extra step. Start it when no job runs: the desks restart and keep their files. From 0.2.11 or earlier, do the two steps
below as well.

### During the upgrade to 0.2.12: approve the new desk image

Host 0.2.12 brings a new desk image, and only an administrator can allow it. Until then install ends `not ready` with
`DESK_GRANT_KEPT_CANNOT_SERVE (image_not_allowed)`. Existing desks keep running and keep their image and files.

**Do not use `ekka desk grant update` for this.** It writes the desks grant again from this server's own records. What a
desk create added is not in those records: your own desk images, and a larger CPU or memory limit for a desk.
Desks that need them can then be refused. Messages from install and `ekka` may still name that command.

Make one small desk on the new image instead. Its create only adds to the grant. You need an EKKA account that is an
owner or administrator of the organization, and room for one more desk.

1. Beside your desk file, write a second file, for example `new-image.toml`. Give the desk a name that is not in use, and
   use one provider that is already connected on this server: copy its `[providers.…]` table from your desk file. This
   example uses `claude-code`:

   ```toml
   schema = "ekka.desk/v2"
   project = "acme"

   [image]
   ref = "ekka:desk"
   signed_by = "ekka:publisher"

   [policy]
   base = "ekka:baseline"
   read = []
   write = []

   [resources]
   cpus = 1
   memory_mib = 1024
   max_sessions = 1

   [grant]
   scope = "this-desk"
   job_agents = ["desks"]

   [providers.claude-code]
   profile = "ekka:claude-code"
   credentials = { api_key = "vault:services/anthropic" }

   [desks.new-image]
   creators = ["admin@example.com"]
   users = ["admin@example.com"]
   providers = ["claude-code"]
   ```

   Keep it a separate file. In your existing file, a desk with `ref = "ekka:desk"` now means the new image, so EKKA
   refuses the whole file (`DESK_EXISTS_OTHERWISE`) while the desk made from it has the old one.
2. Run this from your own login on the server, in that folder:

   ```sh
   ekka --env prod desk create -f new-image.toml --all
   ```

   Before you type `yes`, read the lines that begin with `desks grant`. There must be one, and it must be
   `allow the image sha256:10c0c32d8374affe98109e297aa771ffb4abbf3f5455dc686fe21c7f0019c7be`.
   If there is another one, type `no` and ask EKKA for help.
3. Install again:

   ```sh
   sudo ekka-desk-host install
   ```

   It must end `ready`. Then update the certificate trust, below.

If you already ran `ekka desk grant update` and a desk is now refused, ask EKKA for help before you change anything else.

### After the upgrade to 0.2.12: update the Enclave's certificate trust

You need sudo on the server. Do it when no desk is working: jobs wait while the Enclave is stopped. The desks, their
files and the Enclave's identity stay as they are.

1. Check that `sudo ekka-desk-host status` ends `ready` and `ekka --version` says 0.6.40.
2. Stop the Enclave's service:

   ```sh
   sudo systemctl stop ekka-enclave
   ```

3. See the change. This writes nothing:

   ```sh
   cd /
   sudo runuser -u ekka -- env HOME=/var/lib/ekka-desk-host/run EKKA_HOME=/var/lib/ekka-desk-host/enclave \
     /usr/local/bin/ekka --env prod enclave repin
   ```

   It must name `https://govern.ekka.ai/` and say `validated handshake`. `root pins` shows `none` as the old value and 4
   root keys as the new one. It ends with `Nothing was written` and exit code 64, which is expected here. If it says
   anything else, change nothing, start the service again and ask EKKA for help.
4. Approve the change: run the same command with `--yes` at the end. It keeps the old settings file beside the new one.
5. Run the command of step 3 again. It must say `Already pinned to exactly these`.
6. Start the service, not `ekka enclave start`, and check it:

   ```sh
   sudo systemctl start ekka-enclave
   sudo ekka-desk-host status
   ```

   The server must also be online in `ekka --env prod enclave list`.

**Do not go back to an older host without asking EKKA first.** EKKA 0.6.39 and earlier do not start with the settings
that `ekka enclave repin` writes, so the server's Enclave would stay down.

Also, do not install an older host while a desk uses a policy that names `ekka-step` (see [the step hook](#the-step-hook-off)):
an older release cannot run that desk, and the desk can become unusable for good.

## What is exposed, and to whom

Nothing EKKA runs listens on a public address.

| Listener | Address | Who uses it |
|---|---|---|
| The gateway | `127.0.0.1:8080`, TLS with the installation's own CA | desk supervisors on this machine, and `ekka` on this machine |
| The gateway's health check | `127.0.0.1:8081` | health checks on this machine |
| The Enclave's step hook, only after `install --step-hook on` | `127.0.0.1:8082`, TLS with a certificate of its own from the same CA | the gateway and the desk supervisors, each with a pass the gateway signs |
| The Enclave's interceptor | a Unix socket in `/var/lib/ekka-desk-host/interceptor/`, group `ekka-gateway` only | the gateway, before every action it checks |
| The adapter | a Unix socket in `/var/lib/ekka-desk-host/run/backend/` | the Enclave |

A person signs in to the gateway with an EKKA desk pass from EKKA. There is no password store and no sign-in page on
the server. Each desk's programs reach the network only as the desk's OpenShell policy allows.

### The step hook (off)

`sudo ekka-desk-host install --step-hook on` makes the Enclave serve one more check, the step hook, and registers it
with the gateway as `ekka-step`. A desk whose policy names it asks the Enclave before each web request leaves the desk,
and the Enclave answers from the signed step the job runs under. `--step-hook off` removes the registration, the
certificate and its key. An install without the option keeps what is there. A Mac refuses the option.

A desk whose policy names the hook does not start while the hook is off: `ekka desk start` is refused
(`BACKEND_REFUSED`) and the desk stays stopped, with its files. `install --step-hook on` brings the hook back, and the
desk then starts. This needs an `ekka-backend` that checks it. An older one sends the start, which then never ends.

Leave it off unless EKKA asks you to turn it on. The programs and the desk image that host 0.2.12 installs support it. It
also needs a desk policy that names `ekka-step`. It does not turn the per-step limits on by itself.

The policy is `desk/policy.protected.json`: the shipped policy plus the launcher folder, read-only, and the hook. It is
a project policy like any other, so it takes the project steps below and the grant must list its digest. Before that:

1. In `networkMiddlewares.ekka_step.endpoints.include`, list every host the desk can reach: the policy's own and each
   host its providers add. A desk with a host the hook does not cover is refused when it is made.
2. Change nothing else in that entry. Another name, order, failure mode, setting or second entry is refused.

A running desk keeps its hook: no edit adds, removes or weakens it, and each edit of such a desk needs a policy the
grant already lists. After an edit no job runs for two minutes. After the Enclave restarts, restart the desk
(`ekka desk stop`, `ekka desk start`).

If the gateway is killed, not stopped, its desks may stay down with "sandbox runtime is already bound" in its log,
with or without the hook. `ekka desk stop <name>`, then `ekka desk start <name>`, brings a desk back.

With it on, the gateway starts only while the Enclave answers the hook; systemd tries again every 5 seconds. If the
Enclave stops, requests from desks that name the hook are refused until it is back; other desks are not affected.

### No remote door

This setup serves nothing to a laptop from the Enclave's records: no download of an answer or a receipt, and no remote
conversation. A laptop's download command against this server is refused by EKKA
(`FETCH_TICKET_ENCLAVE_NOT_REACHABLE`), because the Enclave reports no download address. The gateway listens on
`127.0.0.1` only, so no desk read reaches it from another machine either.

## Connect a provider's key

Use the [desk create step](SERVER.md#8-make-the-desks) to supply a missing provider key at a hidden prompt.
From EKKA 0.6.37, an organization owner or administrator replaces a saved key from their own login on the server with `ekka desk key set services/<service>` (see [Replacing a saved key](SERVER.md#8-make-the-desks)); EKKA 0.6.36 and earlier cannot.

## Onboarding a project: the discovery window

The discovery window, project desks and private registries come in a later release. See
[Coming in later releases](SERVER.md#coming-in-later-releases).

## The published desk image

A server never builds its desk image. `ekka-desk-host` pulls the image pinned in
[`deploy/pins.json`](../deploy/pins.json) by its digest, and accepts it only when Docker reports the pinned image id
for this machine's platform. The image's signature is checked by this repository's CI when the pin is made.

Each release of this repository, a `vX.Y.Z` tag, publishes the recipe in `desk/image` as
`ghcr.io/ekka-labs/ekka-desk`, for linux/amd64 and linux/arm64. The release workflow,
`.github/workflows/desk-image.yml`, builds each platform from the tagged commit on a runner of that processor type,
with no build arguments. It signs the multi-platform index and each platform image keyless with cosign, and attaches
each platform image's SPDX SBOM as a signed attestation. Pin the index digest, never the tag. Read the digest, then
check its signature:

```sh
docker buildx imagetools inspect ghcr.io/ekka-labs/ekka-desk:v1.2.3
cosign verify \
  --certificate-identity-regexp '^https://github\.com/ekka-labs/ekka-agent-desks/\.github/workflows/desk-image\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/ekka-labs/ekka-desk@sha256:<index digest>
```

An image signed by anything else, or not signed, fails the check. To check a platform image's SBOM, run
`cosign verify-attestation --type spdxjson` with the same two options on that platform's digest, as
`imagetools inspect` lists it.

The recipe installs Debian's current packages at build time, so two builds of one recipe can differ: the signed
digest names the image, not the recipe.

## Remove the server's desks

`sudo ekka-desk-host uninstall` stops and removes the services and the programs, and keeps the Enclave, its keys, the
gateway's state and every desk. `sudo ekka-desk-host uninstall --purge` also removes every desk, the data, the
records, the logs and the two service users. A purge cannot be undone.

A purge asks Docker for this server's desks before it stops anything, removes their containers and volumes, and asks
again. It says how many desks it removed, and ends without an error only when Docker shows none left.

If Docker does not answer, or its answer is incomplete or names something that may not be a desk of this server, the
purge changes nothing and says why. If a removal fails, the services stay stopped and the server's records are kept. In
both cases solve what the message names, then run the same command again. A purge does not remove the server's Enclave
from your organization.

## When something fails

1. Run `sudo ekka-desk-host status`. Each failure line says what is wrong and why.
2. Run `sudo ekka-desk-host doctor` for live checks.
3. Read the service's log in `/var/log/ekka-desk-host/`.
4. Follow the remedy for that failure. Before rerunning install, check the [existing-desk limitation](#upgrades).

### A desk stays held after its job ended

When EKKA loses contact with a job, it cannot know whether the agent still works. The run then fails with
`JOB_OUTCOME_UNKNOWN`, and the desk stays held: it takes no new job, and install refuses. `ekka desk locks` names the
desk and the attempt that holds it.

**From host 0.2.12 (EKKA 0.6.40)**, an administrator of the organization frees it on the server. This ends whatever still
runs on that desk. The desk keeps its files.

1. Run each command below as the Enclave's own user, with this at its start:

   ```sh
   cd /
   sudo runuser -u ekka -- env HOME=/var/lib/ekka-desk-host/run EKKA_HOME=/var/lib/ekka-desk-host/enclave \
     /usr/local/bin/ekka --env prod desk locks
   ```

   The next steps show only the part after `--env prod`.
2. Sign in: `login --email <your email> --no-browser`. Open the link in your mail, and check that the code is the same.
3. Stop the desk: `desk stop <desk>`. It stays held. If EKKA answers `DESK_BUSY`, a job on it may still be running: wait
   for that job.
4. Release the job, with the attempt that `desk locks` named: `desk recover <desk> --attempt <attempt>`.
5. Start the desk: `desk start <desk>`.
6. Sign out: `logout`.

**On host 0.2.11 and earlier**, `ekka desk stop` refuses a held desk, and install refuses too. Do not stop the desk's
container or restart the gateway yourself: a desk can become unusable for good. Ask EKKA for help.

When you report a problem, include the command, what you expected, what happened, and the run ID if there is one.
Remove API keys, passwords and tokens from anything you share.

## A server that had an older install

**Why:** an older install leaves one systemd entry behind after it is removed, and a monitor that counts failed
units then reports a healthy server as broken.

After the older install is removed by its own instructions and this guide's install says `ready`, clear that entry:

```sh
sudo systemctl reset-failed ekka-desks-loopback-repair.service
```

It changes only systemd's list of failed units. `systemctl --failed` should then show nothing of EKKA's.
