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
| `/var/log/ekka-desk-host/` | `enclave.log`, `gateway.log` and `backend.log` |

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

From host 0.2.10 (EKKA 0.6.38), install keeps a desks grant that a desk create raised, and loads any new rule file
placed in `/etc/ekka-desk-host/profiles/`. It writes, reads back and removes nothing in that grant. It ends `ready`
only if this server's own default desk create still passes the grant. If not, it ends `not ready` with
`DESK_GRANT_KEPT_CANNOT_SERVE` and the reason, and an administrator runs `ekka desk grant update`. Your desks keep
working either way. Host 0.2.9 and earlier ended `not ready` once a desk create had raised the grant.

From host 0.2.11 (EKKA 0.6.39), the desk file names the agents whose workflows may run jobs on each desk, and a desk
kind may name its own (see the [server guide](SERVER.md), "Who may run jobs on a desk"). An upgrade changes no job
grant: a desk made before keeps the grants it has, so the desks agent can still run jobs on it. To end that on one
desk, an owner or admin finds the grant with `ekka gate grant list` (capability `job.run`, resource `desks/<desk>`)
and runs `ekka gate grant revoke <grant id>`. After that `ekka desk ask` is refused on that desk.
See the [server guide](SERVER.md#coming-in-later-releases).

## What is exposed, and to whom

Nothing EKKA runs listens on a public address.

| Listener | Address | Who uses it |
|---|---|---|
| The gateway | `127.0.0.1:8080`, TLS with the installation's own CA | desk supervisors on this machine, and `ekka` on this machine |
| The gateway's health check | `127.0.0.1:8081` | health checks on this machine |
| The Enclave's interceptor | a Unix socket in `/var/lib/ekka-desk-host/interceptor/`, group `ekka-gateway` only | the gateway, before every action it checks |
| The adapter | a Unix socket in `/var/lib/ekka-desk-host/run/backend/` | the Enclave |

A person signs in to the gateway with an EKKA desk pass from EKKA. There is no password store and no sign-in page on
the server. Each desk's programs reach the network only as the desk's OpenShell policy allows.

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

## When something fails

1. Run `sudo ekka-desk-host status`. Each failure line says what is wrong and why.
2. Run `sudo ekka-desk-host doctor` for live checks.
3. Read the service's log in `/var/log/ekka-desk-host/`.
4. Follow the remedy for that failure. Before rerunning install, check the [existing-desk limitation](#upgrades).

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
