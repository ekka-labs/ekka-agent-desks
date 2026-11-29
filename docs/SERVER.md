# A server for your team

[Back to the start](../README.md)

Install EKKA desks on one Linux server with two programs:

| Program | Who runs it | What it does |
|---|---|---|
| `ekka` | every person, as themselves; and the server's Enclave | every EKKA command: sign in, read desks, run plans, read records |
| `ekka-desk-host` | the server's administrator, with `sudo` | installs, checks, upgrades and removes what runs on the server |

Nothing else is installed. There is no shell script, no Python, no Compose file, no sign-in server and no web front on
the server.

**Who follows this guide:** an administrator with SSH and sudo access to the server, who is an owner or administrator
of an EKKA organization.

## Before the first Linux release

The commands below need two releases that are not published yet: `ekka-desk-host` for Linux, and EKKA's backend
adapter for Linux. Until both are published, the Linux install is for EKKA's own testing, with local builds
(`--env dev --local-build <dir>`, see [host/README.md](../host/README.md#a-local-build-dev-only)). This page will not
change when they are published, except for the version number.

## 1. Choose the machine

**Why:** each working agent needs memory, and the machine runs the agents of your company, so it should do nothing else.

- **Ubuntu 24.04, x86_64 or aarch64 (ARM64).** NVIDIA OpenShell isolates desks with Landlock version 3, which needs
  Linux 6.2 or newer. Ubuntu 24.04 has 6.8. Ubuntu 22.04's standard kernel (5.15) does not.
- **Memory.** Each working desk needs about 1 to 2 GB, plus memory for the Enclave, the gateway and the adapter. Start
  with 8 GB for one desk, then measure your own runs before you add more.
- **Disk.** Start with 50 GB. Repositories, desk images and answers use it.
- **Its own machine.** Do not share it with your VPN server or with production systems. A problem on one should not
  reach the other.

## 2. Prepare the server

**Why:** the server will run AI agents. Close it to everyone except your own people, and keep it patched.

1. Install Ubuntu 24.04 (Server) with your SSH public key. Do not set a password login.
2. Use your company's usual hardening: SSH by key only, no root login, automatic security updates.
3. Allow only SSH in from your own network. Nothing EKKA runs listens on a public address: the gateway listens on
   `127.0.0.1` only. So the firewall needs no rule for EKKA.
4. Install Docker Engine from Docker's own packages
   ([Docker's guide for Ubuntu](https://docs.docker.com/engine/install/ubuntu/)). Desks run in it.

`ekka-desk-host` does not change SSH, the firewall or Docker's settings.

## 3. Place `ekka-desk-host`

**Why:** `ekka-desk-host` acts as root, so it runs only from one root-owned copy that nobody else can change.

Place it once with the one root command in [host/README.md](../host/README.md#place-it-once). That command checks the
release's sha256 and its signature by this repository's release workflow before it installs the program at
`/usr/local/libexec/ekka-desk-host/ekka-desk-host`. Run from anywhere else, the program refuses to act as root and
prints the command.

## 4. Install `ekka`

**Why:** the server's Enclave is EKKA's own program. `ekka-desk-host` installs that program for the Enclave, and every
person uses the same one.

Install EKKA's command line from EKKA's signed release, as [EKKA's documentation](https://docs.ekka.ai) shows.
`ekka-desk-host` checks the program byte for byte against EKKA's signed release before it uses it. It looks for `ekka`
on root's `PATH`. If yours is somewhere else, add `--ekka <absolute path>` to the install command.

## 5. Install

**Why:** one command sets up the whole server, and running it again changes only what differs.

Find your organization's id with `ekka login`, then `ekka org list`. Then:

```sh
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host install --env prod --org <organization id>
```

It does this, in order:

1. Makes two service users. `ekka` runs the Enclave and the backend adapter. `ekka-gateway` runs NVIDIA's gateway,
   and only it may use Docker.
2. Installs the programs, each checked against its pinned sha256: NVIDIA's OpenShell gateway, EKKA's backend adapter
   and `ekka`. `/usr/local/bin/ekka` becomes a link to this release's `ekka`.
3. Pulls the desk image by the digest pinned in [`deploy/pins.json`](../deploy/pins.json).
4. Makes the installation's own certificate authority and the gateway's certificate, for `127.0.0.1` only.
5. Writes the records EKKA's desk commands read, and starts three systemd services: `ekka-enclave`, `ekka-gateway`
   and `ekka-backend`.
6. Asks you to sign in to EKKA once, for the Enclave. It prints a code and a link on this terminal. Sign in as an
   owner or administrator of the organization.
7. As the `ekka` user, it enrolls the Enclave in your organization, registers the gateway with EKKA, sets the gateway
   up, and makes the `desks` agent, its two desk administration plans, its grants, its connection and the first desk.
8. Signs you out of the Enclave's home. The Enclave keeps only its own identity.

If a step must wait, install says so. Run the same command again: it carries on from where it stopped.
`--no-setup` stops after the machine part (steps 1 to 5).

A server's Enclave, gateway and `desks` agent are production class. EKKA sends production work only to production
Enclaves, and development work only to development ones.

## 6. Check it

```sh
/usr/local/libexec/ekka-desk-host/ekka-desk-host status     # what the server observes, with a reason for each failure
/usr/local/libexec/ekka-desk-host/ekka-desk-host doctor     # status, plus live checks that change nothing
systemctl status ekka-enclave ekka-gateway ekka-backend
```

Any user may run `status` and `doctor`. Add `--json` for a machine-readable answer.

## 7. Use the desks as yourself

**Why:** each person signs in with their own EKKA account. Nobody needs `sudo` or the Enclave's files to read desks.

On the server, as yourself:

```sh
ekka login
ekka desk backend set /etc/ekka-desk-host/backend.json
ekka desk login
ekka desk list
```

`ekka desk login` gets an EKKA desk pass from EKKA for the gateway that `backend.json` names. No password is kept on
the server. A desk change, such as `ekka desk create` or `ekka desk allow`, runs a plan through the Enclave, so EKKA
checks it and records it ([Commands](COMMANDS.md#desks)).

## 8. Remove it

```sh
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host uninstall            # stops and removes services and programs
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host uninstall --purge    # also every desk, the data and the service users
```

Without `--purge`, the Enclave, its keys, the gateway's state and every desk stay in `/var/lib/ekka-desk-host`, so a
later install picks them up again.

## Not in this release

Plainly, these are not part of this release on a Linux server:

- **Connecting a model or Git key** (Anthropic, GitHub, Bitbucket). The provider profiles are loaded into the gateway,
  but there is no command yet that puts a key in it. A desk can run, but not Claude Code against a model.
- **The example setup and ask plans** for a desk (`ekka.example.desk.setup.<desk>.v1` and
  `ekka.example.desk.ask.<desk>.v1`). Install makes the desk administration plans only.
- **Reading a run's answer as a person.** An answer stays in the Enclave's own store on the server, which only its
  service user can read.
- **`ekka desk show` and `ekka desk repin` as a person.** They use the Enclave's own desk records, in the same home.
  So a desk that was replaced, or whose policy changed, waits for an approval no person can give yet.
- **Desk access for people other than the administrator** who installed the server.
- **Remote desk reads from a laptop.** The gateway listens on `127.0.0.1` only.
- **Backup and restore.**
- **Project desks, private registries and the discovery window.**
- **Moving a server installed with the old installer** to this one. Existing servers move later, one at a time.
- **Fetching the signed `ekka` for you** on a fresh server. Install it first, as in step 4.
