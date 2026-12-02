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

## 4. `ekka` comes with the install

**Why:** the server's Enclave is EKKA's own program, and every person on the server uses the same one.

`ekka-desk-host` installs `ekka` into its release folder for the Enclave and links `/usr/local/bin/ekka` to it, so every
person on the server has it. You do not install `ekka` first. It never runs a program as root that it has not checked
first, not even to ask its version: it downloads the `ekka` release this `ekka-desk-host` release pins from get.ekka.ai,
and installs it only when the archive matches the pin, EKKA's release manifest and EKKA's signature for exactly that
version. A newer `ekka` comes with a newer `ekka-desk-host` release. A local build (`--env dev --local-build <dir>`) is
checked by sha256 against `local-build.json` instead.

## 5. Install

**Why:** one command sets up the whole server, and running it again changes only what differs.

Find your organization's id on any computer with `ekka` 0.6.25 or later (`ekka --version` says which you have):
`ekka login`, then `ekka org list --json`, and take your organization's `org_id`. An older `ekka` does not print
`org_id`. Then:

```sh
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host install --env prod --org <organization id> \
    [--admin-email <your address>]
```

It does this, in order:

1. Makes two service users. `ekka` runs the Enclave and the backend adapter. `ekka-gateway` runs NVIDIA's gateway,
   and only it may use Docker.
2. Installs the programs, each checked against its pinned sha256: NVIDIA's OpenShell gateway, EKKA's backend adapter
   and `ekka`. `/usr/local/bin/ekka` becomes a link to this release's `ekka`.
3. Pulls the desk image by the digest pinned in [`deploy/pins.json`](../deploy/pins.json).
4. Makes the installation's own certificate authority and the gateway's certificate, for `127.0.0.1` only.
5. Writes the records EKKA's desk commands read, and starts three systemd services, `ekka-enclave`, `ekka-gateway`
   and `ekka-backend`, each once what it waits for is there. On a new server, that is step 7.
6. Asks you to sign in to EKKA once, for the Enclave, as an owner or administrator of the organization. A server has
   no browser, so it prints a link and a code to open on any computer; with `--admin-email` it mails a sign-in link to
   that address instead.
7. As the `ekka` user, it enrolls the Enclave in your organization, registers the gateway with EKKA, sets the gateway
   up, and makes the `desks` agent, its two desk administration plans, its grants, its connection and the first desk.
8. Signs you out of the Enclave's home. The Enclave keeps only its own identity.

If a step must wait, install says so. Run the same command again: it carries on from where it stopped.
`--no-setup` stops after the machine part (steps 1 to 5). On a server that is not set up yet, no service starts in
step 5: the Enclave waits to be enrolled, the gateway to be registered and the adapter for its configuration, all in
step 7. Install then exits with status 3, naming the first check that waits. Run the same command without
`--no-setup` to finish.

A server's Enclave, gateway and `desks` agent are production class. EKKA sends production work only to production
Enclaves, and development work only to development ones.

## 6. Check it

Install links `ekka-desk-host` onto root's `PATH` (`/usr/local/sbin/ekka-desk-host`), so from now on:

```sh
sudo ekka-desk-host status     # what the server observes, with a reason for each failure
sudo ekka-desk-host doctor     # status, plus live checks that change nothing
systemctl status ekka-enclave ekka-gateway ekka-backend
```

Run `status` and `doctor` as root: the server's keys and the Enclave's files are root's and the service user's
alone, so another user is told to use `sudo` instead of seeing checks it cannot read. Add `--json` for a
machine-readable answer.

## 7. Use the desks as yourself

**Why:** each person signs in with their own EKKA account. Nobody needs `sudo` or the Enclave's files to read desks.

Who may read the server's desks is decided in EKKA, not on the server. An owner or administrator of the organization
grants a member, from any computer signed in to EKKA whose desk backend is this server's:

```sh
ekka desk access add colleague@example.com      # a member of your organization
ekka desk access remove colleague@example.com   # takes it away
```

The server follows on its next `sudo ekka-desk-host install`: the gateway's members become exactly the Enclave, the
backend adapter and the people granted. A person removed in EKKA gets no new desk pass from EKKA at once, before the
server runs again. The person who runs the install is granted each time it runs.

Then, on the server, as yourself:

```sh
ekka login
ekka desk backend set /etc/ekka-desk-host/backend.json
ekka desk list
ekka desk logs <desk>
```

Each command gets an EKKA desk pass for the gateway that `backend.json` names; no password is kept on the server. A
desk change is a plan run on the server's Enclave, so EKKA checks it, records it and signs its receipts
([Commands](COMMANDS.md#desks)).

Someone granted in EKKA but not yet applied on the server is told so: "not a member of this desk backend's workspace",
with the grant and the server's install as the way in.

## 8. Remove it

```sh
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host uninstall            # stops and removes services and programs
sudo /usr/local/libexec/ekka-desk-host/ekka-desk-host uninstall --purge    # also every desk, the data and the service users
```

Without `--purge`, the Enclave, its keys, the gateway's state and every desk stay in `/var/lib/ekka-desk-host`, so a
later install picks them up again.

## Your organization's own connection profiles

**Why:** a connection profile (a provider profile) says which programs on a desk may use a key, which hosts they may
reach and what they may do there. The server ships five: `claude-code`, `codex`, `github` and `bitbucket` (both read
only), and `npm-registries` (the public npm registry, read only, with no key). Your organization keeps its own, such as
a rule that may push to your Git host.

1. Put each profile in a file of its own, `/etc/ekka-desk-host/profiles/<name>.yaml`, written as the files in
   [`providers/`](../providers/README.md) are. Its `id` is the file's name. The folder and each file must be root's,
   writable by nobody else and readable by everyone. A link is refused.

   ```sh
   sudo install -d -m 0755 /etc/ekka-desk-host/profiles
   sudo install -m 0644 acme-push.yaml /etc/ekka-desk-host/profiles/
   ```

2. Run `sudo ekka-desk-host install` again. It reads and checks every file before it changes anything. If one is not
   right, it names the file and why, and changes nothing. Otherwise it lists each profile in the desks' limits beside
   the shipped ones, and its setup step (`ekka desk setup`, which install runs) imports each into the gateway. Setup
   imports only what install listed: a file added later waits, and setup says to run install.
3. See where each stands: `sudo ekka-desk-host status` prints `organization profile: <name> (sha256 <digest>): <state>`,
   with the SHA-256 of its file (compare `sha256sum`). The state is `loaded`, `waiting for install and setup`, `differs
   from its file at the gateway`, or `its file is gone, still at the gateway`. With `--json` they are under
   `organization_profiles`.

**What a file must be.** At most 32 files, each at most 64 KiB, ending in `.yaml` (a `.yml` file is refused by name;
a file whose name starts with a dot is skipped). A name is 1 to 63 lowercase letters, digits, dots, underscores and
hyphens, starting with a letter or digit. All the profiles together, shipped and yours, name at most 64 hosts. A file
is refused when:

- it is another user's, others can change it, it is a link, or it is not valid;
- it has a field this server does not read, or it names no `binaries`;
- an endpoint is not `enforcement: enforce`, names no port, or sets `tls`;
- an endpoint names `access`, `rules` or `deny_rules` without `protocol: rest` or `protocol: graphql`. An inspected
  endpoint names `access` or `rules`, not both. Each rule and deny rule names a method and a path for `rest`, and an
  `operation_type` for `graphql`, and nothing that protocol's matching does not read (a `command` on `rest`, a `path`
  on `graphql`);
- `binaries`, `ports`, `rules`, `deny_rules` or `fields` is an empty list, an `allow` is empty, or a method, path,
  command, operation type or operation name is empty;
- its name is a shipped profile's (such as `github.yaml`). Give yours another name.

A file named for a profile the gateway holds of its own (`builtin` or `interceptor/...`) is not imported, and setup
names it. A profile whose maker the gateway does not give as one of those or as an import (`user`) is never imported
over and never removed: setup records it, names it with the value, and does not finish.

**Changing a profile.** A changed file does not change the profile already in the gateway. Install's setup step says
the two differ and does not finish, and `status` shows `differs from its file at the gateway`. Give the new version a
new name and run install again: the new one is imported, and the old one is removed as below.

**Removing a profile.** Take its file out and run install again. Install stops listing it in the desks' limits, and
its setup step removes it from the gateway. While a provider is still made from it, setup keeps it, names those
providers, and does not finish, so install stops there. Remove those providers, or put the file back, and run install
again.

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
- **Remote desk reads from a laptop.** The gateway listens on `127.0.0.1` only.
- **Backup and restore.**
- **Project desks, private registries and the discovery window.**
- **Moving a server installed with the old installer** to this one. Existing servers move later, one at a time.
