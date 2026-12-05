# A server for your team

[Back to the start](../README.md)

Three commands, from a bare server to your team's desks:

```sh
<the placement command in host/README.md>          # 1. place ekka-desk-host, checked
sudo ekka-desk-host install                         # 2. install, and sign in
ekka desk create -f team.toml --all                 # 3. as yourself: every desk in your desk file
```

Two programs do it:

| Program | Who runs it | What it does |
|---|---|---|
| `ekka-desk-host` | the server's administrator, with `sudo`, for placing and installing only | installs, checks, upgrades and removes what runs on the server |
| `ekka` | every person, as themselves, never with `sudo`; and the server's Enclave | every EKKA command: sign in, make desks, read desks, run plans, read records |

Nothing else is installed. There is no shell script, no Python, no Compose file, no sign-in server and no web front on
the server.

**Who follows this guide:** an administrator with SSH and sudo access to the server, who is an owner or administrator
of an EKKA organization. Everyone else only uses `ekka`, signed in as themselves.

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
4. Give each person who will use desks their own login on the server, by your company's usual process. Desks are
   used from the server, each person signed in to EKKA as themselves.

You do not install Docker yourself: the install adds Docker Engine from Docker's own signed packages when it is
missing. `ekka-desk-host` does not change SSH or the firewall.

## 3. Place `ekka-desk-host`

**Why:** `ekka-desk-host` acts as root, so it runs only from one root-owned copy that nobody else can change.

Run the one placement command in [host/README.md](../host/README.md#place-it-once). It checks the release's sha256
and its signature by this repository's release workflow before it installs the program. Run from anywhere else, the
program refuses to act as root and prints the command.

If `cosign` says it could not reach `tuf-repo-cdn.sigstore.dev` (for example `HTTP 403`), nothing was installed. Run
the same command again; Sigstore's servers sometimes refuse one request.

## 4. Install

**Why:** one command sets up the whole server, and running it again changes only what differs.

```sh
sudo ekka-desk-host install
```

It asks you to sign in to EKKA once, as an owner or administrator of your organization. A server has no browser, so
it prints a link and a code to open on any computer. When you belong to more than one organization, it asks which
one; otherwise it asks nothing else. It remembers the organization, so a later install asks for neither.

It then does this, in order:

1. Adds Docker Engine when it is missing, from Docker's signed packages.
2. Makes two service users. `ekka` runs the Enclave and the backend adapter. `ekka-gateway` runs NVIDIA's gateway,
   and only it may use Docker.
3. Installs the programs, each checked against its pinned sha256: NVIDIA's OpenShell gateway, EKKA's backend adapter
   and `ekka`. `ekka` is checked against EKKA's release manifest and EKKA's signature for exactly the pinned version
   before anything runs it. `/usr/local/bin/ekka` becomes a link to it, so every person on the server has it.
4. Pulls the desk image by the digest pinned in [`deploy/pins.json`](../deploy/pins.json).
5. Makes the installation's own certificate authority and the gateway's certificate, for `127.0.0.1` only.
6. Enrolls the Enclave in your organization, registers the gateway with EKKA and sets it up, and makes the `desks`
   agent and its desk administration plans. It makes no desk: desks come from your desk file (section 7).
7. Starts three systemd services, `ekka-enclave`, `ekka-gateway` and `ekka-backend`, and signs you out of the
   Enclave's home. The Enclave keeps only its own identity.

If a step must wait, install says so. Run the same command again: it carries on from where it stopped.

A server's Enclave, gateway and `desks` agent are production class. EKKA sends production work only to production
Enclaves, and development work only to development ones.

## 5. Check it (optional)

Install already ends by saying whether the server is ready. To look again at any time:

```sh
sudo ekka-desk-host status     # what the server observes, with a reason for each failure
sudo ekka-desk-host doctor     # status, plus live checks that change nothing
```

Both end with `ready` when the server is ready for desks. Add `--json` for a machine-readable answer.

**If `status` warns "other logins can control Docker on this server, including desks".** On this server only the
gateway's user, `ekka-gateway`, should be in the `docker` group. A login in that group can control Docker directly,
which means it can reach every desk around EKKA: no grant, no record and no receipt. It is also as strong as root on
the server. See who is in the group with `getent group docker`, and take a login out with
`sudo gpasswd -d <login> docker`. Leave `ekka-gateway` in it.

## 6. Write the desk file

**Why:** your desks are made from one file your organization keeps in Git. The file says, for each kind of desk, which
image it runs, how big it is, which keys it may use, which repositories it works on, and who may use it.

Keep it in a private Git repository of your organization, for example as `team.toml` at the top of the repository.
Work from your own clone of that repository, on the server, using your own Git access. Changing the file is a change
your organization reviews like any other.

```toml
# The desks of the acme project. One file, two kinds of desk.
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
cpus = 2
memory_mib = 4096
max_sessions = 1

[grant]
scope = "this-desk"
job_agents = ["desks"]

[providers.claude-code]
profile = "ekka:claude-code"
credentials = { api_key = "vault:services/anthropic" }

[providers.github]
profile = "ekka:github"
credentials = { api_token = "vault:services/github" }

[providers.github-push]
profile = "repo:rules/github-push.yaml"
credentials = { api_token = "vault:services/github-push" }

[providers.npm-registries]
profile = "ekka:npm-registries"
credentials = {}

[desks.developer]
creators = ["admin@example.com"]
users = ["admin@example.com", "dev@example.com"]
providers = ["claude-code", "github-push", "npm-registries"]
repos = [
  { name = "api", url = "https://github.com/acme/api.git", branch = "main", provider = "github-push" }
]

[desks.review]
creators = ["admin@example.com"]
users = ["admin@example.com", "reviewer@example.com"]
providers = ["claude-code", "github", "npm-registries"]
repos = [
  { name = "api", url = "https://github.com/acme/api.git", branch = "main", provider = "github" }
]

[desks.review.resources]
cpus = 1
memory_mib = 2048
max_sessions = 1
```

Here `developer` may push to GitHub through your organization's own rule `github-push`. `review` may only read,
through EKKA's `github` rule, and is smaller.

### The tables

| Field | Required | What to write |
|---|---|---|
| `schema` | yes | `"ekka.desk/v2"` |
| `project` | yes | a name: 1 to 41 lowercase letters, digits and hyphens, starting with a letter |
| `[image]` `ref` | yes, unless every kind has its own `image` | `"ekka:desk"`, the desk image this server's install pulled, or an image by digest, `<name>@sha256:<64 hex>` |
| `[image]` `signed_by` | yes | `"ekka:publisher"` with `ekka:desk`; for your own image, an `https://` address of the workflow that built it |
| `[policy]` `base` | yes | `"ekka:baseline"` |
| `[policy]` `read`, `write` | no | leave them empty, `[]` |
| `[resources]` `cpus`, `memory_mib`, `max_sessions` | yes, unless every kind has its own `resources` | CPUs 1 to 256; memory 256 to 4194304 MiB; jobs at once 1 to 32 |
| `[grant]` `scope` | yes | `"this-desk"` |
| `[grant]` `job_agents` | yes | must include `"desks"` |
| `[providers.<name>]` `profile` | yes, for each provider | `"ekka:<name>"` for a rule EKKA ships (`claude-code`, `codex`, `github`, `bitbucket`, `npm-registries`), or `"repo:rules/<name>.yaml"` for your organization's own rule (below) |
| `[providers.<name>]` `credentials` | yes, for each provider | a table of `<credential> = "vault:services/<name>"`, or `{}` for a provider that takes no key. One key per service: providers that share a service share its key |
| `[desks.<kind>]` | at least one kind | the kind's name: 1 to 41 lowercase letters, digits and hyphens, starting with a letter |
| `creators` | yes | EKKA sign-in emails of the people who may make this kind |
| `users` | yes | EKKA sign-in emails of the people who may use desks of this kind |
| `providers` | yes | names from `[providers]` |
| `image`, `resources` | no | the kind's own tables, written as the project's; used instead of the project's table, the whole table |
| `repos` | no | a list of `{ name, url, branch, provider }`. `url` is HTTPS with no user or password in it. `provider` must be in this kind's `providers` |

**Name each provider after its rule.** Write `[providers.claude-code]` for `ekka:claude-code`, and
`[providers.github-push]` for `repo:rules/github-push.yaml`.

**One Git connection per host in a kind.** A kind may not attach two providers that reach the same Git host. For
example, `developer` above cannot have both `github` and `github-push`.

**The file never holds a key.** Anything shaped like a key, or a URL with a user or password in it, is refused, also
in a comment. Keys are typed once, at a hidden prompt, and kept in the Enclave's vault (section 7).

### Check the file before you commit it

`--check` reads the whole file, names every problem with the field it is in, and shows what a create would do. It
records nothing and sends nothing, so you can run it on your own computer or in your pull request's checks:

```sh
ekka desk create -f team.toml --all --check
```

## 7. Make the desks

**Why:** one command, as yourself, makes every desk the file describes, ready to use.

From your clone of the repository, signed in to EKKA as yourself:

```sh
ekka login
ekka desk create -f team.toml --all
```

For each kind in the file, it makes a desk, clones that kind's repositories into it (clone only, never a reset), and
gives the kind's `users` access. EKKA checks at the moment of the create that you are an owner or administrator, or a
`creator` of that kind, and refuses before anything is made if you are not.

It asks only for what it does not have yet:

- **One hidden prompt for each key the file needs and the vault does not hold.** Each key is asked for once, per
  service, and kept in the Enclave's vault. It is never shown, never in the desk, and never sent to EKKA's servers.
  A key the vault already holds is not asked for again.
- **One yes.** Before anything is made, it shows what the desks may do (the images, the keys they may use and the
  hosts those keys reach) and asks you to confirm.

Running the same command again changes only what differs in the file. With nothing changed, it changes nothing and
asks nothing. To make one desk of one kind:

```sh
ekka desk create -f team.toml developer --name acme-dev-2
```

**Changing who may use a desk.** Edit `users` in the file, merge the change, and run the same `--all` again. A person
taken out of `users` loses access to that kind's desks. Nothing on the server needs to run again.

## 8. Use the desks as yourself

**Why:** each person signs in with their own EKKA account. Nobody needs `sudo` or the Enclave's files.

On the server, as yourself:

```sh
ekka login
ekka desk list
ekka desk logs <desk>
ekka desk chat <desk>
```

`ekka desk chat` talks with the desk's AI: type a message and press Enter; `/end` ends the conversation, and
`/detach` leaves while the agent keeps working. You see the desks you are a user of, and nothing else. A desk change, and every job on a desk, is a plan run on the
server's Enclave, so EKKA checks it at the moment it is asked for, records it and signs its receipts.

When you are done on a shared server, sign out: `ekka logout`.

## 9. Remove it

```sh
sudo ekka-desk-host uninstall            # stops and removes services and programs
sudo ekka-desk-host uninstall --purge    # also every desk, the data and the service users
```

Without `--purge`, the Enclave, its keys, the gateway's state and every desk stay in `/var/lib/ekka-desk-host`, so a
later install picks them up again.

## Your organization's own connection profiles

**Why:** a connection profile (a provider rule) says which programs on a desk may use a key, which hosts they may
reach and what they may do there. The server ships five: `claude-code`, `codex`, `github` and `bitbucket` (both read
only), and `npm-registries` (the public npm registry, read only, with no key). Your organization keeps its own, such as
a rule that may push to your Git host, named by what it allows.

Keep each rule in the same repository as the desk file, at `rules/<name>.yaml`, written as the files in
[`providers/`](../providers/README.md) are, and name it in the desk file as `repo:rules/<name>.yaml`. The create reads
it from your clone; nothing is copied to the server.

- **The path is from the root of the Git repository**, not from the desk file's folder: `rules/<name>.yaml` directly in
  `rules/`, even when the desk file is in a subfolder.
- A rule is a plain file (a link is refused), at most 64 KiB. Its `id` is its file name, and the name may not be one
  EKKA ships, such as `github`.
- A rule changes the way your desk file does: by a reviewed change in your repository, then the same `--all` again.

## Not in this release

Plainly, these are not part of this release on a Linux server:

- **The shipped example desk** (`ekka desk create example`). It comes in a later release.
- **Reading a run's answer as a person.** An answer stays in the Enclave's own store on the server.
- **Remote desk reads from a laptop.** The gateway listens on `127.0.0.1` only.
- **Backup and restore.**
- **Project desks, private registries and the discovery window.** A private desk image must already be on the server.
- **Moving a server installed with an older installer** to this one. Existing servers move later, one at a time.
