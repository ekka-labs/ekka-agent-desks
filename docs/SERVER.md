# A server for your team

[Back to the start](../README.md)

Three commands, from a bare server to your team's desks:

```sh
curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh   # 1. place ekka-desk-host, checked
sudo ekka-desk-host install                                     # 2. install, and sign in
ekka desk create -f team.toml --all                             # 3. as yourself: every desk in your file, and its people
```

Two programs do it:

| Program | Who runs it | What it does |
|---|---|---|
| `ekka-desk-host` | the server's administrator, with `sudo` | installs, checks, upgrades and removes what runs on the server |
| `ekka` | every person, as themselves, never with `sudo`; and the server's Enclave | every EKKA command: sign in, make desks, read desks, run plans, read records |

Install adds what these two need to run desks (Docker Engine, NVIDIA's gateway and the desk image) and nothing
else. There is no shell script, no Python, no Compose file, no sign-in server and no web front on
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

```sh
curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh
```

It places the newest stable release, and says which one first. It checks the release's sha256 and its signature by
this repository's release workflow before it places the program, and ends with `Next: sudo ekka-desk-host install`.
To place one version, add `-s -- --version 0.2.8` after `sudo sh`. The script is public: read it first if you like,
or place by hand with the block in [host/README.md](../host/README.md#on-a-linux-server), which makes the same
checks. Run from anywhere else, the program refuses to act as root and prints the command.

The same command links `/usr/local/sbin/ekka-desk-host` to the placed program. That folder is on sudo's path, so
every later command is the short `sudo ekka-desk-host ...`. If something else already has that name, the placement
stops and says so; move it aside and run the command again.

If `cosign` says it could not reach `tuf-repo-cdn.sigstore.dev` (for example `HTTP 403`), nothing was installed. Run
the same command again; Sigstore's servers sometimes refuse one request.

## 4. Customize your desks

**Why:** what your desks are, who uses them and what they may reach is yours to decide, in files your organization
keeps in Git. Do this before install, so install loads your rules on its first run.

1. **Copy the starter.** [`examples/desks-repo/`](../examples/desks-repo/README.md) is a small desks repository: a desk
   file (`team.toml`) with a `developer` desk that may push and a `review` desk that only reads, and a push rule for
   GitHub and one for Bitbucket (`rules/`). Copy the folder into a private Git repository of your organization.
2. **Keep the rule for your Git host,** delete the other, and edit `team.toml`: your project's name, your people and
   your repositories. Section 7 explains every field.
3. **Check and commit.** `ekka desk create -f team.toml --all --check` reads the file on your own
   computer and sends nothing. Commit and push.
4. **Put your rule files on the server.** After you place `ekka-desk-host` (section 3) and before you install, copy
   each `rules/<name>.yaml` you kept into `/etc/ekka-desk-host/profiles/`, from a checkout of your repository on the
   server:

   ```sh
   sudo install -d -m 0755 /etc/ekka-desk-host/profiles
   sudo install -m 0644 rules/github-push.yaml /etc/ekka-desk-host/profiles/
   ```

   Install reads and checks every file there before it changes anything, and its setup step loads each one into the
   gateway. A create later compares your repository's file with the server's, byte for byte. The rules for these files
   are in [Your organization's own connection profiles](#your-organizations-own-connection-profiles).

**Protect your branches on your Git host before the first push.** A push rule cannot tell a force-push or a branch
delete from a normal push: to the server they are the same request. So set those limits where they can be checked,
on GitHub or Bitbucket: protect `main` and your release branches (no force-push, no delete, changes only through a
pull request with a review), and give the push key the smallest scope your Git host has, for only the repositories
the desks work on.

## 5. Install

**Why:** one command sets up the whole server, and running it again changes only what differs.

```sh
sudo ekka-desk-host install
```

It takes no options. A server is a production install, and the organization comes from your sign-in.

**It signs you in first, before it changes anything on the server.** You sign in once, as the person who ran `sudo`,
and you must be an owner or administrator of your organization. A server has no browser, so it prints a link and a
code to open on any computer. The sign-in is kept in your own home on the server, so your own `ekka` commands work
afterwards with no second sign-in (section 8).

- **One organization where you are an owner or administrator:** install uses it and asks nothing.
- **Several:** it lists each one by name, slug and id, and asks for one: `Enter an organization slug or ID:`.
- **Run again while you are still signed in:** it prints `already signed in to EKKA: no sign-in needed` and asks
  nothing.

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
   agent and its desk administration plans. It makes no desk: desks come from your desk file (section 8). It loads each rule file you placed (section 4).
7. Starts three systemd services, `ekka-enclave`, `ekka-gateway` and `ekka-backend`. The Enclave keeps only its own
   identity; your sign-in stays yours, in your home.

When the server is ready for desks, the last line it prints is:

```
ready
```

If a step must wait, install says so and does not print `ready`. Run the same command again: it carries on from
where it stopped.

A server's Enclave, gateway and `desks` agent are production class. EKKA sends production work only to production
Enclaves, and development work only to development ones.

## 6. Check it (optional)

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

## 7. Write the desk file

**Why:** your desks are made from one file your organization keeps in Git. The file says, for each kind of desk, which
image it runs, how big it is, which keys it may use, which repositories it works on, and who may use it.

Start from the starter in [`examples/desks-repo/`](../examples/desks-repo/README.md) (section 4). Keep the file in a
private Git repository of your organization, as `team.toml` at the top of the repository.
Work from your own clone of that repository, on the server, using your own Git access. Changing the file is a change
your organization reviews like any other.

```toml
# The desks of one team. Copy this folder into your own private Git repository, then edit it.
# Two kinds of desk: `developer` may push a branch and open a pull request; `review` can only read.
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

# Each provider is named after its profile. `missing = "prompt"` lets the create ask once, with hidden
# input, for a key the server does not keep yet.
[providers.claude-code]
profile = "ekka:claude-code"
credentials = { api_key = "vault:services/anthropic" }
missing = "prompt"

# EKKA's own GitHub rule: clone and fetch only.
[providers.github]
profile = "ekka:github"
credentials = { api_token = "vault:services/github" }
missing = "prompt"

# Your organization's rule, from rules/github-push.yaml in this repository: also push and open a pull request.
# On Bitbucket, use rules/bitbucket-push.yaml and EKKA's `bitbucket` instead, and delete the file you do not use.
[providers.github-push]
profile = "repo:rules/github-push.yaml"
credentials = { api_token = "vault:services/github-push" }
missing = "prompt"

# The public npm registry, read only. It takes no key.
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
| `[providers.<name>]` `missing` | no | `"prompt"`: when the vault holds no key for this provider's service, the create asks for it once, at a hidden prompt (section 8). Without it, a missing key stops the create, which names the key |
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
in a comment. Keys are typed once, at a hidden prompt, and kept in the Enclave's vault (section 8).

### Check the file before you commit it

`--check` reads the whole file, names every problem with the field it is in, and shows what a create would do. It
records nothing and sends nothing, so you can run it on your own computer or in your pull request's checks:

```sh
ekka desk create -f team.toml --all --check
```

## 8. Make the desks

**Why:** one command, as yourself, makes every desk the file describes, ready to use.

From your clone of the repository, as yourself, with no `sudo`:

```sh
ekka desk create -f team.toml --all
```

You are already signed in: install kept your sign-in in your home (section 5). If you signed out since, run
`ekka login` first. The clone must be over HTTPS: the create names your project by the clone's address.

For each kind in the file, it makes a desk named after the kind, clones that kind's repositories into it (clone only,
never a reset), and gives the kind's `users` access. Everything in the file is checked first, and every refusal is
named in one answer before anything is written.

It asks only for what it does not have yet:

- **One preview and one yes.** Before anything is made, it shows one list: each desk with `add`, `keep: already
  there as the file says` or `refused: <why>`, and for each desk the image, the keys it may use and the hosts those
  keys reach. Then it asks once: make these desks? Answer no and nothing is written. In a script, `--yes` answers it.
- **For an owner or administrator, the same yes also allows what the file needs.** The server starts with a desks
  grant that allows no provider. When the file needs more than the grant allows, the preview lists each missing
  permission line by line, and your yes raises the grant to exactly that before any desk is made: the images, the
  providers and the desk size the file names, never more.
- **The same yes invites the people the file names.** The preview lists each person who is not in your organization
  yet ("These 2 people will be invited by email") and each desk a person gets. An invited person gets their desk at
  their first sign-in. Check the addresses in the preview: a wrong address is an invitation to a stranger.
- **A member is refused by name.** A person who may not issue grants gets `DESK_GRANT_NEEDS_ADMIN` with each missing
  permission listed, and nothing is written. An owner or administrator runs the same command once; after that the
  member's own create fits the grant.
- **One hidden prompt for each key the file needs and the vault does not hold,** where the provider says
  `missing = "prompt"`. The prompts come after the yes, as each desk is made. Each key is asked for once, per
  service, and written to the Enclave's vault once. It is never
  shown, never in the desk, and never sent to EKKA's servers. A key the vault already holds is not asked for again.

For the shipped `claude-code` provider, paste the **full Anthropic API key** from your password manager at the
hidden prompt. The secret starts with `sk-ant-`. Anthropic Console also shows a key ID starting with `apikey_`
and a shortened preview containing `...`. Neither value authenticates a job. If you no longer have the full
secret, [create a key in the intended Anthropic workspace](https://platform.claude.com/docs/en/get-api-key)
and save it before you confirm the desk preview.

For each desk it prints the result of each clone, for example `Repository repos/api: cloned`, and the run whose
receipts record the change. It ends with one line naming what it made, for example `Made 2 desk(s): developer, review.` If one desk fails, it
stops there, says which desks were made and which were not tried, and the same command again makes the rest and
keeps what was made.

Running the same command again changes only what differs in the file. With nothing changed, it changes nothing and
asks nothing. To make one more desk of one kind:

```sh
ekka desk create -f team.toml developer --name acme-dev-2
```

**Changing who may use a desk.** Edit `users` in the file, merge the change, and run the same `--all` again. A person
taken out of `users` loses access to that kind's desks. No install and no service restart is needed.

## 9. Use the desks as yourself

**Why:** each person signs in with their own EKKA account. Nobody needs `sudo` or the Enclave's files.

On the server, as yourself:

```sh
ekka login
ekka desk list
ekka desk logs <desk>
ekka plan run <plan> --input desk=<desk>
```

| Command | What it does |
|---|---|
| `ekka login` | signs you in. An invited person joins the organization by signing in; there is no separate accept step. The administrator who installed is already signed in |
| `ekka desk list` | the desks on this server |
| `ekka desk logs <desk>` | the desk's recent log lines, 200 unless you say `--lines` |
| `ekka plan run <plan> --input desk=<desk>` | starts a job on a desk you are a user of, for example the shared plan `ekka.desk.ask.v1` with `--input question=...`. A desk you are not a user of refuses, by name |

A desk change, and every job on a desk, is a plan run on the server's Enclave, so EKKA checks it at the moment it is
asked for, records it and signs its receipts. Right after your first sign-in the server needs a moment to apply your
access: if the first read says you are not a member of the desk backend's workspace, run it again after a minute.

**Check the first job.** On a desk configured with the example's Claude API key, use the desk name your administrator
assigned to you. For the guide's `developer` desk, run:

```sh
ekka plan run ekka.desk.ask.v1 --input desk=developer --input 'question=Reply with exactly DESK-CHECK-17.'
```

The command prints a run ID. To check the outcome, run `ekka run show <run-id>`. A ready desk means its
creation succeeded. This job also exercises the model connection. If the job fails and the run says the
model provider rejected the configured key, send the **desk name and run ID** to the desk administrator.
Keep the credential in your password manager.

**For the administrator on host 0.2.8 with EKKA 0.6.36:** if a wrong value was saved, repeating
`desk create` keeps that value. This version cannot replace the saved value from the administrator's
server login. For a successful job, this release also has a limit on reading the answer from a member's
login (see [Not in this release](#not-in-this-release)). A completed run confirms execution; verifying the
answer requires seeing the expected text.

When you are done on a shared server, sign out: `ekka logout`.

## 10. Remove it

```sh
sudo ekka-desk-host uninstall            # stops and removes services and programs
sudo ekka-desk-host uninstall --purge    # also every desk, the data and the service users
```

Without `--purge`, the Enclave, its keys, the gateway's state and every desk stay in `/var/lib/ekka-desk-host`, so a
later install picks them up again.

## A server that had an older install

**Why:** an older install leaves one systemd entry behind after it is removed, and a monitor that counts failed
units then reports a healthy server as broken.

After the older install is removed by its own instructions and this guide's install says `ready`, clear that entry:

```sh
sudo systemctl reset-failed ekka-desks-loopback-repair.service
```

It changes only systemd's list of failed units. `systemctl --failed` should then show nothing of EKKA's.

## Your organization's own connection profiles

**Why:** a connection profile (a provider rule) says which programs on a desk may use a key, which hosts they may
reach and what they may do there. The server ships `claude-code`, `codex`, `github` and `bitbucket` (both read only),
and `npm-registries` (the public npm registry, read only, with no key). Your organization keeps its own, such as a
rule that may push to your Git host, named by what it allows.

Keep each rule in the same repository as the desk file, at `rules/<name>.yaml`, written as the files in
[`providers/`](../providers/README.md) are, and name it in the desk file as `repo:rules/<name>.yaml`.

- **The server holds a copy, and the two must be the same bytes.** Put the file in `/etc/ekka-desk-host/profiles/`
  before you install (section 4). The create compares the SHA-256 of your repository's file with the server's and
  refuses a difference (`DESK_PROFILE_DIFFERS`), or a file the server has not loaded (`DESK_PROFILE_NOT_LOADED`).
  `sudo ekka-desk-host status` prints each loaded profile with its SHA-256.
- **The path is from the root of the Git repository**, not from the desk file's folder: `rules/<name>.yaml` directly in
  `rules/`, even when the desk file is in a subfolder.
- A rule is a plain file (a link is refused), at most 64 KiB. Its `id` is its file name, and the name may not be one
  EKKA ships, such as `github`.

## Not in this release

Plainly, these are not part of this release on a Linux server:

- **Talking with a desk (`ekka desk chat`).** It is refused on a server: a conversation needs a door this setup does
  not open. Start work on a desk with `ekka plan run`.
- **Reading the receipts or the answer of a run EKKA placed for you.** `ekka receipts show <run>` works for a run you
  made with a desk command, such as the create. For a job you start with `ekka plan run`, it is refused, and the
  answer stays in the Enclave's own store on the server.
- **Full failure details.** `ekka run show <run-id>` can name the failed step and a reason such as a rejected
  model key. The agent's full error text stays on the server.
- **Running install again after your desks exist.** Once a desk create has raised the desks grant, install ends
  `not ready` ("Host setup keeps existing grants"), with or without a new rule file. Your desks keep working. Place
  every rule file before the first install, and do not upgrade a server that has desks until this is fixed.
- **An install that leaves desks running.** Running install again restarts every desk. Run it when no desk is working.
- **The desk file's `creators`.** It is recorded and not checked: any person allowed to run a desk create can make
  that kind.
- **A person's desk list.** It shows every desk on the server, not only the person's own.
- **The shipped example desk** (`ekka desk create example`).
- **Remote desk reads from a laptop.** The gateway listens on `127.0.0.1` only.
- **Backup and restore.**
- **Project desks, private registries and the discovery window.** A private desk image must already be on the server.
- **Carrying desks and data over from an older install.** An older install is removed first, and its desks are made
  again from the desk file.
