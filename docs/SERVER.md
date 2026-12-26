# A server for your team

[Back to the start](../README.md)

**Already have a desk?** Go straight to [Use the desks as yourself](#9-use-the-desks-as-yourself).
You need your own SSH login, your EKKA account, and the name of the desk your administrator assigned to you.

**Setting up a new server?** This walkthrough covers host 0.2.12 with EKKA 0.6.40. It takes you from a fresh Ubuntu machine to one desk named `developer`.
You need sudo on the server and an owner or administrator account in your EKKA organization.
Have the developer's EKKA email, a private Git repository for your desk file, and a full Anthropic API key ready.
The example runs one Claude job without cloning any application code.

| Stage | What you should see |
|---|---|
| [Prepare the server and desk file](#1-choose-the-machine) | A named SSH login for each person and a desk file naming the developer |
| [Install the host](#5-install) | The installer ends with `ready` |
| [Create the desk](#8-make-the-desks) | `Made 1 desk(s): developer` and a line confirming who received access |
| [Try a job as the developer](#9-use-the-desks-as-yourself) | A run ID, its outcome, and the answer read with `ekka run show --output` |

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

This places the latest stable release and prints its version. To reproduce this walkthrough with host 0.2.12, append `-s -- --version 0.2.12` after `sudo sh`. It checks the release's sha256 and its signature by
this repository's release workflow before it places the program, and ends with `Next: sudo ekka-desk-host install`.
The script is public: read it first if you like,
or place by hand with the block in [host/README.md](../host/README.md#on-a-linux-server), which makes the same
checks. Run from anywhere else, the program refuses to act as root and prints the command.

The same command links `/usr/local/sbin/ekka-desk-host` to the placed program. That folder is on sudo's path, so
every later command is the short `sudo ekka-desk-host ...`. If something else already has that name, the placement
stops and says so; move it aside and run the command again.

If `cosign` says it could not reach `tuf-repo-cdn.sigstore.dev` (for example `HTTP 403`), nothing was installed. Run
the same command again; Sigstore's servers sometimes refuse one request.

## 4. Customize your desks

Copy [the one-desk example](../examples/first-desk/team.toml) into your team's private Git repository as
`team.toml`. Change `admin@example.com` to your EKKA email and `dev@example.com` to the developer's EKKA email.
Keep the secret in your password manager. The file holds only its vault name.

Commit the file and clone your repository over HTTPS on the server. Keep a terminal in that checkout for the
desk create step. The example uses the shipped Claude provider and needs no custom rules.

<details>
<summary>Setting up desks that clone or push to GitHub or Bitbucket?</summary>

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

</details>

## 5. Install

Run this once on the prepared server. It installs Docker if needed, installs EKKA and OpenShell, and asks you to sign in.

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

<details>
<summary>What the installer puts on the server</summary>


1. Adds Docker Engine when it is missing, from Docker's signed packages.
2. Makes two service users. `ekka` runs the Enclave and the backend adapter. `ekka-gateway` runs NVIDIA's gateway,
   and only it may use Docker.
3. Installs the programs, each checked against its pinned sha256: NVIDIA's OpenShell gateway, EKKA's backend adapter
   and `ekka`. `ekka` is checked against EKKA's release manifest and EKKA's signature for exactly the pinned version
   before anything runs it. `/usr/local/bin/ekka` becomes a link to it, so every person on the server has it.
4. Pulls the desk image by the digest pinned in [`deploy/pins.json`](../deploy/pins.json).
5. Makes the installation's own certificate authority and the gateway's certificate, for `127.0.0.1` only.
6. Enrolls the Enclave in your organization, registers the gateway with EKKA and sets it up, and makes the `desks`
   agent and its desk administration workflows. It makes no desk: desks come from your desk file (section 8). It loads each rule file you placed (section 4).
7. Starts three systemd services, `ekka-enclave`, `ekka-gateway` and `ekka-backend`. The Enclave keeps only its own
   identity; your sign-in stays yours, in your home.

</details>

**The installation is ready for desks when the last line reads**

```
ready
```

If the initial installation stops before any desk exists, read the reason and correct it before retrying.
Rerunning install restarts desks. On host 0.2.9 and earlier it can also end `not ready` after a desk grant has been raised; host 0.2.10 keeps that grant (see [Upgrades](OPERATIONS.md#upgrades)).
For an existing server, start with the status check below.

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

From the server checkout containing `team.toml`, check the file before applying it:

```sh
ekka desk create -f team.toml --all --check
```

For the one-desk example, check that the proposed name is `developer`, the provider is `claude-code`, and
the user is the teammate you intend to invite. Correct any file or email errors before continuing.

<details>
<summary>Full two-desk example and field reference</summary>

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
| `[grant]` `job_agents` | yes | the agents whose workflows may run jobs on the desks: 1 to 16 agent codes, each once. `"desks"` is your organization's own desks agent; `ekka desk ask` and `ekka desk chat` are its workflows |
| `[providers.<name>]` `profile` | yes, for each provider | `"ekka:<name>"` for a rule EKKA ships (`claude-code`, `codex`, `github`, `bitbucket`, `npm-registries`), or `"repo:rules/<name>.yaml"` for your organization's own rule (below) |
| `[providers.<name>]` `credentials` | yes, for each provider | a table of `<credential> = "vault:services/<name>"`, or `{}` for a provider that takes no key. One key per service: providers that share a service share its key |
| `[providers.<name>]` `missing` | no | `"prompt"`: when the vault holds no key for this provider's service, the create asks for it once, at a hidden prompt (section 8). Without it, a missing key stops the create, which names the key |
| `[desks.<kind>]` | at least one kind | the kind's name: 1 to 41 lowercase letters, digits and hyphens, starting with a letter |
| `creators` | yes | EKKA emails of the intended creators. Version 0.2.12 records this field; the desk grant controls who can create a desk. |
| `users` | yes | EKKA sign-in emails of the people who may use desks of this kind |
| `providers` | yes | names from `[providers]` |
| `image`, `resources` | no | the kind's own tables, written as the project's; used instead of the project's table, the whole table |
| `job_agents` | no | the kind's own list, written as the project's; used instead of the project's list, the whole list (from EKKA 0.6.39) |
| `repos` | no | a list of `{ name, url, branch, provider }`. `url` is HTTPS with no user or password in it. `provider` must be in this kind's `providers` |

**Name each provider after its rule.** Write `[providers.claude-code]` for `ekka:claude-code`, and
`[providers.github-push]` for `repo:rules/github-push.yaml`.

**One Git connection per host in a kind.** A kind may not attach two providers that reach the same Git host. For
example, `developer` above cannot have both `github` and `github-push`.

**Who may run jobs on a desk.** A workflow belongs to an agent, and it can run a job on a desk only when that agent
holds a job grant on the desk. The create gives that grant to the agents in `job_agents`, and to no other agent.
Most desks name `"desks"`, so that `ekka desk ask` and `ekka desk chat` work on them. A desk that should run only
the workflows of one agent names that agent in its kind, and leaves `"desks"` out:

```toml
[desks.checks]
creators = ["admin@example.com"]
users = ["admin@example.com"]
providers = ["github"]
job_agents = ["desk-check"]   # only this agent's workflows run jobs here
```

On that desk `ekka desk ask` is refused with `desk_not_granted`, for every user. The create says what it did:
`Jobs: this desk may run work for desk-check (added).` It ends no grant. If another agent already holds a job grant
on the desk, the create names it and prints the command an owner or admin ends it with. An agent code your
organization does not have stops the create after the desk is made, with `DESK_JOBS_NOT_GRANTED`, and no agent is
granted; correct the file and run the same command again. Before EKKA 0.6.39 the list had to include `"desks"`, and
only that agent was granted.

**The file never holds a key.** Anything shaped like a key, or a URL with a user or password in it, is refused, also
in a comment. Keys are typed once, at a hidden prompt, and kept in the Enclave's vault (section 8).

</details>

## 8. Make the desks

From the same checkout, run as yourself:

```sh
ekka desk create -f team.toml --all
```

1. **Review the preview.** For the one-desk example, expect `developer  add`, provider `claude-code`, and the
   developer's EKKA email. Check invitations and any permissions EKKA needs to add. Type `yes` when they match.
2. **Enter the model key.** At the hidden prompt, paste the full API key from the Anthropic Console, from your
   password manager. Do not paste the key's ID (it starts with `apikey_`), the Console's shortened preview (it
   contains `...`), or a Claude sign-in or seat token. None of those authenticates a job. EKKA does not check that the
   key is right when you paste it: a wrong one is accepted here, and the first job then fails with "the model provider
   rejected the configured key". If you need a new secret, [create a workspace key](https://platform.claude.com/docs/en/get-api-key).
   EKKA asks once for a missing key and stores it in the Enclave's vault on your server.
3. **Check the result.** Expect `Made 1 desk(s): developer` and a `People:` line confirming access.
   If your team file also configures repositories, check the clone result for each one.
4. **Hand the desk to the developer.** Give them the SSH address, EKKA organization, desk name, a contact for problems,
   and the link to [section 9](#9-use-the-desks-as-yourself). Copy that link from the page you are reading now, so the
   developer follows the same version of this guide. For example: “Alex, SSH to `alex@desks.example.com`, sign in to
   the `acme` organization, and use `developer`. Follow the four steps at <the section 9 link>. If a step fails, send
   me the message.”

If EKKA reports `DESK_GRANT_NEEDS_ADMIN`, an organization owner or administrator needs to approve the
permissions listed in the preview.

**Replacing a saved key.** A key that was entered wrongly, has expired, or must be rotated is replaced by an
organization owner or administrator, from their own login on the server, with EKKA 0.6.37 or later:

```sh
ekka desk key set services/<service>
```

`<service>` is the key's name in the desk file, the part after `services/`. Paste the new key at the hidden prompt.
EKKA gives it to every provider that uses that key and prints one line for each:

| Line | Meaning |
|---|---|
| `provider <name>: updated` | that provider now has the new key |
| `provider <name>: already current` | that provider already had this key; nothing changed |
| `provider <name>: failed <code> (retry: ekka desk key set services/<service>)` | that provider still has the old key |

The command succeeds only when every provider has the new key. If one failed, run the same command again with the
same key: it updates only the providers that still have the old one. A member who is not an administrator is
refused before the key is asked for. On EKKA 0.6.36 and earlier, a saved key cannot be replaced from a login on the server.

Running the same command again changes only what differs in the file. With nothing changed, it changes nothing and
asks nothing. To make one more desk of one kind:

```sh
ekka desk create -f team.toml developer --name acme-dev-2
```

**Changing who may use a desk.** Edit `users` in the file, merge the change, and run the same `--all` again. A person
taken out of `users` loses access to that kind's desks. No install and no service restart is needed.

## 9. Use the desks as yourself

These steps let you ask the agent on your desk a question and read its answer. Reading the answer needs EKKA 0.6.37 or
later; on 0.6.36 and earlier you can run the job and check its status, and the answer text stays in the Enclave.

**Once per organization, an administrator** adds the question workflow and its prompt. The two files and the seven
commands are in [`examples/ask-a-desk`](../examples/ask-a-desk/README.md).

Your administrator gives you an SSH address, the EKKA organization, and a desk name. The examples below use
`alex@desks.example.com` and a desk named `developer`. Substitute your own values.

**1. Sign in.** From your computer:

```sh
ssh alex@desks.example.com
```

In that SSH session, run:

```sh
ekka login
ekka whoami
```

Check your EKKA email and organization. If the organization differs, use `ekka org switch` with the name
your administrator gave you. Your personal login can also say it runs no Enclave. The server's service
runs the Enclave for you.

**2. Find your desk.**

```sh
ekka desk list
```

Look for `desks/developer ready`. The list can also show other desks on this server. Use the desk assigned
to you. If access was just granted and the backend refuses the first read, wait one minute and retry.
If it still refuses, give the administrator your EKKA email, organization, and assigned desk name.

**3. Ask one question.** On the example's Claude desk, ask for a reply you can recognize:

```sh
ekka plan run ekka.example.desk.question.v1 --input desk=developer --input 'question=Reply with exactly DESK-CHECK-17.'
```

EKKA prints a run ID and waits for an outcome. Keep the full ID. A question usually takes 15 to 30 seconds. To
check later, type `ekka run show` followed by the ID. Its step line says `ask_result=answered`, or
`ask_result=context_missing` when what the question needed is not on the desk.

| What you see | What to do |
|---|---|
| EKKA refuses to start the workflow | Send the exact refusal, organization, desk name, and workflow name to the administrator. Check for a run ID before retrying. If the workflow is not found, the administrator has not added it yet. |
| The run failed and the reason names a rejected model key | Give the administrator the desk name and run ID. They replace the key (section 8). |
| The run completed | Read the answer (step 4). |

**4. Read the answer.**

```sh
ekka run show --output <run-id>
```

Use the full run ID. For the question above, it prints exactly `DESK-CHECK-17`. A run with no answer, such as a
failed one, says so and prints nothing.

Anyone who may use a desk can read the answers of every run on it, not only their own. A person without access to
that desk is refused, even an organization owner. Use separate desks for work others must not read.

When you finish using a shared server, run `ekka logout`.

## 10. Remove it

For decommissioning, follow [Remove the server’s desks](OPERATIONS.md#remove-the-servers-desks).
That page explains which command preserves the desks and which permanently deletes them.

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

## Coming in later releases

These are on the way for Linux servers. Where this release already has another way to do it, it is shown:

- **Talking with a desk (`ekka desk chat`).** It is refused on a server: a conversation needs a door this setup does
  not open. Start work on a desk with `ekka plan run`.
- **Reading the receipts of a run EKKA placed for you.** `ekka receipts show <run>` works for a run you made with a
  desk command, such as the create. For a job you start with `ekka plan run`, it is refused. Its answer is readable
  with `ekka run show --output` (section 9).
- **Full failure details.** `ekka run show <run-id>` can name the failed step and a reason such as a rejected
  model key. The agent's full error text stays on the server.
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
