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

If `cosign` says it could not reach `tuf-repo-cdn.sigstore.dev` (for example `HTTP 403`), nothing was installed. Run
the same command again; Sigstore's servers sometimes refuse one request.

## 4. `ekka` comes with the install

**Why:** the server's Enclave is EKKA's own program, and every person on the server uses the same one.

`ekka-desk-host` installs `ekka` into its release folder for the Enclave and links `/usr/local/bin/ekka` to it, so every
person on the server has it. You do not install `ekka` first. It never runs a program as root that it has not checked
first, not even to ask its version: it downloads the `ekka` release this `ekka-desk-host` release pins from get.ekka.ai,
and installs it only when the archive matches the pin, EKKA's release manifest and EKKA's signature for exactly that
version. A newer `ekka` comes with a newer `ekka-desk-host` release. A local build (`--env dev --local-build <dir>`) is
checked by sha256 against `local-build.json` instead, and its `ekka` then runs every `ekka` command the install makes
(sign-in, setup and enrollment as well as the Enclave).

## 5. Customize your desks

**Why:** what your desks are, who uses them and what they may reach is yours to decide, in files your organization
keeps in Git. Do this before install, so install loads your rules on its first run.

1. **Copy the starter.** [`examples/desks-repo/`](../examples/desks-repo/README.md) is a small desks repository: a desk
   file (`team.toml`) with a `developer` desk that may push and a `review` desk that only reads, and a push rule for
   GitHub and one for Bitbucket (`rules/`). Copy the folder into a private Git repository of your organization.
2. **Keep the rule for your Git host,** delete the other, and edit `team.toml`: your project's name, your people and
   your repositories. Section 8 explains every field.
3. **Check and commit.** `ekka desk create -f team.toml <kind> --name <name> --check` reads the file on your own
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

## 6. Install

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
   up, and makes the `desks` agent, its two desk administration plans, its grants and its connection. It makes no
   desk: each desk comes from a desk file, made with `ekka desk create -f <file> <kind> --name <name>`.
8. Signs you out of the Enclave's home. The Enclave keeps only its own identity.

If a step must wait, install says so. Run the same command again: it carries on from where it stopped.
`--no-setup` stops after the machine part (steps 1 to 5). On a server that is not set up yet, no service starts in
step 5: the Enclave waits to be enrolled, the gateway to be registered and the adapter for its configuration, all in
step 7. Install then exits with status 3, naming the first check that waits. Run the same command without
`--no-setup` to finish.

A server's Enclave, gateway and `desks` agent are production class. EKKA sends production work only to production
Enclaves, and development work only to development ones.

## 7. Check it

Install links `ekka-desk-host` onto root's `PATH` (`/usr/local/sbin/ekka-desk-host`), so from now on:

```sh
sudo ekka-desk-host status     # what the server observes, with a reason for each failure
sudo ekka-desk-host doctor     # status, plus live checks that change nothing
systemctl status ekka-enclave ekka-gateway ekka-backend
```

Run `status` and `doctor` as root: the server's keys and the Enclave's files are root's and the service user's
alone, so another user is told to use `sudo` instead of seeing checks it cannot read. Add `--json` for a
machine-readable answer.

**If `status` warns "other logins can control Docker on this server, including desks".** On this server only the
gateway's user, `ekka-gateway`, should be in the `docker` group. A login in that group can control Docker directly. That
means it can reach every desk around EKKA: no grant, no record and no receipt. It is also as strong as root on the
server. The warning counts a login whose primary group is `docker` too, and a group given by a directory service, not
only the names in `/etc/group`.

See who is in the group, and check one login:

```sh
getent group docker
id <login>
```

Take a login out of the group. Leave `ekka-gateway` in it.

```sh
sudo gpasswd -d <login> docker
```

A session that is already open keeps the group until that person signs out of the server. Run `sudo ekka-desk-host
status` again after they do.

## 8. Write a desk file

**Why:** a desk is made from a file your organization keeps in Git. The file says, for each kind of desk, which image
it runs, how big it is, which keys it may use and which repositories it works on.

One file describes one project and any number of desk kinds. It is TOML, with `schema = "ekka.desk/v2"`. Keep it in a
private Git repository of your organization, for example as `desks.toml` at the top of the repository.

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

Here `developer` may push to GitHub through your own profile `github-push`. `review` may only read, through EKKA's
`github` profile, and is smaller.

### The tables

The last column says what `ekka desk create` does with each field in this release. A create prints what it does not
do yet as **Next steps**, after the desk is made.

| Field | Required | What to write | What a create does with it today |
|---|---|---|---|
| `schema` | yes | `"ekka.desk/v2"` | reads the file as this format |
| `project` | yes | a name: 1 to 41 lowercase letters, digits and hyphens, starting with a letter | records it with the desk |
| `[image]` `ref` | yes, unless every kind has its own `image` | `"ekka:desk"`, the desk image this server's install pulled, or an image by digest, `<name>@sha256:<64 hex>` | uses it |
| `[image]` `signed_by` | yes | `"ekka:publisher"` with `ekka:desk`; for your own image, an `https://` address of the workflow that built it | records it, does not verify it |
| `[image]` `registry_credential` | no | `vault:services/<name>` | does not use it yet: a private image must already be on the server |
| `[policy]` `base` | yes | `"ekka:baseline"` | sends the server's baseline policy |
| `[policy]` `read`, `write` | no | leave them empty, `[]` | refuses the file if either has a path |
| `[resources]` `cpus` | yes, unless every kind has its own `resources` | a whole number, 1 to 256 | sets the desk's CPU limit |
| `[resources]` `memory_mib` | as above | 256 to 4194304 | sets the desk's memory limit |
| `[resources]` `max_sessions` | as above | 1 to 32: how many jobs may run on the desk at once | sets it |
| `[grant]` `scope` | yes | `"this-desk"` | the desks agent may run jobs on this desk only |
| `[grant]` `job_agents` | yes | must include `"desks"` | lets the `desks` agent run jobs on the desk; any other agent is not granted |
| `[providers.<name>]` `profile` | yes, for each provider | `"ekka:<name>"` for a profile EKKA ships (`claude-code`, `codex`, `github`, `bitbucket`, `npm-registries`), or `"repo:rules/<name>.yaml"` for your organization's own profile (below) | attaches the provider; checks a `repo:rules/` file against the server's |
| `[providers.<name>]` `credentials` | yes, for each provider | a table of `<credential> = "vault:services/<name>"` (lowercase letters, digits and `-`), or `{}` for a provider that takes no key | names the key kept in the Enclave's vault (step 4 of section 10); a create reuses a kept key and refuses one the vault does not hold unless `missing = "prompt"` |
| `[providers.<name>]` `missing` | no | `"prompt"` | at a terminal, a create asks once for a key the vault does not hold, and keeps it |
| `[desks.<kind>]` | at least one kind | the kind's name: 1 to 41 lowercase letters, digits and hyphens, starting with a letter | you choose the kind when you create a desk |
| `creators` | yes | EKKA sign-in emails | does not check it: anyone who may run the create can make this kind |
| `users` | yes | EKKA sign-in emails | records them, and prints one `ekka desk access add` line for each. It gives nobody access by itself |
| `providers` | yes | names from `[providers]` | attaches them to the desk |
| `image`, `resources` | no | the kind's own tables, written as the project's | used instead of the project's table, the whole table, never field by field |
| `repos` | no | a list of `{ name, url, branch, provider }`. `url` is HTTPS with no user or password in it. `provider` must be in this kind's `providers` | does not clone: prints one `git clone` line for each |
| `ready` | no | a list of `{ command, cwd, timeout_seconds }`. `command` is a list of words, `cwd` an absolute path | does not run them |
| `services` | no | up to 8 of `{ name, command, restart, start_after }`. `command` starts with an absolute path; there is no shell. `restart` is `always`, `on-failure` or `never`. `start_after` is `initialize` | starts them when the desk starts, before any repository is cloned. The image must carry EKKA's desk init (`ekka:desk` does) |

**Name each provider after its profile.** Write `[providers.claude-code]` for `ekka:claude-code`, and
`[providers.github-push]` for `repo:rules/github-push.yaml`. The desks grant lets a provider take its first key only
under its profile's own name. A provider with another name cannot get its first key in this release.

**One Git connection per host in a kind.** A kind may not attach two providers that reach the same Git host. For
example, `developer` above cannot have both `github` and `github-push`.

**The file must not hold a key.** Anything shaped like a key, or a URL with a user or password in it, is refused, also
in a comment. Keys go into the gateway with `ekka desk connect` (section 10), never into the file.

### Your organization's own profiles: `repo:rules/<name>.yaml`

`profile = "repo:rules/github-push.yaml"` names the organization profile `github-push` that this server installed (see
[Your organization's own connection profiles](#your-organizations-own-connection-profiles)). Three rules:

1. **The path is from the root of the Git repository, not from the desk file's folder.** `ekka` finds the repository
   that holds the desk file: the nearest folder, at or above the desk file's folder, that has `.git`. It then reads
   `rules/github-push.yaml` in that folder. So the file must be at `<repository>/rules/<name>.yaml`, directly in
   `rules/`, even when the desk file is in a subfolder. The desk file must be in a Git checkout for this to work.
2. **It must be the server's file, byte for byte.** `ekka` compares the SHA-256 of `rules/<name>.yaml` with the SHA-256
   of `/etc/ekka-desk-host/profiles/<name>.yaml` on the server. One changed byte, such as a different line ending, is
   refused. The easy way is to install the server's file from the same checkout (section 10, step 1).
3. **The server must have loaded it.** Put the file in `/etc/ekka-desk-host/profiles/` and run
   `sudo ekka-desk-host install --env prod --org <organization id>` (the same options as in section 6) first. `<name>` may not be a name EKKA ships, such as `github`.

`rules/<name>.yaml` must be a plain file in plain folders (a link is refused), at most 64 KiB.

### Check the file before you commit it

`--check` reads the whole file, says every problem with the field it is in, and shows what a create would send. It
records nothing, sends nothing and needs no sign-in, so you can run it on your own computer or in your pull request's
checks:

```sh
ekka desk create -f desks.toml developer --name acme-dev-1 --check
```

On a computer that is not the desk server, a `repo:rules/` profile is checked by its name only. The byte check runs on
the server.

The refusals you will meet most:

| You see | What to do |
|---|---|
| `DESK_FILE_INVALID: ... is not valid:` then one line per problem, such as `grant is required`, `desks.review.cpus is an unknown field` or `resources.max_sessions must be from 1 to 32` | Fix each field it names. An unknown field is often a typo or a field in the wrong table |
| `desks.<kind>.providers[N] overlaps another Git connection for <host>` | Attach only one provider for that Git host to the kind |
| `desks.<kind>.repos[N].provider must be attached to this kind` | Add that provider to the kind's `providers` |
| `... must be a credential-free HTTPS Git URL`, or `contains an SSH address` | Use the `https://` address of the repository, with no user or password |
| `... holds something shaped like a key or a URL with credentials` | Take the key out of the file, comments included |
| `DESK_TYPE_UNKNOWN` | The kind is not in the file. The message lists the kinds it has |
| `DESK_NAME_INVALID` | Use 1 to 63 lowercase letters, digits or hyphens for `--name`, starting and ending with a letter or digit |
| `DESK_POLICY_ADDITIONS_UNSUPPORTED` | Leave `policy.read` and `policy.write` empty |
| `DESK_JOB_AGENTS_UNSUPPORTED` | Put `"desks"` in `grant.job_agents` |
| `DESK_RULE_UNREADABLE` | The desk file is in no Git checkout, or `rules/<name>.yaml` is missing, a link, or too large |
| `DESK_PROFILE_NOT_LOADED` | Copy the profile to `/etc/ekka-desk-host/profiles/<name>.yaml` and run `sudo ekka-desk-host install --env prod --org <organization id>` (the same options as in section 6) |
| `DESK_PROFILE_DIFFERS` | The repository's file and the server's file are not the same bytes. The message gives both SHA-256 values |
| `DESK_PROFILE_SHIPPED` | Your rule file has the name of a profile EKKA ships. Use `ekka:<name>`, or rename your file |
| `DESK_PROVIDER_NOT_FROM_PROFILE` | A provider of that name exists but was made from another profile. Name the provider after its profile |
| `DESK_IMAGE_UNRESOLVED` | `ekka:desk` means this server's installed image. Create on the server |
| `DESK_FILE_UNREADABLE` | The file is a link or a folder, or the user running `ekka` cannot read it (section 9) |

## 9. Put the desk file on the server

**Why:** the desk file is read on the server, by the Enclave's service user `ekka`. That user cannot read your home
folder, and it should not hold a key that can change your repository.

Keep a read-only clone of the repository in a folder of its own that `ekka` owns, with a deploy key only `ekka` can
read. This example uses `/var/lib/acme-desks`. Run these commands from a folder `ekka` can enter, such as `/`.

1. Make the folder and a key for it:

   ```sh
   cd /
   sudo install -d -o ekka -g ekka -m 0700 /var/lib/acme-desks
   sudo -u ekka ssh-keygen -t ed25519 -N '' -C 'acme desks, read only' -f /var/lib/acme-desks/deploy-key
   sudo cat /var/lib/acme-desks/deploy-key.pub
   ```

2. In your Git host's settings for that one repository, add the public key as a deploy key (also called an access
   key). Give it **read access only**.

3. Trust the Git host's key, then clone the repository as `ekka`, with the deploy key:

   ```sh
   sudo -u ekka sh -c 'ssh-keyscan -t ed25519 git.example.com > /var/lib/acme-desks/known_hosts'
   sudo -u ekka ssh-keygen -lf /var/lib/acme-desks/known_hosts
   ```

   Compare the `SHA256:` fingerprint it prints with the one your Git host publishes (GitHub, Bitbucket and GitLab each
   list theirs in their documentation). Go on only if they are the same. Then:

   ```sh
   sudo -u ekka git clone \
       --config core.sshCommand='ssh -i /var/lib/acme-desks/deploy-key -o IdentitiesOnly=yes -o UserKnownHostsFile=/var/lib/acme-desks/known_hosts -o StrictHostKeyChecking=yes' \
       git@git.example.com:acme/desks.git /var/lib/acme-desks/repo
   ```

4. To take a newer version of the file later:

   ```sh
   sudo -u ekka git -C /var/lib/acme-desks/repo pull --ff-only
   ```

The desk file is now `/var/lib/acme-desks/repo/desks.toml`, and its `rules/` folder is
`/var/lib/acme-desks/repo/rules/`. Always give `ekka desk create -f` this absolute path.

## 10. Make desks and give people access

**Why:** connecting keys and making desks change what the server's desks can do, so EKKA runs each one as a governed
plan on the server's Enclave, checked and recorded.

**Who runs these commands today.** In this release, `ekka desk connect` and `ekka desk create` work only as the
server's Enclave user, `ekka`, in the Enclave's own EKKA home. Run as yourself, `ekka desk connect` says
`CONNECT_NEEDS_ENCLAVE`, and `ekka desk create` says "this machine is not set up as an Enclave yet". Making desks and
connecting keys as yourself comes in a later release.

So you sign in once in the Enclave's home, as an owner or administrator of the organization, do the steps below, and
sign out. Install signed you out of that home at its end (section 6, step 8), so you sign in again here. Do not stay
signed in: while you are, the Enclave's user acts as you.

Define this short helper in your shell. Use the same value for `EKKA_ENV` that you gave install's `--env`:

```sh
cd /
enclave_ekka() {
    sudo -u ekka env EKKA_HOME=/var/lib/ekka-desk-host/enclave EKKA_ENV=prod \
        SSL_CERT_FILE=/var/lib/ekka-desk-host/tls/ca-bundle.crt \
        /opt/ekka-desk-host/current/bin/ekka "$@"
}
```

It runs this server's `ekka` as the `ekka` user, in the Enclave's home, for your EKKA environment, and trusts the
server's own certificate authority for the gateway.

1. **Install your own profiles first, if the file names any.** For each `repo:rules/<name>.yaml` in the desk file,
   install the server's copy from the same checkout, so the bytes are the same. Then run install again:

   ```sh
   sudo install -d -m 0755 /etc/ekka-desk-host/profiles
   sudo install -m 0644 /var/lib/acme-desks/repo/rules/github-push.yaml /etc/ekka-desk-host/profiles/
   sudo ekka-desk-host install --env prod --org <organization id> --admin-email <your address>   # as in section 6
   sudo ekka-desk-host status
   ```

   A new profile is something for install to set up, so install asks you to sign in once more and mails the link
   to `--admin-email`. Open it once and wait.

   Install then loads the profiles and **stops on purpose**: it says `Host setup keeps existing grants`, and `status`
   says `not ready` (`server_setup`). A new profile widens what desks may use, and setup never widens the desks grant
   by itself. You review and approve that change in step 3, and the last step finishes setup.

   `status` lists `organization profile: github-push (sha256 ...): loaded`. The rules for these files are in
   [Your organization's own connection profiles](#your-organizations-own-connection-profiles).

2. **Sign in, in the Enclave's home.** With `--email` EKKA mails a sign-in link to that address; open it once and
   confirm the code it prints. Start only one sign-in and wait for it: each address gets a few sign-in emails an hour.

   ```sh
   enclave_ekka login --email <your address>
   enclave_ekka org list
   ```

   If your organization is not the active one, switch to it with `enclave_ekka org switch <slug>`.

3. **Update the desks grant.** The desks grant says which providers, images and limits the server's desks may use. It
   must name each profile before that profile's first key is accepted:

   ```sh
   enclave_ekka desk grant show
   enclave_ekka desk grant update
   ```

   `update` shows the differences and asks you to confirm.

4. **Keep each key in the Enclave's vault and connect its provider.** One command per provider, named as in the
   desk file, with the vault name that the desk file's `credentials` line uses. `ekka` asks for the key with hidden
   input, keeps it in the Enclave's vault under that name, and then sends the desk backend its working copy through a
   governed write. It never takes a key as a command argument.

   ```sh
   enclave_ekka desk connect                                                    # the kinds of connection it knows
   enclave_ekka desk connect claude-code --vault services/anthropic             # asks once for the Anthropic key
   enclave_ekka desk connect github-push --vault services/github-push           # asks once for the Git host token
   enclave_ekka desk connect npm-registries                                     # takes no key, asks for nothing
   enclave_ekka desk connections
   ```

   It says `Key kept in the Enclave vault as vault:services/<name>; the desk backend holds its working copy`. The
   kept key stays in the vault: another desk, or the same provider again after a restart, uses it without asking.
   Sending a kept key again needs no typing: run the same `connect ... --vault` line. To replace a kept key, run
   `enclave_ekka desk key set services/<name>`; it names each provider that still holds the old one.

   You can also skip this step: `ekka desk create -f` (step 6) asks once, at a terminal, for each key the vault does
   not hold yet when the provider says `missing = "prompt"` in the desk file, keeps it, and sends it. Without
   `missing = "prompt"`, or with nobody at the terminal, a missing key refuses the create before anything is written
   (`DESK_KEYS_MISSING`), naming every missing key.

   A provider must be named after its profile (section 8). A key must be one line of printable characters, at most
   8 KB.

5. **Check the grant again.** If `show` says the grant needs an update, run `update`:

   ```sh
   enclave_ekka desk grant show
   ```

6. **Check, then create the desk.** Choose the kind from the file and a name for the desk:

   ```sh
   enclave_ekka desk create -f /var/lib/acme-desks/repo/desks.toml developer --name acme-dev-1 --check
   enclave_ekka desk create -f /var/lib/acme-desks/repo/desks.toml developer --name acme-dev-1
   ```

   The create checks the file again, then runs one governed plan that makes the desk with the kind's image, limits,
   providers and services. Then it lets the `desks` agent run jobs on the new desk (`Jobs: this desk may run work`).

   After that it prints **Next steps**: what the file declares and this release does not do yet. Read them. They
   include a `git clone` line for each repository, an `ekka desk access add` line for each of the kind's `users`, and
   a list of what was not applied.

   If the create is refused because the desks grant does not allow a provider, the message says what to do: update
   the grant, connect the provider if it is missing, and create again.

   A desk name is used once. To change a desk's kind or file, create it under a new name.

7. **See the desk:**

   ```sh
   enclave_ekka desk list
   enclave_ekka desk status acme-dev-1
   ```

8. **Give people access to named desks.** Each person must already be a member of your organization. Name every desk
   the person may run jobs on, with one `--desk` for each:

   ```sh
   enclave_ekka desk access add dev@example.com --desk acme-dev-1
   enclave_ekka desk access add reviewer@example.com --desk acme-review-1 --desk acme-dev-1
   enclave_ekka desk access list
   ```

   **The list replaces the person's earlier list.** If a person already runs jobs on `acme-dev-1` and you now give
   them `acme-review-1`, name both. `ekka desk access remove <email>` takes away all of their access.

   The `--desk` list decides where a person may run jobs. Reading desks (`ekka desk list`, `ekka desk logs`) covers
   every desk on this server.

   **Let another agent run jobs on a desk.** A create lets only the `desks` agent run jobs on the new desk
   (`job_agents = ["desks"]`). A plan owned by any other agent is refused with `desk_not_granted`, and the refusal
   names the gate. Grant that agent `job.run` on that one desk, for as long as it needs it:

   ```sh
   ekka gate grant add --agent <agent code> --type job --instance <the Enclave's Job gate> \
       --resource desks/acme-dev-1 --capability job.run --ttl 604800 --no-fingerprint
   ```

   `ekka gate list` names the Enclave's Job gate (it ends in `Job`). The command prints how to revoke the grant.

9. **Finish on the server, while you are still signed in.** Run install with the same options. It uses your sign-in
   in the Enclave's home, so it sends no new email. It finishes setup with the grant you approved, makes the gateway's
   members the people you granted, and signs you out of the Enclave's home at its end, whatever happens:

   ```sh
   sudo ekka-desk-host install --env prod --org <organization id> --admin-email <your address>   # as in section 6
   sudo ekka-desk-host status
   ```

   `status` says `ready`.

10. **If you stop before step 9,** sign out of the Enclave's home yourself, so the Enclave's user stops acting as you:

    ```sh
    enclave_ekka logout
    ```

From now on, each person uses the desks as themselves (section 11).

## 11. Use the desks as yourself

**Why:** each person signs in with their own EKKA account. Nobody needs `sudo` or the Enclave's files to read desks.

Who may use the server's desks is decided in EKKA, not on the server. An owner or administrator of the organization
grants a member, from any computer signed in to EKKA whose desk backend is this server's. Name every desk the person
may run jobs on, with one `--desk` for each:

```sh
ekka desk access add colleague@example.com --desk acme-dev-1 --desk acme-review-1   # a member of your organization
ekka desk access remove colleague@example.com                                       # takes it all away
```

The `--desk` list replaces the person's earlier list, so name the desks they already have too. Granting the same list
again changes nothing. The list decides where the person may run jobs; reading desks covers every desk on this server.

The server follows on its next `sudo ekka-desk-host install --env prod --org <organization id>` (the same options as in section 6): the gateway's members become exactly the Enclave, the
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

When you are done on a shared server, sign out: `ekka logout`. A session left in your home on the server stays
signed in until it expires.

## 12. Remove it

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

2. Run `sudo ekka-desk-host install --env prod --org <organization id>` (the same options as in section 6) again. It reads and checks every file before it changes anything. If one is not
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

- **Connecting keys and making desks as yourself.** `ekka desk connect` puts a key in the gateway, and `ekka desk
  create -f` makes a desk from a desk file. In this release both run only as the server's Enclave user, in the
  Enclave's home ([section 10](#10-make-desks-and-give-people-access)). A later release lets an owner or administrator
  run them as themselves.
- **Parts of a desk file a create does not apply yet.** It does not clone `repos`, run `ready` commands, check
  `creators`, use `registry_credential`, or add to the policy (`policy.read` and
  `policy.write` must be empty). Only the `desks` agent may run jobs on a desk. The create prints these as next steps.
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
