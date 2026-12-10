# Commands

[Back to the start](../README.md)

A server runs two programs: `ekka-desk-host` sets up the machine, and `ekka` does everything else. Add `--help` to any
command for every option.

## `ekka-desk-host`

It acts as root only from its root-owned copy, `/usr/local/libexec/ekka-desk-host/ekka-desk-host`
([how to place it](SERVER.md#3-place-ekka-desk-host)). In this table, `ekka-desk-host` means that path.

| Command | What it does |
|---|---|
| `sudo ekka-desk-host install` | Install on a prepared server. Sign in when prompted and choose your organization. See the [notes on existing desks](SERVER.md#coming-in-later-releases) before running it again. |
| `sudo ekka-desk-host status` | Read the host checks and the reason for each failure. Add `--json` for structured output. |
| `sudo ekka-desk-host doctor` | Run the host checks and live diagnostics. |
| `sudo ekka-desk-host uninstall` | Stops and removes the services and programs. Keeps the Enclave, its keys, the gateway's state and every desk. |
| `sudo ekka-desk-host uninstall --purge` | Also removes every desk, the data, the records, the logs and the two service users. |
| `ekka-desk-host version` | Its version. |

## Sign in

Each person runs these as themselves. Nobody needs `sudo`.

| Command | What it does |
|---|---|
| `ekka login` | Sign in to EKKA. |
| `ekka whoami` | Check the signed-in email and organization. For normal server sign-in, follow the [developer walkthrough](SERVER.md#9-use-the-desks-as-yourself). |
| `ekka desk backend show` | Which desks server your `ekka` uses, and how you sign in there. |
| `ekka desk login` | Get an EKKA desk pass for the server's gateway. |
| `ekka desk logout` | Remove your desk pass. |

## Desks

A desk change runs a workflow through the server's Enclave, so EKKA checks it and records it. `status` and
`policy show` run `ekka.desk.read.v2`. `create`, `delete`, `stop`, `start`, `policy set`, `allow`, `deny` and
`disconnect` run `ekka.desk.write.v2`. Only an organization owner or administrator may run either workflow. Each
workflow calls the API gate of the Enclave its run is placed on, so one pair serves every desk server of the
organization. The backend adapter then checks each change against the server's limits: the allowed image,
policy and providers.

| Command | What it does |
|---|---|
| `ekka desk list` | The desks on the server. |
| `ekka desk status <name>` | The desk's live state. While a change is still running, it says so. |
| `ekka desk logs <name> [-f]` | A desk's recent log lines; `-f` follows them. |
| `ekka desk create -f team.toml --all` | Preview and create the desks in the file and assign their users. |
| `ekka desk stop <name>` | Stop a desk. Its files stay. |
| `ekka desk start <name>` | Start it again, and wait until it is ready. |
| `ekka desk delete <name>` | Delete a desk and its work folder. |

Use `desk create` after install to make the first desk. Commands that require the Enclave’s local desk records, including `desk delete` on 0.6.37 and earlier, are unavailable from a named server login.

`ekka desk show <name>` (a desk's pins and required grant) and `ekka desk repin <name>` (approve the desk now holding
a name, after it was replaced or its policy changed) read and write the Enclave's own desk records, in its home on
the server. In this release, only the Enclave's service user can reach them.

## What a desk may reach

| Command | What it does |
|---|---|
| `ekka desk policy show <name>` | The desk's policy in plain words. |
| `ekka desk policy check <file>` | Check a policy file exactly as `ekka desk create` reads it. |
| `ekka desk policy set <name> <file>` | Replace a live desk's policy. |
| `ekka desk allow <name> --program <path> --host <host>` | Let one program reach one host. Add `--read-only`, `--port`, `--path` to narrow it. |
| `ekka desk deny <name> --program <path> --host <host>` | Stop one program reaching one host. |

A policy change never happens while a job runs on that desk. After a change, work on that desk waits until the new
policy is approved with `ekka desk repin <name>`.

## Keys

A *provider profile* says which programs on a desk may use a key, and which hosts the key may be sent to.

| Command | What it does |
|---|---|
| `ekka desk profile list` | The kinds of connection the server knows (`claude-code`, `github`, ...). |
| `ekka desk profile show <profile>` | One profile in plain words: the key it takes, which programs may use it, which hosts it reaches. |
| `ekka desk connections` | The keys your desks may use. Names only, never values. |
| `ekka desk disconnect <name>` | Detach a key from every desk that uses it. |

The [create step](SERVER.md#8-make-the-desks) accepts a missing key through a hidden prompt.
From EKKA 0.6.37, an organization owner or administrator replaces a saved key from their own login on the server with `ekka desk key set services/<service>` (see [Replacing a saved key](SERVER.md#8-make-the-desks)); EKKA 0.6.36 and earlier cannot.

## Files on a desk

Nothing runs in a desk outside EKKA, and nothing copies files into or out of one.

| Command | What it does |
|---|---|
| `ekka desk upload <name> <local> [<folder>]` | Refused. Put the files in the repository the desk clones. |
| `ekka desk download <name> <path> [<folder>]` | Refused. |
| `ekka desk shell <name> [-- <command>]` | Not a command: `ekka` answers "unrecognized subcommand". To work with a desk's agent, run a workflow whose job step names the desk. |

## Workflows, grants and records

Work on a desk is a *workflow*: steps EKKA checks, runs on your Enclave, and signs. In commands and files it is
called a `plan`.

| Command | What it does |
|---|---|
| `ekka plan list` | Workflows visible to your account. EKKA checks permission when you start work. |
| `ekka plan run <plan> --input <key>=<value>` | Run a workflow and wait for it. |
| `ekka plan validate <file>` | Check a workflow file; prints any grant it still needs. |
| `ekka plan create <file>` | Create a workflow from a file. |
| `ekka gate grant list` | The grants your organization has issued. |
| `ekka gate grant revoke <id>` | Take one back. |
| `ekka decide list` | The decisions waiting on you. |
| `ekka decide answer <id>` | Answer one. `ekka decide show <id>` first shows everything about it. |
| `ekka run list` | What your organization has run, newest first. |
| `ekka run show <id>` | EKKA's recorded decisions for one run. |
| `ekka receipts list` | Recent runs with a signed record. |
| `ekka receipts show <run>` | What EKKA recorded for one run, in plain words. |
| `ekka receipts verify` | Check that nothing in the signed record was changed after the fact. |

## A run's answer

`ekka run show --output <run-id>` shows a run's answer from the Enclave's own store. That store is on the server, and
only the Enclave's service user can read it. Reading it as a person is not in this release
([Coming in later releases](SERVER.md#coming-in-later-releases)). This setup serves no downloads to laptops
([No remote door](OPERATIONS.md#no-remote-door)).
