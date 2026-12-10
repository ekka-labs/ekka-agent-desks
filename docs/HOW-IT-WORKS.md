# How it works

[Back to the start](../README.md)

NVIDIA OpenShell runs agents in sandboxes and holds every program and network call to a policy. EKKA adds what a company needs on top: who may run which work, where the keys live, and a record that shows any tampering.

## The parts

```mermaid
flowchart LR
  P["Your people<br/>set up, grant, approve"] -->|"desk pass"| G
  subgraph M["Your machine or server"]
    G["NVIDIA OpenShell<br/>gateway, holds keys"] -->|asks first| E["EKKA<br/>Enclave"]
    E -->|runs approved work| D1["code-desk<br/>code agent"]
    E -->|runs approved work| D2["ops-desk<br/>ops agent"]
  end
  E <-->|"allowed? signed"| C["EKKA cloud"]
  D1 -->|"allowed hosts only"| I(("model,<br/>GitHub"))
```

The roles are simple. **People** set desks up, connect the company's keys, give permissions and approve decisions. **Agents** do the work on the desks, and only through EKKA.

| Part | What it is | Where it runs |
|---|---|---|
| **Desk** | A workspace OpenShell isolates for one agent's job, with the repositories it needs. The agent works here, and only here. | your machine |
| **Gateway** | NVIDIA's OpenShell gateway. It creates desks, holds your keys and enforces each desk's network policy. | your machine |
| **Enclave** | EKKA's counterpart on your machine, there to keep your data private. It carries out the work EKKA's cloud allowed, holds secrets in its own vault, and answers OpenShell before every action that matters. | your machine |
| **EKKA cloud** | Decides: checks each step of a workflow against your grants, keeps the prompts, and signs the record. It never needs your code or your keys. | EKKA |
| **Desk pass** | A short-lived pass EKKA issues to a person for one gateway. It is how a person signs in to the gateway; there is no password store on your machine. | EKKA |

Your code, provider keys and answers stay on your server. The agent shares code context with the model provider you choose. EKKA's cloud handles what governs the work: the workflow and the inputs that start it, decisions, and the signed record.

## Every OpenShell action EKKA checks

OpenShell lets an outside service approve or refuse an action before it happens (an *interceptor*). EKKA is that service. If the Enclave is not running, every action EKKA checks is refused: no action can skip the check.

| OpenShell action | What EKKA does |
|---|---|
| Create a desk | Only a desk change run through EKKA (`ekka desk create`). A create made directly at the gateway is refused, whoever signed in, and the refusal is recorded. Refused for the Enclave's machine identity: the Enclave runs work on desks, it never makes them on its own. Recorded. |
| Delete a desk | Allowed for a desk change run through EKKA (`ekka desk delete`), recorded. Refused for the Enclave's machine identity. |
| Change a desk's policy | Only a desk change run through EKKA, with a complete and valid policy. Never the desk itself, never the Enclave's machine identity, never while a job runs on that desk. Recorded. |
| Propose a policy change from inside a desk | Telemetry is allowed; any proposed change is refused. |
| Attach a key to an existing desk | EKKA decides, for that exact key: yes, no, or wait for a person's decision. Never while a job runs. Recorded. |
| Detach a key | Never while a job runs. Recorded. |
| Add, change or remove a key | Never while a job runs. Recorded. |
| Add or change a provider profile | Every host in it must be enforced, never audit-only. Never while a job runs. Recorded. |
| Remove a provider profile | Never while a job runs. Recorded. |
| Open an SSH session into a desk | Refused: another way into the desk. |
| Expose a service from a desk | Refused: another way out of the desk. |
| Run a command inside a desk (`openshell sandbox exec`) | Not checked. NVIDIA's gateway offers no check for a running command session, so EKKA cannot see it. The desk's walls still apply to it. |

That is 31 checks: 17 before an action and 14 recording what was done. They are listed in [`deploy/gateway/gateway.toml.template`](../deploy/gateway/gateway.toml.template).

**The boundary, plainly:** EKKA records every desk change and enforces each desk's walls, but it does not see each command a person types inside a desk.

## Where your keys live

```text
your API key ──▶ gateway's key store, on your server
                          │
desk sees:   ANTHROPIC_API_KEY=openshell:resolve:env:...   (a placeholder only)
                          ▼
request to api.anthropic.com ──▶ gateway swaps in the real key ──▶ Anthropic
request to any other host     ──▶ no key, or refused by the desk's policy
```

- The [desk create step](SERVER.md#8-make-the-desks) can store a missing key. From EKKA 0.6.37, an organization owner or administrator replaces a saved key from their own login on the server with `ekka desk key set services/<service>` (see [Replacing a saved key](SERVER.md#8-make-the-desks)); EKKA 0.6.36 and earlier cannot.
- `ekka desk profile show <profile>` prints where a key will be sent and which programs may use it. Those words come from the provider profile.
- The gateway gives a key to a request only when the request goes to a host in that key's profile. So each profile lists only hosts its own vendor runs (this repository changes NVIDIA's Claude Code profile for exactly that reason; see [Provider profiles](../providers/README.md)).

## How a job runs

```text
ekka plan run ekka.example.desk.ask.codeDesk.v1 --input question="..."     # the example ask plan, ekka/plans/ask.json
  1. EKKA checks the plan against your grants: may this agent run a job on desks/code-desk?
  2. EKKA puts the step's prompt, and its SHA-256, in the signed request
  3. the Enclave checks the signature and the prompt's SHA-256, then starts the job on the desk
  4. the agent works on the desk, with only the keys and hosts the desk allows
  5. the Enclave collects the declared outputs and their digests
  6. EKKA signs the record: who asked, which plan and prompt, which desk, what came back
```

- **Prompts are versioned.** A workflow names a prompt and its version (`desk-ask` and its version, in `ekka/plans/ask.json`). EKKA keeps the text; a version never changes. If the text the Enclave receives differs from its SHA-256, the job does not start.
- **Grants say what an agent may touch.** Install creates one agent for desk work, the *desks agent*, with grants for desk administration. The administrator creates the first desk from the team file and reviews the access changes in the preview. Remove a grant, and what it allowed stops. Read grants with `ekka gate grant list`.
- **Decisions wait for a person.** A workflow can stop and ask a person to decide before it continues. See them with `ekka decide list`, answer with `ekka decide answer`.
- **Records are tamper-evident.** They are signed and chained, so any later change would show. Read one with `ekka receipts show <run>`; check the whole record with `ekka receipts verify`.

## What a desk can reach

Each desk has a policy, which OpenShell enforces for every program in it:

- **Hosts:** the default policy lets `/usr/bin/git` read repositories from `github.com` over HTTPS, without a key for public repositories. Attached provider profiles add their own destinations, such as `api.anthropic.com` for `claude-code`.
- **Git operations:** the default GitHub rule allows reference discovery and `git-upload-pack` (clone and fetch), not `git-receive-pack` (push). It permits reads across GitHub, not just a fixed repository list. Review repository content as untrusted input; this rule is not a guarantee that no data can leave in an allowed request.
- **Existing desks:** upgrading the default does not replace an existing desk's pinned policy. The new default applies when creating a desk; policy changes remain governed separately.
- **Programs:** only the programs each key names may use it (`claude` for the Anthropic key; `git` and `gh` for GitHub).
- **Files:** system folders are read-only; programs write only to the work folder (`/sandbox/ekka-workspace`), `/tmp` and `/dev/shm`, as a normal user. `/dev/shm` is open because PostgreSQL and Chromium use it by default.

Read a desk's policy in plain words with `ekka desk policy show <desk>`. Change it with `ekka desk allow` and `ekka desk deny` (see [Commands](COMMANDS.md#what-a-desk-may-reach)).

## Desks register themselves

When you make a desk with `ekka desk create`, the gateway labels it, and the Enclave adds it to EKKA by itself and pins it (the desk's identity and policy). If a still-pinned desk is unexpectedly replaced by a different one with the same name, the Enclave refuses to run work on it until a person approves the new one with `ekka desk repin`.

## What this setup does not do

- It does not host your code or your keys. Both stay on your machine.
- It does not replace OpenShell's own policy engine. EKKA adds checks before and records after; OpenShell still enforces the desk.
- It does not make your machine safe on its own. Prepare it as [the server guide](SERVER.md#2-prepare-the-server) says.
