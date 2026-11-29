# Ask your code a question

[Back to the start](../README.md)

This page describes the example ask plan: the agent reads the repositories on its desk and answers a question about
them.

**Not in this release on a server installed with `ekka-desk-host`.** Install does not make the example plans, it
cannot connect a model key yet, and a person cannot read a run's answer on the server yet
([Not in this release](SERVER.md#not-in-this-release)). The plan template is
[`ekka/plans/ask.json`](../ekka/plans/ask.json).

## What the ask plan does

**Why:** the answer comes from the code on the desk, at a known commit, not from what a model remembers. Repository
files stay on the desk. The selected model provider receives the code context the agent sends for inference; EKKA's
control plane does not receive your repository.

Each desk has its own ask plan, `ekka.example.desk.ask.<desk>.v1`, with the desk name in camelCase. It takes one
input, the question:

```sh
ekka plan run ekka.example.desk.ask.codeDesk.v1 \
  --input question="How does a user reset their password, from the request to the email? Cite the files and lines."
```

The plan name without a version runs its newest version. Each run writes its answer once, and the Enclave collects it
with that run, so two people asking get two answers. The run succeeds only when the Enclave collected an answer file.

The answer names the repository and commit it read, and points to files and lines. Check a cited file and line
against the repository before relying on the answer.

## What was kept, and where

| | Where it is |
|---|---|
| Repository files | stored on the desk; context is sent to the selected model provider for inference |
| The answer | written once on the desk as `.ekka/answer.md` for EKKA to collect, then removed; a copy is kept by your Enclave with the run |
| Repository preparation and relevant working-tree changes | `.ekka/ask-record.json` on the desk, kept by your Enclave with the run |
| Your question | with the run in EKKA, like every run input |
| What ran, on which desk, with which prompt, and the answer's digest | EKKA's signed record: `ekka receipts show <run>` |

Only the answer's digest goes into EKKA's record. `ekka receipts verify` checks the record itself.

People authorized to use a desk share its workspace. Use separate desks for confidential work.

## The desk's repository copies

Before answering, the ask prompt tells the agent to remove and re-clone the repository copies listed in the desk map.
Changes inside those copies, including ignored files and Git hooks, are discarded. Keep work you want to retain
elsewhere. If preparation fails, the prompt tells the agent to stop without answering.

This refresh is performed by the agent following the prompt. It is not a whole-desk wipe or an isolation boundary:
files outside the repository copies and agent home state can remain. OpenShell's network policy separately blocks Git
push.

## Good questions

Good questions name a behavior, not a file:

- "How does a user reset their password, end to end?"
- "Which services call the billing API, and with what retries?"
- "What would break if we removed the `legacy_id` column?"
