# Set up a desk

[Back to the start](../README.md)

This page describes the example setup plan: how it puts your repositories on a desk.

**Not in this release on a server installed with `ekka-desk-host`.** Install does not make the example plans, and it
cannot connect a GitHub, Bitbucket or model key yet ([Not in this release](SERVER.md#not-in-this-release)). The plan
templates are in this repository, in [`ekka/plans/`](../ekka/plans/), and the script it runs is
[`desk/setup/desk-setup.sh`](../desk/setup/desk-setup.sh).

## What the setup plan does

**Why:** the desk clones your repositories itself, with one fixed command and no AI. A key stays in the gateway, and
EKKA's record says exactly which commits arrived.

Each desk has its own setup plan, `ekka.example.desk.setup.<desk>.v1`, with the desk name in camelCase (`code-desk`
becomes `codeDesk`). A job step names its desk once, and EKKA refuses a desk taken from a plan input, so each desk
gets its own copy of the plan. It takes one input, the list of repositories:

```sh
ekka plan run ekka.example.desk.setup.codeDesk.v1 \
  --input 'repos=["https://github.com/your-org/api", "https://bitbucket.org/your-workspace/web.git#develop"]'
```

The plan runs `desk-setup.sh` on the desk. For each repository it:

- accepts only `https://github.com/<owner>/<repo>` or `https://bitbucket.org/<workspace>/<repo>`, optionally ending
  `.git` and `#<branch>`, with no user name or password in it; a branch is letters, digits and `. _ - /`, and a name
  `git check-ref-format --branch` accepts;
- clones it into `/sandbox/ekka-workspace/<name>` if that folder is absent, on the branch asked for;
- reuses an existing checkout of the same address as it is, on its branch and commit, with its uncommitted changes,
  and reports it as reused. It fetches, pulls, resets and switches nothing;
- fails a repository by name when its folder is on another branch than the one asked for (it is never switched), or
  holds anything other than that repository;
- deletes or overwrites nothing else, and never stores a credential.

The plan fails unless every repository is ready, so a failed repository is never reported as success. The counts are
part of the signed record:

```text
cloned=2 reused=0 updated=0 reset=0 skipped=0 failed=0 result=ready
```

Run it again to add missing repositories. Existing matching checkouts report `reused`; setup does not update or
discard them.

Setup also writes a map of every repository, its branch and commit, for the ask plan to read.

## Sharing a desk

People authorized to use a desk share its workspace. Use separate desks for confidential work. A desk is a shared
workspace. We do not guarantee privacy between people using the same desk. An agent may retain or copy information
anywhere its permissions allow. Customers who need separation can use a desk per user, with access restricted
accordingly.

## What makes this safe

- The plan's command, the whole script included, is part of the plan. EKKA signs it into the request; your Enclave
  runs exactly that command and nothing else. No AI takes part in setup.
- The desks agent may run jobs on a desk only because of a grant. `ekka gate grant list` shows it, with the command to
  take it back.
- The desk's policy decides what it can reach. Only `git` and `gh` may use a GitHub key, and only `git` a Bitbucket
  key.

## Bitbucket

Repositories on Bitbucket Cloud need a Bitbucket connection: a scoped API token with `read:repository:bitbucket` only,
made on an account used only by the agents. It reads every repository that account can read. Push stays denied.

The desk's git helper sends Bitbucket's fixed username for an API token, `x-bitbucket-api-token-auth`; the gateway
adds the real token on the way to Bitbucket only.

Next: [Ask your code a question](ASK-YOUR-CODE.md).
