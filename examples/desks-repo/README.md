# A starter desks repository

Copy this folder into a private Git repository of your organization. It holds everything that says what your
team's desks are:

| File | What it is |
|---|---|
| `team.toml` | The desk file: each kind of desk, its people, its keys and its repositories |
| `rules/github-push.yaml` | Your GitHub rule: read, clone, fetch, push, open a pull request |
| `rules/bitbucket-push.yaml` | The same for Bitbucket Cloud |
| `rules/README.md` | How to write, change and remove a rule |

`team.toml` makes two kinds of desk. `developer` may push a branch and open a pull request, through your own rule.
`review` can only read, through EKKA's `github` rule.

## Make it yours

1. Keep the rule for your Git host and delete the other one. A rule file you do not load cannot be used.
2. In `team.toml`, change `project`, the email addresses and the repository addresses. On Bitbucket, name the
   providers `bitbucket` (`ekka:bitbucket`) and `bitbucket-push` (`repo:rules/bitbucket-push.yaml`) instead.
3. Check each kind on your own computer. It needs no sign-in and sends nothing:

   ```sh
   ekka desk create -f team.toml developer --name acme-dev-1 --check
   ekka desk create -f team.toml review --name acme-review-1 --check
   ```

4. Commit and push. [A server for your team](../../docs/SERVER.md) says where the rule files go on the server
   before install, and how the desks are made from this file.

`team.toml` must never hold a key. `missing = "prompt"` lets a create ask for a key once, at a terminal, with hidden
input.

## Open a pull request from a desk

A desk opens a pull request through the Git host's REST API, not with `gh pr create`. `gh pr create` uses GitHub's
GraphQL API, and a rule that let GraphQL write could also merge. The rules here keep GraphQL read only and allow one
REST write, opening a pull request:

```sh
gh api repos/<owner>/<repo>/pulls -f title='<title>' -f head=<branch> -f base=main -f body='<text>'
```

On Bitbucket, `curl -X POST https://api.bitbucket.org/2.0/repositories/<workspace>/<repo>/pullrequests` with the
pull request as JSON. Nobody can merge from a desk: merging stays a person's step on the Git host. Tell the people
who use the desks, and put the command in your repository's own instructions for agents (for example its
`CLAUDE.md`), so an agent on a desk uses it too.

## Protect your branches before the first push

A push rule cannot tell a force-push or a branch delete from a normal push: to the server they are the same
request. So set the limits where they can be checked, on your Git host, before a desk pushes for the first time:
protect `main` and your release branches (no force-push, no delete, changes only through a pull request with a
review). Give the push key the smallest scope your Git host has, for only the repositories the desks work on.
