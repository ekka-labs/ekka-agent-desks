# Your organization's rules

A rule (a provider profile) says which programs on a desk may use a key, which hosts they may reach and what they
may do there. The two files here start from EKKA's read-only `github` and `bitbucket` rules and add two things:
push, and opening a pull request.

## Write a rule

- One file per rule, `rules/<name>.yaml`, directly in `rules/` at the top of the repository. Its `id` is the file's
  name. The name may not be one EKKA ships (`github`, `bitbucket`, `claude-code`, `codex`, `npm-registries`).
- Give it one credential. A create can ask for the first key of a rule with exactly one.
- Every endpoint says `enforcement: enforce`, a port, and either `access` or `rules`.
- `binaries` names the exact programs that may use the key, by full path in your desk image.
- List only what you need. A request no rule lists is refused.

The desks server reads the same checks when it loads the file, and refuses a file that fails one, by name:
[Your organization's own connection profiles](../../../docs/SERVER.md#your-organizations-own-connection-profiles).

## Use a rule

Name it in `team.toml`, with the provider named after the rule:

```toml
[providers.github-push]
profile = "repo:rules/github-push.yaml"
credentials = { api_token = "vault:services/github-push" }
missing = "prompt"
```

The server must hold the same file, byte for byte, in `/etc/ekka-desk-host/profiles/`, loaded by install. A create
compares the two and refuses when one byte differs.

## Change a rule

A changed file does not change the rule the server already loaded. Give the new version a new name (for example
`github-push-2.yaml`, with `id: github-push-2`), name it in `team.toml`, copy it to the server and run install again.

## Remove a rule

Take it out of `team.toml` and out of `rules/`, remove its file from `/etc/ekka-desk-host/profiles/` and run install
again. Install keeps a rule while a provider is still made from it, and says which.
