# Provider profiles

[Back to the start](../README.md)

A provider profile tells the OpenShell gateway three things about a key: which programs on a desk may use it, which hosts it may be sent to, and how it is sent. `ekka-desk-host` loads every profile here into the gateway when it sets the gateway up. Setting a profile's key on a server is not in this release ([Operations](../docs/OPERATIONS.md#connect-a-providers-key)). A live desk never gains a program it was not created with.

These are NVIDIA's own profiles from [OpenShell v0.1.9](https://github.com/NVIDIA/OpenShell/tree/v0.1.9/providers), with the changes below, and EKKA's own `bitbucket` and `npm-registries` (NVIDIA ships neither). `PIN.json` records NVIDIA's commit, each file's SHA-256 and every change. Every profile here is loaded on every server.

| Profile | For | The key | It may reach |
|---|---|---|---|
| `claude-code` | the Claude Code agent | an Anthropic API key | `api.anthropic.com` |
| `codex` | the Codex agent | one OpenAI API key in the Authorization header | `api.openai.com` |
| `github` | `git` and `gh` | a GitHub token | `github.com` (for `git`), `api.github.com` (read only) |
| `bitbucket` | `git` | a Bitbucket scoped API token (repository read) | `bitbucket.org` (clone and fetch, for `git`), `api.bitbucket.org` (read only) |
| `npm-registries` | `node` (npm and yarn) | none | `registry.npmjs.org` and `registry.yarnpkg.com` (GET and HEAD only) |

## What we changed, and why

**A key reaches only its own vendor.** The gateway gives a key to a request whenever the request goes to *any* host in the key's profile. NVIDIA's `claude-code` also lists `statsig.anthropic.com` and `sentry.io` for telemetry, so the Anthropic key would be usable on `sentry.io` too. We drop those two hosts, which the profile's own comment offers; Claude Code works without them. A test fails if any profile names a host outside its key's vendor.

**Not included:** NVIDIA's `copilot` and `cursor` profiles. Each has hosts that are logged but not enforced (audit only), and OpenShell then refuses or weakens desks that enforce the same host. To use either agent, copy NVIDIA's file and set `enforcement: enforce` on those hosts, or drop them.

## Two files for each profile

| File | Read by |
|---|---|
| `<profile>.yaml` | NVIDIA's `openshell` command line, and people |
| `<profile>.json` | The same profile in the gateway's own JSON form, for reference (a person's `ekka desk profile add` took it before runner 0.1.111) |

Each `.json` is generated from the `.yaml` beside it, so the two always agree: NVIDIA's with OpenShell's own parser, and a test reads every `.yaml` with the reader `ekka-desk-host` reads an organization's own profiles with and checks it makes the `.json` byte for byte. Never edit a `.json` by hand.

## Use your own agent

A desk names the profiles it may use when it is made:

```sh
ekka desk profile show <profile>                    # what it takes, in plain words
ekka desk create <desk> --provider <profile>        # a governed desk change
```

The Codex profile takes one OpenAI API key. OAuth refresh inside a desk is unsupported because the response would return new tokens to the sandbox and a rotated refresh token would invalidate the gateway's stored copy. Use gateway-side refresh only with a provider that supports keeping token issuance and rotation outside desks.

`ekka-desk-host` loads the profiles in this folder, the ones it was built with, and on a server the organization's own from `/etc/ekka-desk-host/profiles` ([A server for your team](../docs/SERVER.md#your-organizations-own-connection-profiles)). Setting a key from a profile comes in a later release ([Coming in later releases](../docs/SERVER.md#coming-in-later-releases)). A person's `ekka desk profile add` is refused.
