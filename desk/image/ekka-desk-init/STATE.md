# Desk service state

When a desk declares services, its main program, `ekka-desk-init`, starts them and restarts the ones that stop. It
also keeps a small snapshot of what each service is doing, so any program on the desk can read it.

## Where

`/tmp/ekka-desk-init/state.json`

- The folder belongs to the desk user, mode `0700`. The file is mode `0600`.
- `/tmp` is cleared when the desk starts again, and each start of `ekka-desk-init` has a new `init_id`.
- To read it from a program on the desk, open the file, or run `/usr/local/bin/ekka-desk-init --state`. That command
  prints the snapshot and exits 0. It exits 3 when there is no snapshot yet, and 4 when it refuses the file: a link,
  anything that is not a regular file, or a file larger than 16 KiB.

A desk that declares no services is not started by `ekka-desk-init`, so it has no snapshot. A missing file means
"no snapshot", never "no services".

## Trust

Every service runs as the same desk user as `ekka-desk-init`, so any of them can change or remove this file. Use it
to look at a desk, never to decide anything: it does not authorize work, does not say a desk is ready, does not
trigger a restart and does not prove that a process is healthy.

## Writing

The whole snapshot is written to a new file in the same folder and then renamed into place, on every change: before
any service starts, when a service starts or cannot start, when one exits (with the decision to restart it or not),
when the desk begins to stop and when it has stopped. A reader always sees one complete revision. If a write fails,
`ekka-desk-init` says so on its own output at most once a minute, keeps supervising, and writes the latest state again
within 5 seconds.

## Format, version 1

```json
{
  "schema_version": 1,
  "init_id": "0f1d2c3b-4a5e-4f60-8b71-92a3b4c5d6e7",
  "sequence": 7,
  "updated_at": "2026-11-30T14:03:12Z",
  "services": [
    {
      "name": "recorder",
      "restart_policy": "always",
      "state": "backoff",
      "pid": null,
      "started_at": null,
      "restarts": 4,
      "last_exit": { "at": "2026-11-30T14:03:12Z", "code": 2, "signal": null },
      "last_start_error": null,
      "next_restart_at": "2026-11-30T14:03:20Z"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema_version` | `1`. A reader reports a version it does not know and ignores fields it does not know within version 1. |
| `init_id` | New each time `ekka-desk-init` starts. Counters below belong to it. |
| `sequence` | The snapshot's revision within this `init_id`, counting up. |
| `updated_at` | UTC time of the change this revision shows. A quiet desk keeps an old time; that is not stale. |
| `services` | One entry per declared service, in the order declared. `[]` when none. |
| `name`, `restart_policy` | As declared: `restart_policy` is `always`, `on-failure` or `never`. |
| `state` | `pending` (declared, not started yet), `running`, `backoff` (waiting to start again), `stopping` (the desk is stopping and this one is still running) or `stopped`. |
| `pid`, `started_at` | The running process and when it started, UTC. `null` when it is not running. |
| `restarts` | Successful starts after the first, under this `init_id`. A start that failed is not counted. |
| `last_exit` | `null` until the service has exited once. Then `at`, and exactly one of `code` (it exited) or `signal` (a signal ended it). Kept after the next start, so the reason for a restart stays visible. |
| `last_start_error` | When the program could not be started at all (missing, not executable): `at` and `errno` (a number, or `null`). Cleared by the next successful start. |
| `next_restart_at` | During `backoff`, when the next start is due, UTC. `null` otherwise. |

The snapshot holds no command line, environment, program output, credential or error text from the service.

## Examples

A service that keeps crashing: `state` `backoff`, `restarts` rising, `last_exit.code` the same each time, and
`next_restart_at` a few seconds to a minute ahead (the wait doubles from 1 s to 60 s, and goes back to 1 s once a
service has run for 60 s).

A program that is missing: `state` `backoff` (or `stopped` for `restart_policy` `never`), `pid` `null`, `restarts`
`0`, and `last_start_error.errno` `2` (no such file).

A service that crashed once and is fine now: `state` `running`, `restarts` `1`, and `last_exit` still shows the crash.
