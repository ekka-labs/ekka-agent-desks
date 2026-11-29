# Vendored from `@ekka-ai/contracts`

Only what this repository's tools and tests read, copied byte for byte from the published package. `MANIFEST.json` names the version and tag they came from, and the SHA-256 of each file. A test fails if a file here differs from its manifest entry, so a copy edited by hand is caught.

| Files | What they are | Read by |
|-------|---------------|---------|
| `backend/operations.json` | The adapter's operations and the one route each is served on. | `tests/test_desk_admin_plans.py`: each plan calls its operation's route, with its method. |
| `backend/samples/result.*.json` | The backend adapter's answers (`ekka.backend.v1`): one per outcome, a refusal delivered twice, a required provider refused, a change that never reached the desk (`NOT_APPLIED`), and a `status` answer. | `tests/test_desk_admin_plans.py`: each desk administration plan's declared facts take `ready`, `refused` and `unknown`, and refuse `running`. |
| `backend/adapter-config.v1.schema.json`, `backend/samples/adapter-config.json` | The backend adapter's one configuration file, and a sample. | `host/src/schema_check.rs` and `host/src/apply.rs`: the whole file `ekka-desk-host` writes, with and without the desk-pass `signin`, is accepted by it. |
| `backend/settle-marker.v1.schema.json`, `backend/samples/settle-marker*.json` | The marker that settles one unfinished change: a watched desk, and a create that never reached the desk (`backend_id: null`). | Nothing in this repository since the old installer was removed. Kept so this folder stays the published package's files. |
| `backend/settle-hold.v1.schema.json`, `backend/samples/settle-hold.json` | The hold written before the gateway restarts: while it exists, the adapter never re-issues that change. | Nothing in this repository since the old installer was removed. Kept so this folder stays the published package's files. |
| `governance/grant-constraints/desks.v1.schema.json`, `.../samples/desks.v1.json`, `.../samples/desks.v1.discovery.json` | The limits on the organization's desks grant, and a sample with an open discovery window (`discovery`). | Nothing in this repository since the old installer was removed. Kept so this folder stays the published package's files. |

To update: copy the same files from the new published version and rewrite `MANIFEST.json` with its version, tag and hashes.
