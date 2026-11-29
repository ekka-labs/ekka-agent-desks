# Desk policies

`policy.json` is every desk's policy: the agent runs as uid 1000, writes only to its workspace and /tmp, Landlock is required,
and the network is closed except GitHub clone/fetch for git. Providers add their own hosts when a desk is created with them.
The desks grant names this file's digest; a desk cannot be created with a policy the grant does not name.

`ekka-desk-host` installs this file as the server's desk policy. Onboarding a project with its own policy (the
discovery window) is not in this release ([OPERATIONS.md](../docs/OPERATIONS.md#onboarding-a-project-the-discovery-window)).
