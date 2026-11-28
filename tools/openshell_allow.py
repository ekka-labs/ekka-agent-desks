"""Which NVIDIA openshell commands `sudo ./up.sh openshell` runs as the gateway's administrator.

    python3 tools/openshell_allow.py <log file> <openshell arguments...>

Owner, 2026-10-15: "Nothing happens on a desk except through EKKA." So this machine's own door to NVIDIA's CLI keeps
exactly two kinds of command, each named in full below, and refuses every other by name before the CLI runs:

  - reads, which change nothing;
  - provider setup: providers and their keys are set at install, on this machine, and so is their refresh.

Nothing here acts on a desk. The administrator's sign-in this door uses (desks-setup) holds no `sandbox:write`, the
scope that lets a sign-in run a command in a desk, open a session into one, or stop, start, create or delete one
(deploy/keycloak/apply_realm.py, SETUP_SCOPES). So `sandbox stop`, `sandbox start`, `sandbox upload` and
`sandbox download` are refused here by name, with the way that works: a desk stops with `ekka desk stop`, or, with the
Enclave down, with `docker stop` (docs/OPERATIONS.md); NVIDIA copies files over an SSH session, which EKKA's
interceptor refuses for every caller.

A secret never travels as an argument, where `ps` and this log would show it: a credential is named and read from the
environment (`--credential KEY`, `--secret-material-env`), never written as `KEY=VALUE`. Refresh material goes only
through `--secret-material-env`: NVIDIA's `--material KEY=VALUE` is refused, so no value can be sent the wrong way. A
provider never takes the administrator's own sign-in as its key (`--from-oidc-token`).

The call always goes to this machine's gateway. NVIDIA's gateway flags are global, so one placed after the command
would still win over the `-g ekka-agent-desks` up.sh puts before it; `-g`, `--gateway`, `--gateway-endpoint` and
`--gateway-insecure` are refused in every spelling, and up.sh clears their environment twins (OPENSHELL_GATEWAY*).
`--workspace` stays: it picks a workspace on this same gateway.

Every allowed call is appended to the log, with the command and the person who ran sudo, before it runs.
Exit 0: allowed and logged. Exit 1: refused, nothing logged and nothing run.
"""
import datetime as dt
import json
import os
import sys

READS = {("status",), ("sandbox", "list"), ("sandbox", "get"), ("provider", "list"), ("provider", "get"),
         ("provider", "list-profiles"), ("provider", "refresh", "status")}
PROVIDER_SETUP = {("provider", "create"), ("provider", "update"), ("provider", "delete"),
                  ("provider", "refresh", "configure"), ("provider", "refresh", "rotate"),
                  ("provider", "refresh", "delete")}
ALLOWED = READS | PROVIDER_SETUP
EKKA = "desk changes run through EKKA: ekka desk <op>"
# What this door offered before the setup sign-in lost sandbox:write, and the way that works now.
NO_COPY = ("no copy into or out of a desk is offered here: NVIDIA copies over an SSH session, which EKKA refuses for "
           "every caller; put files in the repository the desk clones")
MOVED = {
    ("sandbox", "stop"): "stop a desk through EKKA: ekka desk stop <desk>. With the Enclave down, stop its container: "
                         "see \"When EKKA's cloud is unreachable\" in docs/OPERATIONS.md",
    ("sandbox", "start"): "start a desk through EKKA: ekka desk start <desk>",
    ("sandbox", "upload"): NO_COPY,
    ("sandbox", "download"): NO_COPY,
}


class Refused(Exception):
    pass


def command(argv):
    """The command words at the front, exactly as NVIDIA names them: no alias, no flag before them."""
    for n in (3, 2, 1):
        if tuple(argv[:n]) in ALLOWED:
            return tuple(argv[:n])
    words = []
    for a in argv[:3]:
        if a.startswith("-"):
            break
        words.append(a)
    raise Refused(f"openshell {' '.join(words) or '(no command)'}: {MOVED.get(tuple(words[:2]), EKKA)}")


def flag_values(rest, name):
    """Every value given to `--name`, in either spelling: `--name v` or `--name=v`."""
    out = []
    for i, a in enumerate(rest):
        if a == name and i + 1 < len(rest):
            out.append(rest[i + 1])
        elif a.startswith(name + "="):
            out.append(a[len(name) + 1:])
    return out


def given(rest, name):
    """True when `--name` appears, in either spelling: `--name v` or `--name=v`."""
    return any(a == name or a.startswith(name + "=") for a in rest)


GATEWAY_FLAGS = ("--gateway", "--gateway-endpoint", "--gateway-insecure")
# Variables of this setup's own: the administrator session's sign-in among them. None is ever read into a provider.
RESERVED_SOURCE = "OPENSHELL_"


def env_sources(rest):
    """Every environment variable a provider call reads a value from: `--credential KEY` and
    `--secret-material-env KEY[=ENVVAR]`, trimmed as NVIDIA's CLI trims them (OpenShell 0.1.9 commands/common.rs)."""
    out = [v.strip() for v in flag_values(rest, "--credential") if "=" not in v]
    for v in flag_values(rest, "--secret-material-env"):
        key, sep, env = v.partition("=")
        out.append((env if sep else key).strip())
    return out


def short_g(a):
    """`-g`, `-gNAME`, `-g=NAME`, or `g` inside a cluster of short flags such as `-vg`."""
    return a.startswith("-") and not a.startswith("--") and "g" in a[1:].split("=", 1)[0]


def check(argv):
    """The command these arguments name, or Refused with the line to print."""
    cmd = command(argv)
    rest = argv[len(cmd):]
    if any(a == "--from-oidc-token" for a in rest):
        raise Refused("openshell --from-oidc-token: the gateway administrator's own sign-in never becomes a desk's key")
    if any("=" in v for v in flag_values(rest, "--credential")):
        raise Refused("openshell --credential KEY=VALUE: a secret is never an argument; name the key and pass it in the "
                      "environment: sudo --preserve-env=KEY ./up.sh openshell ... --credential KEY")
    for source in env_sources(rest):
        if source.startswith(RESERVED_SOURCE):
            raise Refused(f"openshell: {source} belongs to this setup and is never read into a provider; "
                          "name the variable that holds the provider's own key")
    for name in ("--material", "--secret-material-key"):
        if given(rest, name):
            raise Refused(f"openshell {name}: refresh material is never an argument; pass each value in the "
                          "environment: sudo --preserve-env=ENVVAR ./up.sh openshell ... --secret-material-env KEY=ENVVAR")
    for name in GATEWAY_FLAGS:
        if given(rest, name):
            raise Refused(f"openshell {name}: the call always goes to this machine's gateway; "
                          "drop the flag: sudo ./up.sh openshell <command>")
    if any(short_g(a) for a in rest):
        raise Refused("openshell -g: the call always goes to this machine's gateway; "
                      "drop the flag: sudo ./up.sh openshell <command>")
    return cmd


def log_line(argv, now=None, env=os.environ):
    who = env.get("SUDO_USER") or env.get("USER") or "unknown"
    at = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps({"at": at, "user": who, "command": ["openshell", *argv]}, separators=(",", ":"))


def append(path, line):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (line + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def main(argv):
    if len(argv) < 1:
        print("usage: openshell_allow.py <log file> <openshell arguments...>", file=sys.stderr)
        return 2
    path, args = argv[0], argv[1:]
    try:
        check(args)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    try:
        append(path, log_line(args))
    except OSError as e:
        print(f"REFUSED: the call could not be logged ({e.strerror}); nothing was run", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
