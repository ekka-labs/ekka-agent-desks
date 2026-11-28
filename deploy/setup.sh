#!/usr/bin/env bash
# This setup's setup. Run as root on the desks machine, from deploy/.
# Each stage is safe to run again: it creates what is absent and refuses, by name, what differs.
#
#   setup.sh init <public-name>              certificates, secrets, gateway.toml, supervisor, Keycloak + realm,
#                                            and the customer's first administrator (password typed, no echo)
#   setup.sh enroll                          PRINTS the enrollment steps: they need a person's EKKA sign-in
#   setup.sh people-scopes                   people's sign-ins read-only, setup sign-in narrowed (up.sh, every run)
#   setup.sh enclave-config <env> <workspace>  the Enclave's OpenShell keys, issuer mode, in its enclave.env (native home)
#   setup.sh enclave-secret <env>            the Enclave client's secret, piped from Keycloak into the vault
#   setup.sh enclave-backend <env>           the backend adapter's subject and the discovery permits folder, in
#                                            enclave.env; prints `changed` or `kept` (up.sh restarts the Enclave on changed)
#   setup.sh people                          the bundle each person runs once: the desks CA and backend.json
#   setup.sh supervisor                      stage both pinned runtime images and verify their binaries (again after a pin bump)
#   setup.sh preflight                       refuse, by name, a gateway that could hand credentials out
#   setup.sh compose <args...>               docker compose with this setup's settings loaded (ps, logs, down, ...);
#                                            commands that can start a service first pass both preflights
#
# Nothing here prints a secret. Secrets move on stdin or stay in files that are mode 0600.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD; ROOT=$(cd .. && pwd)
ALPINE=alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
export DESKS_STATE=${DESKS_STATE:-/var/lib/ekka-agent-desks}
P="docker compose -f compose.yml"; [[ -f $DESKS_STATE/up.env ]] && P="$P --env-file $DESKS_STATE/up.env"   # up.sh: binds, versions, telemetry
T=$DESKS_STATE/tls
# shellcheck source=lib.sh
. "$HERE/lib.sh"                                 # enclave_ekka: the ONE way to call this server's native Enclave
die() { echo "setup: $*" >&2; exit 1; }
say() { echo "setup: $*"; }
pins() { python3 -c "import json,sys; p=json.load(open('$ROOT/deploy/pins.json'))['openshell']; print(p$1)"; }
kc_env() {
  export KC_URL=https://127.0.0.1:8443 KC_CA=$T/ca.crt KC_ADMIN_USER=desks-bootstrap
  export KC_ADMIN_PASSWORD_FILE=$DESKS_STATE/secrets/keycloak-admin-password
}
ekka_run() { EKKA_ENV="$1" enclave_ekka "${@:2}"; }   # as the Enclave's user, with its home and environment

# Stage and verify both release images without starting a process. The old gateway
# retains its running desks and bind-mounted inode. Only the new gateway consumes
# the two image references from its own container environment.
stage_supervisor() (
  set -euo pipefail
  local machine platform component image member want dst c= tmp
  machine=$(uname -m)
  case $machine in x86_64) platform=linux/amd64 ;; aarch64) platform=linux/arm64 ;;
    *) die "no runtime is pinned for $machine" ;; esac
  install -d -m 0755 "$DESKS_STATE/supervisor"
  tmp=$(mktemp -d "$DESKS_STATE/supervisor/.stage.XXXXXXXX")
  trap 'if [[ -n $c ]]; then docker rm "$c" >/dev/null || true; fi; rm -rf -- "$tmp"' EXIT
  for component in supervisor sandbox; do
    image=$(pins "['$component']['image']")
    member=$(pins "['$component']['binary_in_image']")
    want=$(pins "['$component']['platforms']['$machine']['binary_sha256']")
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --platform "$platform" "$image" >/dev/null
    c=$(docker create --platform "$platform" "$image" x)
    docker cp "$c:$member" "$tmp/$component" >/dev/null
    docker rm "$c" >/dev/null
    c=
    echo "$want  $tmp/$component" | sha256sum -c - >/dev/null || die "$component does not match its release pin"
  done
  # Keep the existing supervisor checksum check in gateway preflight. The driver
  # runs from immutable images, never from this host-side attestation file.
  dst="$DESKS_STATE/supervisor/openshell-supervisor"
  chmod 0755 "$tmp/supervisor"
  mv -f "$tmp/supervisor" "$dst"
  say "verified the matching supervisor and sandbox runtime for $machine"
)

# Before any compose call that can start the gateway: refuse, by name, what would let it hand credentials out
# or run with an unpinned supervisor (tools/gateway_preflight.py).
gateway_preflight() {
  python3 "$ROOT/tools/upgrade_desks.py" "$DESKS_STATE" || die "incompatible or unverified gateway desk state"
  $P --env-file "$DESKS_STATE/desks.env" config --format json | python3 "$ROOT/tools/gateway_preflight.py" \
    || die "the gateway was not started (above: each reason, and its fix)"
}

# Before anything that can start the backend adapter: its configuration and the CA must be real, regular files,
# or nothing starts (tools/backend_preflight.py). Not left to Compose's create_host_path, which each Compose version
# renders and treats in its own way. `--always` for a command that runs the adapter by name.
backend_preflight() {
  python3 "$ROOT/tools/backend_preflight.py" "$DESKS_STATE" "$@" \
    || die "the backend adapter was not started (above: each reason, and its fix)"
}

# The preflights for `setup.sh compose <args>`, when the args can start something. The SUBCOMMAND is the first
# argument that is not an option or an option's value: `--profile desk-admin up` is an `up` too. The adapter is
# checked even with its profile off when it is named (`up -d ekka-backend`, `--profile desk-admin`, or
# COMPOSE_PROFILES), because naming a service starts it whatever up.env says (found in review).
compose_starts() {
  local a sub="" skip=0 always=""
  for a in "$@"; do
    if (( skip )); then skip=0; continue; fi
    case $a in
      --profile|-f|--file|--env-file|-p|--project-name|--project-directory|--ansi|--progress|--parallel) skip=1 ;;
      -*) ;;
      *) sub=$a; break ;;
    esac
  done
  case $sub in up|start|restart|create|run|unpause|scale|watch) ;; *) return 0 ;; esac
  # `*` turns every profile on. Another compose file, env file or project folder can turn the adapter on too, so a
  # caller who overrides one of those gets the adapter's check even when up.env leaves its profile off.
  for a in "$@"; do
    case $a in
      ekka-backend|ekka-backend=*|desk-admin|'*'|--profile=desk-admin|'--profile=*') always=--always ;;
      --env-file|--env-file=*|-f|-f?*|--file|--file=*|--project-directory|--project-directory=*) always=--always ;;
    esac
  done
  case ,${COMPOSE_PROFILES:-}, in *,desk-admin,*|*,'*',*) always=--always ;; esac
  backend_preflight $always
  gateway_preflight
}

# People's sign-ins are read-only, on an install that already runs too. `init` runs once, so an
# upgrade that only reran it would never migrate; up.sh runs this on every run instead (step_people_scopes).
# Idempotent: a second run changes nothing and signs nobody out. It prints one line, before and after.
stage_people_scopes() {
  [[ -f $DESKS_STATE/desks.env ]] || die "no $DESKS_STATE/desks.env: run init first"
  kc_env
  local up=""
  for _ in $(seq 1 60); do curl -sf -o /dev/null --cacert "$T/ca.crt" https://127.0.0.1:8443/realms/master && { up=1; break; }; sleep 5; done
  [[ -n $up ]] || die "Keycloak did not answer in 5 minutes; people's sign-ins were not checked"
  python3 keycloak/apply_realm.py scopes ekka-cli
  # up.sh's own gateway administrator, made by an earlier release with openshell:all: its own scopes only, never
  # sandbox:write, on the first run after an upgrade (and unchanged after). It stays switched off.
  python3 keycloak/apply_realm.py setup-client narrow
}

stage_init() {
  local name=${1:-}; [[ -n $name ]] || die "usage: init <public-name>"
  [[ $(id -u) == 0 ]] || die "run init as root: it gives each key to the one user that reads it"
  [[ -S /var/run/docker.sock ]] || die "no Docker socket at /var/run/docker.sock"
  install -d -m 0755 "$DESKS_STATE"; install -d -m 0700 "$DESKS_STATE/secrets"
  echo "DESKS_NAME=$name" > "$DESKS_STATE/desks.env"
  echo "DESKS_DOCKER_GID=$(stat -c %g /var/run/docker.sock)" >> "$DESKS_STATE/desks.env"
  DESKS_DOCKER_GID=$(stat -c %g /var/run/docker.sock); export DESKS_NAME=$name DESKS_DOCKER_GID

  say "certificates (CA 5 years, servers 1 year)"
  DESKS_STATE=$DESKS_STATE bash ./certs.sh init "$name" >/dev/null
  chown -R 101:101 "$T/edge"                     # nginx-unprivileged
  chown -R 1000:1000 "$T/gateway" "$T/jwt"       # NVIDIA's gateway image

  say "secrets (generated here, never printed)"
  if [[ ! -f $DESKS_STATE/secrets/keycloak.env ]]; then
    ( umask 077
      local dbp adp; dbp=$(openssl rand -hex 24); adp=$(openssl rand -hex 24)
      printf 'POSTGRES_PASSWORD=%s\n' "$dbp" > "$DESKS_STATE/secrets/keycloak-db.env"
      printf 'KC_DB_PASSWORD=%s\nKC_BOOTSTRAP_ADMIN_USERNAME=desks-bootstrap\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$dbp" "$adp" > "$DESKS_STATE/secrets/keycloak.env"
      printf '%s' "$adp" > "$DESKS_STATE/secrets/keycloak-admin-password" )
  fi

  say "gateway.toml for $name"
  sed "s/@@PUBLIC_NAME@@/$name/" gateway/gateway.toml.template > "$DESKS_STATE/gateway.toml"; chmod 0644 "$DESKS_STATE/gateway.toml"

  stage_supervisor
  python3 "$ROOT/tools/verify_pins.py" --images --machine "$(uname -m)" >/dev/null || die "a pinned image does not hold the pinned binary"

  say "Keycloak, its database and the edge"
  start_signin >/dev/null
  kc_env
  for _ in $(seq 1 60); do curl -sf -o /dev/null --cacert "$T/ca.crt" https://127.0.0.1:8443/realms/master && break; sleep 5; done
  # A live install migrates first: people's sign-ins become read-only, and apply refuses the old scopes.
  python3 keycloak/apply_realm.py scopes ekka-cli
  python3 keycloak/apply_realm.py apply

  if [[ -t 0 ]]; then
    say "the first administrator (skip with Ctrl-C if one exists)"
    read -r -p "  username: " u; read -r -p "  email: " e
    python3 keycloak/apply_realm.py first-admin "$u" "$e"
  fi
  say "init done. Next: setup.sh enroll (with the person who owns the EKKA org)"
}

stage_enroll() {
  cat <<EOF
Enrollment needs a person's EKKA sign-in; run these with them:
  1. a signed-in person, on any computer:      ekka enclave create --name "desks $(hostname)"   -> prints an id
  2. here, as the Enclave's user:             sudo -i; then EKKA_ENV=<env> ekka login --email <them>   (the wrapper runs it as ekka)
  3. claim this machine with that id:         ekka enclave start <id> --custody file     (Ctrl-C once it is running)
     then make it a service:                  ekka enclave install-service
  5. an administrator makes the Enclave a USER member of the desk workspace (not admin), e.g.
       openshell workspace create --name <workspace>
       openshell workspace member add --workspace <workspace> --subject <ekka-enclave's OIDC sub> --role user
  6. then:  setup.sh enclave-config <env> <workspace>; setup.sh enclave-secret <env>
            EKKA_ENV=<env> $P --env-file $DESKS_STATE/desks.env up -d     (the gateway starts after the Enclave is healthy)
EOF
}

stage_enclave_config() {
  local env=${1:-} ws=${2:-}; [[ -n $env && -n $ws ]] || die "usage: enclave-config <env> <workspace>"
  # shellcheck disable=SC1091
  . "$DESKS_STATE/desks.env"
  local gwkey; gwkey=$(openssl pkey -pubin -in "$T/jwt/public.pem" -outform DER | tail -c 32 | base64)
  kc_env
  wait_keycloak   # the sign-in service may be down or booting (the stack unit stops everything when the gateway exits)
  local subj; subj=$(stage_enclave_subject) || die "Keycloak did not name the Enclave client's subject; nothing written"
  local f; f=$(mktemp); cat > "$f" <<EOF
EKKA_OPENSHELL_GATEWAY=ekka-desks
EKKA_OPENSHELL_GATEWAY_KEY_B64=$gwkey
EKKA_OPENSHELL_INTERCEPTOR_SOCKET=/run/ekka/openshell-interceptor.sock
EKKA_OPENSHELL_INTERCEPTOR_AUDIENCE=urn:ekka:openshell:interceptor
EKKA_OPENSHELL_INTERCEPTOR_SOCKET_MODE=0660
EKKA_OPENSHELL_INTERCEPTOR_GROUP=openshell
EKKA_OPENSHELL_EXECUTOR_URL=https://127.0.0.1:8080
EKKA_OPENSHELL_EXECUTOR_TLS_DOMAIN=$DESKS_NAME
EKKA_OPENSHELL_EXECUTOR_CA_PEM_PATH=/etc/ekka/desks-ca.crt
EKKA_OPENSHELL_EXECUTOR_WORKSPACE=$ws
EKKA_OPENSHELL_EXECUTOR_SUBJECT=user:oidc:$subj
EKKA_OPENSHELL_EXECUTOR_ISSUER=https://$DESKS_NAME/realms/ekka-desks
EKKA_OPENSHELL_EXECUTOR_CLIENT_ID=ekka-enclave
EKKA_OPENSHELL_EXECUTOR_CLIENT_SECRET_NAME=OPENSHELL_EXECUTOR_CLIENT_SECRET
EKKA_DESKS_AUTO=true
EOF
  # The backend adapter's lines, once its client exists (up.sh step_desk_admin makes it, after this first start, and
  # writes them then with `enclave-backend`); kept here so running this stage again never drops them.
  local bsubj; if bsubj=$(stage_backend_subject 2>/dev/null); then enclave_backend_lines "$bsubj" >> "$f"; fi
  # merged into the Enclave's ONE config file, keeping every key the enrollment wrote. Prod keeps its files at the
  # top of the Enclave's home; every other environment in a folder named after it. Written whole, as the Enclave's
  # user, 0600: the daemon reads this file directly and refuses one another user owns.
  local envdir=$env; [[ $env == prod ]] && envdir=.
  local before; before=$(enclave_home_read "$envdir/enclave.env") || { rm -f "$f"; die "no enclave.env for $env in the Enclave's home: enroll first"; }
  printf '%s\n' "$before" | enclave_home_file "$envdir/enclave.env.before-desks" 0600   # the old file kept, as the Enclave's user
  { grep -v -E '^EKKA_OPENSHELL_' <<<"$before"; cat "$f"; } | enclave_home_file "$envdir/enclave.env" 0600
  rm -f "$f"
  say "the Enclave now knows this machine's desk gateway and gets its gateway tokens from the sign-in service (its previous settings are kept in enclave.env.before-desks)"
}

client_subject() {  # client_subject <client id>: the OIDC subject of that client's service account, as Keycloak names it
  kc_env
  python3 - "$1" 2>/dev/null <<'PY' || { echo "setup: Keycloak did not answer for the $1 client's subject (is the sign-in service up, and the client made? journalctl -u ekka-desks)" >&2; return 1; }
import sys,json; sys.path.insert(0,"keycloak"); import apply_realm as a
api=a.Api(); spec=json.load(open(a.SPEC)); c=a.find_client(api,spec,sys.argv[1])
print(api.get(a.realm_path(spec,f"/clients/{c['id']}/service-account-user"))["id"])  # workspace membership names the bare subject
PY
}
stage_enclave_subject() { client_subject ekka-enclave; }
# The backend adapter's own sign-in (apply_realm.py ADMIN_CLIENT): the only caller the Enclave's gateway interceptor
# lets switch a desk's approval mode.
stage_backend_subject() { client_subject ekka-desk-admin; }

# The two lines the Enclave's gateway interceptor reads for discovery's auto approval mode: who the backend adapter is,
# and where it writes the permits (up.sh backend_permits_dir; the adapter's <state_dir>/permits in its container).
enclave_backend_lines() {
  [[ $1 =~ ^[A-Za-z0-9-]{1,64}$ ]] || { echo "setup: '$1' is not a Keycloak subject" >&2; return 1; }
  printf 'EKKA_OPENSHELL_BACKEND_SUBJECT=user:oidc:%s\nEKKA_OPENSHELL_DISCOVERY_PERMITS_DIR=%s\n' "$1" "$DESKS_STATE/backend/permits"
}

# enclave-backend <env>: those two lines merged into the Enclave's enclave.env, every other line kept as it is. Written
# whole, as the Enclave's user, 0600, and only when they differ; prints `changed` or `kept`.
stage_enclave_backend() {
  local env=${1:-}; [[ -n $env ]] || die "usage: enclave-backend <env>"
  kc_env
  wait_keycloak >&2   # its progress dots on stderr: stdout is the one word up.sh reads
  local subj; subj=$(stage_backend_subject) || die "Keycloak did not name the ekka-desk-admin client's subject; nothing written"
  local lines; lines=$(enclave_backend_lines "$subj") || die "Keycloak named a subject that is not one; nothing written"
  local envdir=$env; [[ $env == prod ]] && envdir=.
  local before; before=$(enclave_home_read "$envdir/enclave.env") || die "no enclave.env for $env in the Enclave's home: enroll first"
  local after; after=$(grep -v -E '^EKKA_OPENSHELL_(BACKEND_SUBJECT|DISCOVERY_PERMITS_DIR)=' <<<"$before" || true)
  after=$(printf '%s\n%s' "$after" "$lines")
  if [[ $after == "$before" ]]; then echo kept; return 0; fi
  printf '%s\n' "$after" | enclave_home_file "$envdir/enclave.env" 0600
  echo changed
}

# start_signin [--wait]: Keycloak, its database and the edge, started from this checkout ONLY when the stack unit is not
# running. ⛔ NEVER `up` A SERVICE THE RUNNING STACK UNIT OWNS. The unit runs Compose from its installed copy
# (/usr/local/lib/ekka-desks/deploy) and this script from the checkout; `edge` mounts ./edge/nginx.conf, so its config
# hash differs, an `up` from here RECREATES it, and the unit's --abort-on-container-exit stops the whole stack, every
# desk with it. Measured on a box, 5 Nov 2026: an upgrade's enclave-backend step took every desk down for 8 minutes.
# While the unit is running or starting, its own ExecStartPre brings these up, so there is nothing to start. A unit
# that is stopped, failed or masked owns nothing, and they are started here as before.
start_signin() {
  case $(systemctl is-active ekka-desks.service 2>/dev/null || true) in
    active|activating|reloading) return 0 ;;
  esac
  $P --env-file "$DESKS_STATE/desks.env" up -d "$@" keycloak-db keycloak edge
}

wait_keycloak() {  # Keycloak answers its master realm and a token call; started here only when the stack unit is not running
  local i
  start_signin --wait >/dev/null 2>&1 || true   # no gateway: no preflight needed
  keycloak_answers() {   # a token, not only a page
    curl -sf -o /dev/null --cacert "$T/ca.crt" https://127.0.0.1:8443/realms/master 2>/dev/null \
      && python3 -c 'import sys; sys.path.insert(0, "keycloak"); import apply_realm as a; a.Api()' >/dev/null 2>&1
  }
  keycloak_answers && return 0   # answers at once: nothing to say
  printf '   waiting for the sign-in service (Keycloak) to answer (up to 300 s) '
  for i in $(seq 1 60); do
    printf '.'; sleep 5
    keycloak_answers && { printf ' ok (%s s)\n' "$(( i * 5 ))"; return 0; }
  done
  echo; die "the sign-in service (Keycloak) did not answer in 5 minutes; see: sudo journalctl -u ekka-desks -n 50, and: sudo ./deploy/setup.sh compose logs keycloak"
}

stage_enclave_secret() {
  local env=${1:-}; [[ -n $env ]] || die "usage: enclave-secret <env>"
  kc_env
  wait_keycloak   # the stack may be starting Keycloak again at this very moment (the Enclave's unit pulls the stack in)
  local secret; secret=$(python3 keycloak/apply_realm.py enclave-secret) || die "Keycloak did not hand out the Enclave client's secret; nothing stored"
  [[ -n $secret ]] || die "Keycloak answered an empty secret; nothing stored"
  printf '%s' "$secret" | ekka_run "$env" secret put OPENSHELL_EXECUTOR_CLIENT_SECRET --stdin
  secret=
  say "the Enclave client's secret is in the vault as OPENSHELL_EXECUTOR_CLIENT_SECRET (never printed)"
}

desk_backend_json() {
  # Public connection defaults only. The same shape is used by a person's install and the server CLI.
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "${7:-desks}" <<'PY'
import json, sys
home, url, name, subject, image, tls_domain, workspace = sys.argv[1:]
b = {"gateway": "ekka-desks", "url": url, "ca_pem_path": home + "/desks-ca.pem",
     "workspace": workspace, "enclave_subject": subject,
     "desk": {"image": image, "policy_file": home + "/desk-policy.json"},
     "oidc": {"issuer": "https://" + name + "/realms/ekka-desks",
              "client_id": "ekka-cli", "audience": "ekka-desks"}}
if tls_domain:
    b["tls_domain"] = tls_domain
print(json.dumps(b))
PY
}

stage_people() {
  # shellcheck disable=SC1091
  . "$DESKS_STATE/desks.env"; [[ -f $DESKS_STATE/up.env ]] && . "$DESKS_STATE/up.env"   # DESKS_ADDRESS, server mode
  local out=$DESKS_STATE/people; install -d -m 0755 "$out"; cp "$T/ca.crt" "$out/desks-ca.pem"
  # The Enclave's own member of the desk workspace: ekka shows it and never removes it, and refuses access
  # changes until the backend names it.
  local enclave_subject; enclave_subject=$(stage_enclave_subject) || die "could not read the Enclave's subject from Keycloak"
  cp ../desk/policy.json "$out/desk-policy.json"   # what a desk may reach; people do not have this repository
  # The desk image by its content ID, the value the desks grant pins (up.sh step_desk_grant): `ekka desk create`
  # then names exactly what the grant allows. The runner refuses a tag. A rebuilt image has a new ID, and up.sh
  # writes this bundle again on every run, so each person runs the new install.sh after a rebuild.
  local desk_image; desk_image=$(docker image inspect --format '{{.Id}}' ekka-desk:local 2>/dev/null) || true
  [[ $desk_image =~ ^sha256:[0-9a-f]{64}$ ]] \
    || die "the desk image ekka-desk:local is not built, so the bundle cannot name it; run ./up.sh first"
  local person_config
  person_config=$(desk_backend_json '$H' "https://$DESKS_NAME:8080" "$DESKS_NAME" "$enclave_subject" "$desk_image" "" '${1:-desks}')
  # This file contains no sign-in or credential. Never copy a person's cached token into the Enclave.
  install -d -m 0700 "$DESKS_STATE/enclave-cli"
  desk_backend_json /var/lib/ekka/.ekka https://127.0.0.1:8080 "$DESKS_NAME" "$enclave_subject" "$desk_image" "$DESKS_NAME" \
    > "$DESKS_STATE/enclave-cli/backend.json"
  chmod 0600 "$DESKS_STATE/enclave-cli/backend.json"
  cat > "$out/install.sh" <<EOF
#!/usr/bin/env bash
# Run once on each person's computer, beside desks-ca.pem, desk-policy.json and trust-ca.sh.
# It saves the desks CA under the person's EKKA home and points ekka's desk backend at this setup. The sign-in trusts that CA beside the public ones (needs ekka 0.1.104
# or later). The browser needs the same CA trusted too: the last lines print the one command for that, and run nothing.
set -euo pipefail
# The server has no public DNS name (it is reached over your VPN): map its name to its address once.
ADDR=${DESKS_ADDRESS:-}
if [ -n "\$ADDR" ] && ! grep -qE "^[^#]*[[:space:]]$DESKS_NAME([[:space:]]|\\\$)" /etc/hosts; then
  echo "adding '\$ADDR $DESKS_NAME' to /etc/hosts (asks for your password)"
  echo "\$ADDR $DESKS_NAME" | sudo tee -a /etc/hosts >/dev/null
fi
H=\${EKKA_HOME:-\$HOME/.ekka}; install -d -m 0700 "\$H"; install -m 0644 "\$(dirname "\$0")/desks-ca.pem" "\$H/desks-ca.pem"
install -m 0644 "\$(dirname "\$0")/desk-policy.json" "\$H/desk-policy.json"   # every new desk's default policy
B=\$(mktemp); trap 'rm -f "\$B"' EXIT
cat > "\$B" <<JSON
$person_config
JSON
ekka desk backend set "\$B"
bash "\$(dirname "\$0")/trust-ca.sh" "\$H/desks-ca.pem" || echo "the browser's trust command could not be printed; see docs/OPERATIONS.md, Certificates"
EOF
  chmod 0755 "$out/install.sh"
  # The browser half: the command that trusts the sign-in page, printed and never run. It is written once,
  # here, and install.sh, `up.sh` and the walk all print it from this file.
  { printf '#!/usr/bin/env bash\nNAME=%q\n' "$DESKS_NAME"; cat <<'TRUST'
# Prints, and never runs, the one command that makes this computer's browser trust the desks sign-in page
# (the desk installation checks). `trust-ca.sh` prints it for this computer, with the CA beside this file;
# `trust-ca.sh <ca-file>` names that file instead; `trust-ca.sh --all` prints it for each system, to pass on.
#
# THE TRUST IS AS NARROW AS THE SYSTEM ALLOWS: websites only, this server's name only, this person only, no sudo.
# This setup's CA is constrained to the server's names (certs.sh), but that constraint names DNS names and IP
# addresses alone. A code-signing or an email certificate carries neither, so a CA trusted for EVERY purpose, the
# way `security add-trusted-cert -d ... System.keychain` trusts it, would let anyone holding the server's CA key
# sign software this computer then trusts. On Linux, browsers do not read the system store at all, so
# `update-ca-certificates` needs root for the whole machine and still leaves the warning.
set -euo pipefail
if [ "${1:-}" = --all ]; then
  ca=$(dirname "$0")/desks-ca.pem; show=desks-ca.pem
  keychain='~/Library/Keychains/login.keychain-db'; nss='sql:$HOME/.pki/nssdb'
else
  ca=${1:-$(dirname "$0")/desks-ca.pem}; show=$(printf %q "$ca")
  keychain=$(printf %q "$HOME/Library/Keychains/login.keychain-db"); nss=$(printf %q "sql:$HOME/.pki/nssdb")
fi
[ -f "$ca" ] || { echo "no desks CA at $ca" >&2; exit 1; }
fp=$(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)
mac="security add-trusted-cert -r trustRoot -p ssl -s $NAME -k $keychain $show"
linux="certutil -d $nss -A -t C,, -n $(printf %q "EKKA desks CA ($NAME)") -i $show"
echo "The desks CA's SHA-256 fingerprint is $fp. Check it with your administrator's."
echo "Then, once, so your browser trusts the sign-in page at https://$NAME (websites only, this name only):"
case "${1:-}:$(uname -s)" in
  --all:*) echo "  macOS:  $mac"
           echo "  Linux, Chrome and Chromium:  $linux   (certutil is in libnss3-tools; Firefox keeps its own store)" ;;
  *:Darwin) echo "  $mac   (macOS asks for your login password)" ;;
  *:Linux) echo "  $linux   (certutil is in libnss3-tools; Firefox keeps its own store)" ;;
  *) echo "  see docs/OPERATIONS.md, Certificates" ;;
esac
TRUST
  } > "$out/trust-ca.sh"
  chmod 0755 "$out/trust-ca.sh"
  say "people bundle: $out (desks-ca.pem, desk-policy.json, install.sh, trust-ca.sh). Each person runs install.sh once, then ekka desk login"
}



case "${1:-}" in
  init) stage_init "${@:2}" ;;
  enroll) stage_enroll ;;
  enclave-config) stage_enclave_config "${@:2}" ;;
  enclave-secret) stage_enclave_secret "${@:2}" ;;
  enclave-subject) stage_enclave_subject ;;
  enclave-backend) stage_enclave_backend "${@:2}" ;;
  people) stage_people ;;
  supervisor) stage_supervisor ;;
  preflight) gateway_preflight ;;
  backend-preflight) backend_preflight "${@:2}" ;;
  people-scopes) stage_people_scopes ;;
  compose) [[ -f $DESKS_STATE/desks.env ]] || die "no $DESKS_STATE/desks.env: run init first"
           # anything that can start the gateway or the adapter; the adapter's own check first, before any docker call
           compose_starts "${@:2}"
           exec $P --env-file "$DESKS_STATE/desks.env" "${@:2}" ;;   # compose.yml requires DESKS_NAME
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
