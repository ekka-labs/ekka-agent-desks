# ekka-desk-host

`ekka-desk-host` installs and checks one EKKA desk host: a native Apple Silicon Mac for the developer running it, or
a Linux server, Intel, AMD or ARM ([the server guide](../docs/SERVER.md)). It installs NVIDIA OpenShell's gateway and
EKKA's backend adapter as verified programs, and the root-owned records EKKA's desk commands read. On a Mac the
Enclave, the gateway and the adapter run as that developer's own services; on a server they are systemd services with
their own service users (`ekka`, and `ekka-gateway` for the gateway). With `ekka`, it is the whole installation: no
shell script, no Python, no Compose and no OpenShell command line.

## Place it, once

`ekka-desk-host` asks for your password only when it runs from its root-owned copy at
`/usr/local/libexec/ekka-desk-host/ekka-desk-host`. Place that copy with this one command. `sudo` is named by its full path, and root starts
from an empty environment, so nothing of yours (your PATH, HOME or curl settings) reaches it. It first checks, as root,
that every folder down to `/usr/local/libexec/ekka-desk-host` is a real folder that only root can change (making the
missing ones). It works inside a folder root makes for it, using only the system's own programs, https only, and a
cosign it fetches into that folder and checks against its published sha256. It checks the release archive
against its sha256 file, and against its keyless signature by this repository's release workflow for exactly that
tag. Then it installs the program from those same bytes, atomically.

### On a Mac

```sh
/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/var/root /bin/sh -euc '
v=0.2.10-rc.2
L=/usr/local/libexec/ekka-desk-host
for p in /usr /usr/local /usr/local/libexec "$L"; do
  [ -e "$p" ] || /bin/mkdir -m 0755 "$p"
  if [ -L "$p" ] || [ ! -d "$p" ]; then echo "$p is a link or not a folder; make it a real folder" >&2; exit 1; fi
  m=$(/usr/bin/stat -f %Lp "$p")
  if [ "$(/usr/bin/stat -f %u "$p")" != 0 ] || [ $((0$m & 022)) != 0 ]; then
    echo "$p must be root-owned and writable only by root: /usr/sbin/chown root:wheel $p; /bin/chmod go-w $p" >&2; exit 1; fi
  if [ "$(/bin/ls -led "$p" | /usr/bin/wc -l)" -ne 1 ]; then echo "$p has an access control list; remove it: /bin/chmod -N $p" >&2; exit 1; fi
done
d=$(/usr/bin/mktemp -d /private/tmp/ekka-desk-host.XXXXXXXX); cd "$d"
r=https://github.com/ekka-labs/ekka-agent-desks/releases/download/host-v$v
f=ekka-desk-host-$v-aarch64-apple-darwin.tar.gz
for x in "$f" "$f.sha256" "$f.sig" "$f.crt"; do /usr/bin/curl -q --proto =https -fsSLo "$x" "$r/$x"; done
/usr/bin/curl -q --proto =https -fsSLo cosign https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-darwin-arm64
echo "4d41cc18f0563907c0c785b51db76e1d1af10db4422b605ba876b1758e1771ab  cosign" | /usr/bin/shasum -a 256 -c -
/bin/chmod 0700 cosign
/usr/bin/shasum -a 256 -c "$f.sha256"
./cosign verify-blob --certificate "$f.crt" --signature "$f.sig" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/ekka-labs/ekka-agent-desks/.github/workflows/release-host.yml@refs/tags/host-v$v" "$f"
/usr/bin/tar -xzf "$f" ekka-desk-host
/usr/bin/install -o root -g wheel -m 0755 ekka-desk-host "$L/.ekka-desk-host.new"
/bin/mv -f "$L/.ekka-desk-host.new" /usr/local/libexec/ekka-desk-host/ekka-desk-host
cd /; /bin/rm -rf "$d"'
```

### On a Linux server

One line:

```sh
curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh
```

It places the newest stable release and says which one first. To place one version, name it:

```sh
curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh -s -- --version 0.2.10
```

It ends with `Next: sudo ekka-desk-host install`. If that line is missing, the placement is not confirmed: run it
again. Running it again is safe.

The script is [`install.sh`](install.sh) in this folder, published with each release and signed by the release
workflow. It is public and holds no secret; read it before you run it. It makes every check of the block below,
and any check that fails stops it with nothing placed. The block is the same placement by hand, for when you want
to see each step, or your organization does not pipe a script to a root shell.

#### By hand

The same checks, with Linux's own programs. It picks the build for this machine (`x86_64` or `aarch64`) and the
cosign for it, and needs `curl`. It also links `/usr/local/sbin/ekka-desk-host` (on sudo's path) to the placed
program, after checking that folder the same way, so `sudo ekka-desk-host` works by its short name. Anything else
already at that name stops it.

A release candidate is placed with the same block: set `v` to its version, for example `v=0.2.10-rc.1`. It is
published as a pre-release, never as the latest, and the signature is checked against that candidate's own tag.

```sh
/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root /bin/sh -euc '
v=0.2.10-rc.2
case "$(/usr/bin/uname -m)" in
  x86_64) t=x86_64-unknown-linux-musl; c=cosign-linux-amd64; s=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644 ;;
  aarch64) t=aarch64-unknown-linux-musl; c=cosign-linux-arm64; s=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7 ;;
  *) echo "there is no ekka-desk-host for $(/usr/bin/uname -m)" >&2; exit 1 ;;
esac
L=/usr/local/libexec/ekka-desk-host; S=/usr/local/sbin
for p in /usr /usr/local /usr/local/libexec "$L" "$S"; do
  [ -e "$p" ] || /usr/bin/mkdir -m 0755 "$p"
  if [ -L "$p" ] || [ ! -d "$p" ]; then echo "$p is a link or not a folder; make it a real folder" >&2; exit 1; fi
  m=$(/usr/bin/stat -c %a "$p")
  if [ "$(/usr/bin/stat -c %u "$p")" != 0 ] || [ $((0$m & 022)) != 0 ]; then
    echo "$p must be root-owned and writable only by root: chown root:root $p; chmod go-w $p" >&2; exit 1; fi
  if [ "$(/usr/bin/ls -ld "$p" | /usr/bin/cut -c11)" = + ]; then echo "$p has an access control list; remove it: setfacl -b $p" >&2; exit 1; fi
done
d=$(/usr/bin/mktemp -d /tmp/ekka-desk-host.XXXXXXXX); cd "$d"
r=https://github.com/ekka-labs/ekka-agent-desks/releases/download/host-v$v
f=ekka-desk-host-$v-$t.tar.gz
for x in "$f" "$f.sha256" "$f.sig" "$f.crt"; do /usr/bin/curl -q --proto =https -fsSLo "$x" "$r/$x"; done
/usr/bin/curl -q --proto =https -fsSLo cosign "https://github.com/sigstore/cosign/releases/download/v2.6.5/$c"
echo "$s  cosign" | /usr/bin/sha256sum -c -
/usr/bin/chmod 0700 cosign
/usr/bin/sha256sum -c "$f.sha256"
./cosign verify-blob --certificate "$f.crt" --signature "$f.sig" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/ekka-labs/ekka-agent-desks/.github/workflows/release-host.yml@refs/tags/host-v$v" "$f"
/usr/bin/tar -xzf "$f" ekka-desk-host
/usr/bin/install -o root -g root -m 0755 ekka-desk-host "$L/.ekka-desk-host.new"
/usr/bin/mv -f "$L/.ekka-desk-host.new" "$L/ekka-desk-host"
# short name: a link on the sudo PATH, made only where nothing else is
k="$S/ekka-desk-host"
if [ -L "$k" ] && [ "$(/usr/bin/readlink "$k")" = "$L/ekka-desk-host" ]; then :
elif [ -e "$k" ] || [ -L "$k" ]; then echo "$k is not a link to this installer; move it aside" >&2; exit 1
else /usr/bin/ln -s "$L/ekka-desk-host" "$k"; fi
# end short name
cd /; /usr/bin/rm -rf "$d"'
```

## Install and check

On a Linux server, [the server guide](../docs/SERVER.md) has the whole install. In short:

```sh
sudo ekka-desk-host install
sudo ekka-desk-host status --json
```

Releases up to 0.2.4 also need `--env <dev|staging|prod> --org <organization id>` on install.

On a Mac:

```sh
/usr/local/libexec/ekka-desk-host/ekka-desk-host install --profile developer-native --runtime docker-desktop \
    --env <dev|staging|prod> --org <tenant id> --identity-profile <file>
/usr/local/libexec/ekka-desk-host/ekka-desk-host status --json
/usr/local/libexec/ekka-desk-host/ekka-desk-host doctor --json
```

Desks on a developer's Mac have no CPU or memory limit of their own in this release. Docker Desktop's VM size
bounds them, and EKKA's room check still holds jobs while the VM is short of memory. `status` and `doctor` say so,
and `--desk-cpu-millicores` and `--desk-memory-mib` are refused. A later release gives a desk on a Mac its own CPU
and memory limit.

## The adapter's signing key

`install` makes one ES256 (P-256) key for the backend adapter, once: on a Mac at
`/private/var/db/ekka-dev/<uid>/backend/adapter-key.pem`, yours alone; on a server at
`/var/lib/ekka-desk-host/backend/adapter-key.pem`, the `ekka` service user's alone. Either is mode 0600. It is never replaced silently: a key that is not safe to use, or not the one Govern
registered, is reported and left as it is, and only `install --rotate-adapter-key` replaces it (then register the new
key). `status --json` shows its public half and thumbprint as `adapter_public_jwk` and `adapter_kid`, for registering
the gateway; it never shows the key.

The adapter's configuration gets the desk-pass sign-in (`backend_gateway.signin`) only when the gateway's
registration is this installation's, Govern registered this key, and the pinned adapter release reads it: 0.1.9 and
later do. A Linux server pins 0.1.10; a Mac pins no adapter release yet. When it is not written, `status` says why
(`adapter_signin`).

## The gateway's one-time setup

```sh
<one-time setup authorization> | /usr/local/libexec/ekka-desk-host/ekka-desk-host gateway-setup --json
```

`ekka desk setup --this-mac` (on a server, `--this-server`) opens the authorization (`ekds_...`) at Govern and passes it
on stdin, the only place it is read: an argument, an environment variable or a terminal is refused. After it, one
line per person EKKA lets read the desks (`person/<user id>`, granted with `ekka desk access add`). The command checks
the gateway answers before it redeems the authorization once for a two-minute setup pass, then makes the `desks`
workspace and imports the provider profiles: the shipped ones, and on a server the organization's own from
`/etc/ekka-desk-host/profiles` ([A server for your team](../docs/SERVER.md#your-organizations-own-connection-profiles)).
Its members become exactly the Enclave, the adapter and those people: a missing one is added, anyone else is removed,
and each is read back. `status --json` lists the people as `gateway_people`, and the organization's profiles as
`organization_profiles`. A second run changes nothing; a run the
pass outlives stops, and a fresh authorization finishes it. Exit 0 means set up, 4 waiting, 3 refused, 1 failed.
It speaks the gateway's admin API (OpenShell v0.1.9's gRPC, from its `.proto` files vendored in
`vendor/openshell`) over TLS that trusts only this installation's CA, with the setup pass as the bearer.

## A local build (dev only)

```sh
ekka-desk-host install ... --env dev --local-build <dir>
```

`<dir>/local-build.json` names your own builds of `ekka`, the backend adapter and the desk image by sha256 (or image
id), in place of the signed releases; any part it leaves out is the release. It is refused for staging and prod.
Every check made before a program runs stays; only the release's signature is replaced by the hash. Root hashes the
adapter itself before it changes anything. `status` and `doctor` print `LOCAL BUILD, NOT A SIGNED RELEASE (dev only)`
for each replaced part, and root keeps a `local-build.json` marker beside the records.

On a server, a local build's `ekka` is the `ekka` for every command the install runs, not only the Enclave it
starts: sign-in, the organization and Enclave lists, `ekka desk setup`, and the service's `enclave key` and
`enclave enroll`. The pinned release is not fetched or run then, so a rehearsal exercises the build under test from
the first command. Root stages the bytes it hashed in its own folder and runs those.

The identity profile is `deploy/macos/identity-profile.sample.json` in shape. It holds the organization, and,
once the gateway is registered, Govern's answer to that registration. The security boundary of a developer's Mac is in
[Security and data](../docs/SECURITY.md#a-developers-mac).
