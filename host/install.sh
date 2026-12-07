#!/bin/sh
# Place ekka-desk-host on a Linux server, checked.
#
#   curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh
#   curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh -s -- --version 0.2.7
#
# It places one program, /usr/local/libexec/ekka-desk-host/ekka-desk-host, and links its short name in
# /usr/local/sbin. It installs nothing else and starts nothing: `sudo ekka-desk-host install` is the next command.
#
# This script is public and holds no secret. Read it before you run it. It makes the same checks as the block in
# host/README.md, which stays there for placing by hand:
#   - the folders it writes to are root's, with no group or other write and no access control list;
#   - the release archive hashes to the sha256 published beside it;
#   - the archive is signed by this repository's release workflow for exactly the tag being placed
#     (keyless Sigstore, verified with cosign, itself fetched by a pinned sha256 for this machine);
#   - anything else at the short name stops it before the program is replaced;
#   - the program is staged beside its destination and renamed in one step.
# Any check that fails stops it with nothing placed.
#
# With no option it places the newest stable release and says which one first. A release candidate is placed only
# by naming it: --version X.Y.Z-rc.N.
#
# Everything below is one function, called on the last line inside braces: a download that was cut short, at any
# byte, is not a complete command and runs nothing. That includes a cut just after the word `main`, which would
# otherwise run it with its options lost.

set -eu

main() {
  PATH=/usr/bin:/bin
  export PATH
  umask 022

  # fixed: where the release is, and where the program goes
  REPO=https://github.com/ekka-labs/ekka-agent-desks
  SIGNER=https://github.com/ekka-labs/ekka-agent-desks/.github/workflows/release-host.yml
  ISSUER=https://token.actions.githubusercontent.com
  COSIGN=https://github.com/sigstore/cosign/releases/download/v2.6.5
  L=/usr/local/libexec/ekka-desk-host
  S=/usr/local/sbin
  CHECKED="/usr /usr/local /usr/local/libexec"
  # end fixed

  v=
  pinned=no
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || stop "--version needs a version, for example --version 0.2.7"; v=$2; pinned=yes; shift 2 ;;
      --latest) shift ;;
      *) stop "unknown option '$1'. Options: --version X.Y.Z, or none for the newest stable release" ;;
    esac
  done

  # `--version` with an empty or a many-line value is refused, never read as "the newest".
  if [ "$pinned" = yes ]; then
    version_ok "$v" || stop "that is not a version. Write it as 0.2.7, or 0.2.7-rc.1 for a release candidate"
  fi

  [ "$(/usr/bin/id -u)" = 0 ] || stop "run it as root: curl -fsSL https://get.ekka.ai/desk-host/install.sh | sudo sh"
  [ "$(/usr/bin/uname -s)" = Linux ] || stop "this places ekka-desk-host on a Linux server. On a Mac, use the command in host/README.md"

  case "$(/usr/bin/uname -m)" in
    x86_64) t=x86_64-unknown-linux-musl; c=cosign-linux-amd64; s=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644 ;;
    aarch64) t=aarch64-unknown-linux-musl; c=cosign-linux-arm64; s=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7 ;;
    *) stop "there is no ekka-desk-host for $(/usr/bin/uname -m)" ;;
  esac

  if [ "$pinned" = no ]; then
    v=$(latest) || stop "could not find the newest stable release. Name one: --version X.Y.Z"
    echo "ekka-desk-host: the newest stable release is $v"
  fi
  version_ok "$v" || stop "the newest release is not a version this script can place: $v"
  echo "ekka-desk-host: placing $v for $(/usr/bin/uname -m)"

  # The folders, before anything is downloaded.
  for p in $CHECKED "$L" "$S"; do
    [ -e "$p" ] || /usr/bin/mkdir -m 0755 "$p"
    if [ -L "$p" ] || [ ! -d "$p" ]; then stop "$p is a link or not a folder; make it a real folder"; fi
    m=$(/usr/bin/stat -c %a "$p")
    if [ "$(/usr/bin/stat -c %u "$p")" != "$(/usr/bin/id -u)" ] || [ $((0$m & 022)) != 0 ]; then
      stop "$p must be root-owned and writable only by root: chown root:root $p; chmod go-w $p"
    fi
    if [ "$(/usr/bin/ls -ld "$p" | /usr/bin/cut -c11)" = + ]; then
      stop "$p has an access control list; remove it: setfacl -b $p"
    fi
  done

  # The short name, before the program is replaced: anything else there stops it now.
  k="$S/ekka-desk-host"
  if [ -L "$k" ] && [ "$(/usr/bin/readlink "$k")" = "$L/ekka-desk-host" ]; then link=keep
  elif [ -e "$k" ] || [ -L "$k" ]; then stop "$k is not a link to this installer; move it aside"
  else link=make; fi

  d=$(/usr/bin/mktemp -d /tmp/ekka-desk-host.XXXXXXXX)
  n=
  made=
  trap 'cd /; /usr/bin/rm -rf "$d"; [ -z "$n" ] || /usr/bin/rm -f "$n"; [ -z "$made" ] || /usr/bin/rm -f "$made"' EXIT
  cd "$d"

  r=$REPO/releases/download/host-v$v
  f=ekka-desk-host-$v-$t.tar.gz
  for x in "$f" "$f.sha256" "$f.sig" "$f.crt"; do
    fetch "$r/$x" "$x" || stop "there is no ekka-desk-host $v for this machine ($r/$x did not download)"
  done
  fetch "$COSIGN/$c" cosign || stop "cosign did not download ($COSIGN/$c)"

  echo "$s  cosign" | /usr/bin/sha256sum -c - >/dev/null || stop "the downloaded cosign is not the pinned one; nothing was placed"
  /usr/bin/chmod 0700 cosign
  # The published sha256 file must hold one line, and its digest must be this archive's own hash. `sha256sum -c`
  # is not used here: the file it reads chooses which file is checked.
  have=$(/usr/bin/sha256sum "$f" | /usr/bin/cut -d" " -f1)
  if [ "$(/usr/bin/wc -l < "$f.sha256")" != 1 ] || [ "$(/usr/bin/cut -d" " -f1 "$f.sha256")" != "$have" ] \
    || ! printf '%s\n' "$have" | /usr/bin/grep -Eqx '[0-9a-f]{64}'; then
    stop "the archive does not hash to its published sha256; nothing was placed"
  fi
  ./cosign verify-blob --certificate "$f.crt" --signature "$f.sig" \
    --certificate-oidc-issuer "$ISSUER" \
    --certificate-identity "$SIGNER@refs/tags/host-v$v" "$f" >/dev/null 2>cosign.err \
    || { /usr/bin/cat cosign.err >&2; stop "the archive is not signed by the release workflow for host-v$v; nothing was placed"; }
  echo "ekka-desk-host: sha256 and signature verified for host-v$v"

  # Only the one program, and only as a plain file.
  /usr/bin/tar -xzf "$f" ekka-desk-host
  if [ -L ekka-desk-host ] || [ ! -f ekka-desk-host ]; then stop "the archive does not hold a plain file named ekka-desk-host; nothing was placed"; fi

  # Staged under a name of its own in the destination folder, so two placements never share a file. The link is
  # made before the rename: if the link cannot be made, the program is not replaced; if the rename fails, a link
  # made here is taken away again (the trap). `mv -T` never moves into a folder of that name.
  if [ -d "$L/ekka-desk-host" ] && [ ! -L "$L/ekka-desk-host" ]; then stop "$L/ekka-desk-host is a folder; move it aside"; fi
  n=$(/usr/bin/mktemp "$L/.ekka-desk-host.XXXXXXXX")
  place ekka-desk-host "$n"
  if [ "$link" = make ]; then /usr/bin/ln -s "$L/ekka-desk-host" "$k"; made=$k; fi
  /usr/bin/mv -fT "$n" "$L/ekka-desk-host"
  n=
  made=

  echo "ekka-desk-host: placed $("$L/ekka-desk-host" version 2>/dev/null || echo "$v") at $L/ekka-desk-host"
  echo "Next: sudo ekka-desk-host install"
}

# The newest stable release's version: where GitHub's "latest" link for this repository leads. A release candidate
# is published as a pre-release and is never the latest.
latest() {
  u=$(/usr/bin/curl -q --proto =https -fsSLI -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") || return 1
  case "$u" in
    "$REPO"/releases/tag/host-v*) printf '%s\n' "${u##*/host-v}" ;;
    *) return 1 ;;
  esac
}

# A version is one line of digits and dots, or a release candidate of one. Nothing else reaches a URL or a path.
version_ok() {
  [ "$(printf '%s' "$1" | /usr/bin/wc -l)" -eq 0 ] && printf '%s\n' "$1" | /usr/bin/grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?'
}

# fetch <https url> <file>
fetch() { /usr/bin/curl -q --proto =https -fsSLo "$2" "$1"; }

# place <file> <destination>: root's, not writable by anyone else
place() { /usr/bin/install -o root -g root -m 0755 "$1" "$2"; }

stop() { echo "ekka-desk-host: $*" >&2; exit 1; }

{ main "$@"; }
