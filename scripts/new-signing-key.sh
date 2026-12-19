#!/usr/bin/env bash
# Makes the package repository's signing key and puts it straight into this repository's CI secrets. The maintainer
# runs it once, on his own machine, from a clone of liberation-data/packages. Nobody else runs it with a real key.
#
#   scripts/new-signing-key.sh --backup-dir <folder outside this repository, e.g. a USB stick>
#
# What it does:
# 1. Checks gh is signed in and can see liberation-data/packages and its `publish` environment, and that no key is in
#    keys/ yet (replacing a key is a separate procedure: every user's keyring changes).
# 2. Makes one OpenPGP key, RSA 4096, certify + sign, no expiry, user ID "Liberation Data Packages
#    <packages@liberation-data.com>", in a temporary GNUPGHOME (in $XDG_RUNTIME_DIR, memory, when there is one) that is
#    wiped when the script ends, however it ends. The key has no passphrase: CI signs unattended, and a passphrase kept
#    in the same secret store would protect nothing.
# 3. Writes to --backup-dir, encrypted with a passphrase it asks for first (twice; from stdin when it isn't a
#    terminal), and checks the key's backup decrypts:
#      liberation-data-packages-<fingerprint>.secret.asc.gpg   the private key, for restoring it
#      liberation-data-packages-<fingerprint>.revoke.asc.gpg   its revocation certificate, if it is ever lost or leaked
#    Keep both offline and keep the passphrase in a password manager.
# 4. Pipes the armoured private key straight into
#      gh secret set PACKAGES_SIGNING_KEY --env publish -R liberation-data/packages
#    which reads it from stdin: it is never on a command line, in a file outside the temporary GNUPGHOME, or printed.
#    Sets the REPOSITORY variable PACKAGES_SIGNING_FINGERPRINT (the index job has no environment) to the fingerprint.
# 5. Writes the public key to keys/liberation-data.asc (commit it) and prints the fingerprint. Nothing else is printed
#    about the key.
#
# Needs gpg (2.2+) and gh. Environment for tests only: PACKAGES_REPO (default liberation-data/packages).
set -euo pipefail
umask 077

repo=${PACKAGES_REPO:-liberation-data/packages}
env_name=publish
uid='Liberation Data Packages <packages@liberation-data.com>'
here=$(cd "$(dirname "$0")/.." && pwd -P)
pubkey=$here/keys/liberation-data.asc

backup=
while [ $# -gt 0 ]; do
  case $1 in
    --backup-dir) backup=${2:?--backup-dir needs a folder}; shift 2 ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$backup" ] || { echo "usage: $0 --backup-dir <folder outside this repository>" >&2; exit 2; }
if [ ! -d "$backup" ] || [ ! -w "$backup" ]; then echo "$backup is not a folder you can write to" >&2; exit 1; fi
backup=$(cd "$backup" && pwd -P)
case "$backup/" in
  "$here"/*) echo "The backup folder must be outside this repository ($here)" >&2; exit 1 ;;
esac

if ! command -v gpg >/dev/null || ! command -v gh >/dev/null; then echo "Needs gpg and gh" >&2; exit 1; fi
[ ! -e "$pubkey" ] || { echo "$pubkey exists already: replacing the key is a separate procedure" >&2; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Sign in first: gh auth login" >&2; exit 1; }
gh api "repos/$repo/environments/$env_name" >/dev/null 2>&1 \
  || { echo "$repo has no '$env_name' environment you can see: create it first" >&2; exit 1; }

# The passphrase for the backup: asked before the key exists, so a typo costs nothing. read fails at end of input
# (a piped passphrase with no line break after it, or Ctrl-D): what it read is kept, and the checks below say why an
# empty or short one is refused, rather than set -e ending the script without a word.
pass1='' pass2=''
if [ -t 0 ]; then
  IFS= read -r -s -p 'Passphrase for the encrypted backup: ' pass1 || true; echo >&2
  IFS= read -r -s -p 'Again: ' pass2 || true; echo >&2
else
  IFS= read -r pass1 || true; pass2=$pass1
fi
[ "$pass1" = "$pass2" ] || { echo "The passphrases differ" >&2; exit 1; }
[ ${#pass1} -ge 12 ] || { echo "Use a passphrase of 12 characters or more" >&2; exit 1; }

base=${XDG_RUNTIME_DIR:-}
if [ -z "$base" ] || [ ! -d "$base" ] || [ ! -w "$base" ]; then base=${TMPDIR:-/tmp}; fi
GNUPGHOME=$(mktemp -d "$base/ld-signing.XXXXXXXX")
export GNUPGHOME
cleanup() {
  if [ -n "${GNUPGHOME:-}" ] && [ -d "$GNUPGHOME" ]; then
    gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true
    find "$GNUPGHOME" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf -- "$GNUPGHOME"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM  # exit runs the EXIT trap, so cleanup runs on these too

g() { gpg --batch --no-tty --quiet --pinentry-mode loopback "$@"; }
g --passphrase '' --quick-generate-key "$uid" rsa4096 cert,sign never 2>/dev/null
fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
[[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || { echo "No key was made" >&2; exit 1; }

# The backups first, encrypted with the passphrase (given to gpg on a pipe, never on its command line), and checked,
# so the key is never in CI without a backup.
secret_out=$backup/liberation-data-packages-$fpr.secret.asc.gpg
revoke_out=$backup/liberation-data-packages-$fpr.revoke.asc.gpg
if [ -e "$secret_out" ] || [ -e "$revoke_out" ]; then echo "A backup for $fpr is in $backup already" >&2; exit 1; fi
g --armor --export-secret-keys "$fpr" \
  | g --symmetric --armor --cipher-algo AES256 --passphrase-fd 3 --output "$secret_out" 3< <(printf '%s\n' "$pass1")
# gpg wrote a revocation certificate when it made the key. To use it: decrypt it, delete the ':' that starts its
# "-----BEGIN PGP PUBLIC KEY BLOCK-----" line, and gpg --import it with the public key.
rev=$GNUPGHOME/openpgp-revocs.d/$fpr.rev
[ -s "$rev" ] || { echo "gpg wrote no revocation certificate" >&2; exit 1; }
g --symmetric --armor --cipher-algo AES256 --passphrase-fd 3 --output "$revoke_out" "$rev" 3< <(printf '%s\n' "$pass1")
g --decrypt --passphrase-fd 3 "$secret_out" 3< <(printf '%s\n' "$pass1") | grep -q 'BEGIN PGP PRIVATE KEY BLOCK' \
  || { echo "The backup of the key doesn't decrypt: nothing was set in CI" >&2; exit 1; }
unset pass1 pass2

# The private key goes only to gh's stdin.
g --armor --export-secret-keys "$fpr" | gh secret set PACKAGES_SIGNING_KEY --env "$env_name" -R "$repo" >/dev/null
gh variable set PACKAGES_SIGNING_FINGERPRINT -R "$repo" --body "$fpr" >/dev/null

mkdir -p "$here/keys"
(umask 022; gpg --batch --armor --export "$fpr" > "$pubkey")

echo "Fingerprint: $fpr"
echo "Set PACKAGES_SIGNING_KEY in $repo ($env_name) and PACKAGES_SIGNING_FINGERPRINT in $repo."
echo "Backups (encrypted): $secret_out"
echo "                     $revoke_out"
echo "Public key: $pubkey (commit it)."
