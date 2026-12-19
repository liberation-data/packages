#!/usr/bin/env bash
# The publish workflow's keyed jobs: imports the signing key (SIGNING_KEY, the publish environment's
# PACKAGES_SIGNING_KEY) into a gpg home of its own, checks it is SIGNING_FPR, and hands GNUPGHOME and SIGNING_FPR to the
# job's later steps. scripts/forget-key.sh, run whatever happens, removes it.
set -euo pipefail
[ -n "${SIGNING_KEY:-}" ] || { echo "::error::PACKAGES_SIGNING_KEY isn't set in the publish environment"; exit 1; }
[[ "${SIGNING_FPR:-}" =~ ^[0-9A-F]{40}$ ]] || { echo "::error::PACKAGES_SIGNING_FINGERPRINT isn't a fingerprint"; exit 1; }
export GNUPGHOME="$RUNNER_TEMP/gnupg"
install -d -m 700 "$GNUPGHOME"
printf '%s\n' "$SIGNING_KEY" | gpg --batch --quiet --import
gpg --batch --with-colons --list-secret-keys "$SIGNING_FPR" | grep -q "^fpr:*$SIGNING_FPR:" \
  || { echo "::error::the signing key isn't $SIGNING_FPR"; exit 1; }
echo "GNUPGHOME=$GNUPGHOME" >> "$GITHUB_ENV"
echo "SIGNING_FPR=$SIGNING_FPR" >> "$GITHUB_ENV"
