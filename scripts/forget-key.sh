#!/usr/bin/env bash
# Removes the gpg home scripts/import-key.sh made, its agent first. Also when the import failed after the home was
# made (a wrong fingerprint): GNUPGHOME isn't in the job's environment then, so the home is named here.
home="${GNUPGHOME:-$RUNNER_TEMP/gnupg}"
if [ -d "$home" ]; then
  gpgconf --homedir "$home" --kill all || true
  rm -rf -- "$home"
fi
