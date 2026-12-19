#!/usr/bin/env bash
# site-hash.sh <dir>: one sha256 over every path and file in <dir>. sign-index records it for the site it built, and
# deploy publishes only a site with the same hash. A link or anything but a file or folder fails it.
set -euo pipefail
cd "${1:?usage: site-hash.sh <dir>}"
if [ -n "$(find . ! -type f ! -type d -print -quit)" ]; then
  echo "site-hash.sh: $1 holds something that is neither a file nor a folder" >&2
  exit 1
fi
nl=$'\n'
if [ -n "$(find . -name "*$nl*" -print -quit)" ]; then  # a newline in a name could forge lines of the listing
  echo "site-hash.sh: $1 holds a name with a newline in it" >&2
  exit 1
fi
{ find . -type d -print0 | LC_ALL=C sort -z | xargs -0 -r printf 'd %s\n'
  find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -d' ' -f1
