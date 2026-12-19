#!/usr/bin/env bash
# check() takes its condition as code in single quotes and evals it, so variables in it are meant to expand later and
# variables set for it are used there.
# shellcheck disable=SC2016,SC2034
# End-to-end test of the package repository, in containers, with nothing from the real GitHub or Cloudflare:
#
# - a builder container (test/Containerfile: the publish runner's tools) makes a throwaway key and dummy releases of
#   one product (ld-selftest, test/products.toml), and runs scripts/publish.py on them, as the workflow does;
# - test/mock_hosts.py stands in for the index host (Cloudflare Pages, applying the built _redirects), github.com
#   and its asset host, over HTTPS with a test CA;
# - a Fedora client and an Ubuntu client add the repository as the README says, install, upgrade and roll back;
# - tampered or unsigned indexes and a tampered package are refused;
# - the hosts' logs prove apt and dnf followed the redirects to the asset host;
# - scripts/verify-site.py checks the site from outside, and fails on each spoiled one.
#
#   test/e2e.sh <empty work folder>
# Environment: CONTAINER_RUNTIME (podman or docker; default: whichever is found), UBUNTU_IMAGE, FEDORA_IMAGE.
# Needs python3, openssl and curl on the host, and ports 18443-18445 free on 127.0.0.1.
set -euo pipefail

work=${1:?usage: e2e.sh <empty work folder>}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)
[ -z "$(ls -A "$work")" ] || { echo "$work must be empty" >&2; exit 1; }
src=$(cd "$(dirname "$0")/.." && pwd -P)
rt=${CONTAINER_RUNTIME:-$(command -v podman || command -v docker || true)}
[ -n "$rt" ] || { echo "Needs podman or docker" >&2; exit 1; }
ubuntu_image=${UBUNTU_IMAGE:-docker.io/library/ubuntu:24.04}
fedora_image=${FEDORA_IMAGE:-docker.io/library/fedora:latest}
builder_image=ld-packages-e2e-builder
site_url=https://packages.test:18443
github=https://github.test:18444
hosts=(--add-host packages.test:127.0.0.1 --add-host github.test:127.0.0.1 --add-host assets.test:127.0.0.1)
releases=$work/gh/liberation-data/selftest

containers=()
server_pid=
# The keyrings (gnupg, gnupg-other) are used only inside builder containers, whose gpg daemons end with the container;
# stopping them here as well, by --homedir, covers a test that is cut short mid-container.
stop_gpg() {
  local d
  for d in "$work/gnupg" "$work/gnupg-other"; do
    [ ! -d "$d" ] || gpgconf --homedir "$d" --kill all >/dev/null 2>&1 || true
  done
}
cleanup() {
  local c
  for c in "${containers[@]}"; do "$rt" rm -f "$c" >/dev/null 2>&1 || true; done
  [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
  stop_gpg
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fails=0
pass() { echo "ok   $1"; }
failed() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then pass "$1"; else failed "$1"; fi; }
step() { echo; echo "== $*"; }

# --- tools --------------------------------------------------------------------------------------------------------

step "Builder image, test CA, throwaway keys"
"$rt" build -q -t "$builder_image" -f "$src/test/Containerfile" "$src/test" >/dev/null
b() { "$rt" run --rm --network host "${hosts[@]}" -v "$src:/src:ro,z" -v "$work:/work:z" -e GNUPGHOME=/work/gnupg \
        -e CURL_CA_BUNDLE=/work/tls/ca.crt "$builder_image" "$@"; }

mkdir -p "$work/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=e2e-test-ca -keyout "$work/tls/ca.key" \
  -out "$work/tls/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=packages.test -keyout "$work/tls/host.key" -out "$work/tls/host.csr" 2>/dev/null
printf 'subjectAltName=DNS:packages.test,DNS:github.test,DNS:assets.test\n' > "$work/tls/ext.cnf"
openssl x509 -req -in "$work/tls/host.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -CAcreateserial -days 2 \
  -extfile "$work/tls/ext.cnf" -out "$work/tls/host.crt" 2>/dev/null
chmod 644 "$work/tls/ca.crt"

b bash -c '
  set -e
  mkdir -m 700 /work/gnupg /work/gnupg-other
  gpg --batch --quiet --passphrase "" --quick-generate-key "E2E Test <e2e@example.test>" rsa3072 cert,sign never
  gpg --batch --with-colons --list-secret-keys | awk -F: "\$1==\"fpr\" {print \$10; exit}" > /work/fpr
  mkdir -p /work/keys && gpg --batch --armor --export "$(cat /work/fpr)" > /work/keys/liberation-data.asc
  GNUPGHOME=/work/gnupg-other gpg --batch --quiet --passphrase "" --quick-generate-key "Other <other@example.test>" rsa3072 cert,sign never
  gpgconf --kill all; GNUPGHOME=/work/gnupg-other gpgconf --kill all
  chmod -R a+rX /work/gnupg /work/gnupg-other' 2>/dev/null
fpr=$(cat "$work/fpr")
check "throwaway key made" '[[ "$fpr" =~ ^[0-9A-F]{40}$ ]]'

# --- releases and the first publish -------------------------------------------------------------------------------

step "Dummy releases: v0.8.0 (excluded), v0.9.0 (no marker), v0.9.5 (unreadable .deb), v0.9.7 (obsoletes), v0.9.8 (.deb not UTF-8), v1.0.0, v2.0.0 (pre-release)"
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v0.8.0 0.8.0 >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v0.9.0 0.9.0 --no-marker >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v0.9.5 0.9.5 >/dev/null
printf 'not a deb' > "$releases/v0.9.5/ld-selftest-linux-amd64.deb"
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v0.9.7 0.9.7 --obsoletes >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v0.9.8 0.9.8 --latin1 >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v1.0.0 1.0.0 >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v2.0.0 2.0.0 >/dev/null
touch "$releases/v2.0.0/PRERELEASE"

# As the workflow runs it: check and index in a keyring with no secret key (/work/gnupg-none, empty), sign-rpms and
# sign-index in the key's. Each step reads only the files the one before wrote.
pub() { b python3 -I /src/scripts/publish.py "$@"; }
publish() {  # publish <site folder name> [--require ...]
  local out=$1; shift
  local common=(--config /src/test/products.toml --source local:/work/gh --work /work/build --github "$github")
  b env GNUPGHOME=/work/gnupg-none python3 -I /src/scripts/publish.py check "${common[@]}" --public-key /work/keys/liberation-data.asc \
      --plan "/work/$out.plan" "$@" \
    && pub sign-rpms "${common[@]}" --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" --plan "/work/$out.plan" \
      --signed "/work/$out.signed" \
    && b env GNUPGHOME=/work/gnupg-none python3 -I /src/scripts/publish.py index "${common[@]}" \
      --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" --plan "/work/$out.plan" --signed "/work/$out.signed" \
      --out "/work/$out.unsigned" --site-url "$site_url" \
    && pub sign-index --config /src/test/products.toml --public-key /work/keys/liberation-data.asc \
    --site-url "$site_url" --github "$github" --source local:/work/gh --site "/work/$out.unsigned" --out "/work/$out" --key-fpr "$fpr"
}
mkdir -p "$work/build" "$work/gnupg-none" && chmod 700 "$work/gnupg-none"
step "Publish (expect only v1.0.0)"
publish site-1 --require ld-selftest=liberation-data/selftest@v1.0.0 > "$work/publish-1.log" 2>&1 \
  || { cat "$work/publish-1.log"; failed "publish v1.0.0"; exit 1; }
cat "$work/publish-1.log"
versions() { python3 -I -c 'import json,sys; print(" ".join(p["version"] for p in json.load(open(sys.argv[1]))["packages"]))' "$1"; }
check "only v1.0.0 is published" '[ "$(versions "$work/site-1/packages.json")" = "1.0.0" ]'
check "v0.9.0 is skipped for its missing marker" 'grep -q "v0.9.0.*installed-by-package marker" "$work/publish-1.log"'
check "v0.9.5 is skipped for its unreadable .deb" 'grep -q "v0.9.5: a package is not readable.*not published" "$work/publish-1.log"'
check "v0.9.7 is skipped for obsoleting another package" 'grep -q "v0.9.7 .*obsoletes other-product.*not published" "$work/publish-1.log"'
check "v0.9.8 is skipped for a .deb control that isn't UTF-8" 'grep -q "v0.9.8: a package is not readable.*utf-8.*not published" "$work/publish-1.log"'
check "the signed rpm is attached to the packages release" '[ -f "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm" ]'
check "_redirects sends the product's pool to its releases" 'grep -qx "/deb/pool/selftest/:tag/:file $github/liberation-data/selftest/releases/download/:tag/:file 302" "$work/site-1/_redirects"'
check "the setup files name the site" 'grep -q "^baseurl=$site_url/rpm$" "$work/site-1/liberation-data.repo" && grep -q "^URIs: $site_url/deb$" "$work/site-1/liberation-data.sources"'

step "The keyed steps trust nothing the unkeyed ones could forge"
# Each spoiled plan or site below must be refused by the step that reads it, naming why.
spoil_plan() {  # spoil_plan <name> <python statement on p, the plan> : writes $work/<name>.plan from site-1's
  python3 -I -c 'import json, sys
p = json.load(open(sys.argv[1]))
exec(sys.argv[3])
json.dump(p, open(sys.argv[2], "w"))' "$work/site-1.plan" "$work/$1.plan" "$2"
}
index_from() {  # index_from <plan name> : the index step on that plan, with site-1's signed list
  b env GNUPGHOME=/work/gnupg-none python3 -I /src/scripts/publish.py index --config /src/test/products.toml \
    --source local:/work/gh --work /work/build --github "$github" --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" \
    --plan "/work/$1.plan" --signed /work/site-1.signed --out "/work/site-$1" --site-url "$site_url"
}
spoil_plan p-deb 'p["releases"][0]["deb_sha256"] = "0" * 64'
index_from p-deb > "$work/p-deb.log" 2>&1 && rc=0 || rc=$?
check "index refuses a plan whose .deb digest isn't the release asset's" '[ "$rc" != 0 ] && grep -q "digest is not the plan" "$work/p-deb.log"'
spoil_plan p-pre 'p["releases"][0]["tag"] = "v2.0.0"'
index_from p-pre > "$work/p-pre.log" 2>&1 && rc=0 || rc=$?
check "index refuses a plan naming a pre-release" '[ "$rc" != 0 ] && grep -q "is not a full release" "$work/p-pre.log"'
spoil_plan p-excl 'p["releases"][0]["tag"] = "v0.8.0"'
index_from p-excl > "$work/p-excl.log" 2>&1 && rc=0 || rc=$?
check "index refuses a plan naming an excluded release" '[ "$rc" != 0 ] && grep -q "not a publishable tag" "$work/p-excl.log"'
spoil_plan p-stanza 'p["packages"] += "\n" + p["packages"].replace("1.0.0", "0.9.0")'
index_from p-stanza > "$work/p-stanza.log" 2>&1 && rc=0 || rc=$?
check "index refuses an apt stanza the plan doesn't publish" '[ "$rc" != 0 ] && grep -q "stanzas for" "$work/p-stanza.log"'
spoil_plan p-sha 'import re; p["packages"] = re.sub("SHA256: [0-9a-f]+", "SHA256: " + "1" * 64, p["packages"])'
index_from p-sha > "$work/p-sha.log" 2>&1 && rc=0 || rc=$?
check "index refuses an apt stanza whose sha256 isn't the release asset's" '[ "$rc" != 0 ] && grep -q "is not that package" "$work/p-sha.log"'
spoil_plan p-field 'p["packages"] = p["packages"].replace("\nVersion:", "\nConflicts: libc6\nVersion:", 1)'
index_from p-field > "$work/p-field.log" 2>&1 && rc=0 || rc=$?
check "index refuses an apt stanza with a field the .deb doesn't give" '[ "$rc" != 0 ] && grep -q "is not what the release .deb files give" "$work/p-field.log"'
spoil_plan p-prod 'p["releases"][0]["repo"] = "liberation-data/other"'
index_from p-prod > "$work/p-prod.log" 2>&1 && rc=0 || rc=$?
check "index refuses a plan naming a product products.toml doesn't list" '[ "$rc" != 0 ] && grep -q "does not list" "$work/p-prod.log"'
spoil_plan p-file 'p["releases"][0]["rpm_file"] = "../x.rpm"'
b env GNUPGHOME=/work/gnupg python3 -I /src/scripts/publish.py sign-rpms --config /src/test/products.toml \
  --source local:/work/gh --work /work/build --github "$github" --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" \
  --plan /work/p-file.plan --signed /work/p-file.signed > "$work/p-file.log" 2>&1 && rc=0 || rc=$?
check "sign-rpms refuses a plan whose rpm file name isn't the package's" '[ "$rc" != 0 ] && grep -q "rpm file name" "$work/p-file.log"'
cp -r "$work/site-1" "$work/site-unsigned" && rm -f "$work/site-unsigned/rpm/repodata/repomd.xml.asc" \
  "$work/site-unsigned/deb/dists/stable/InRelease" "$work/site-unsigned/deb/dists/stable/Release.gpg"
python3 -I -c 'import gzip, sys  # the same Packages, compressed again: other bytes than Release lists
d = sys.argv[1]; open(d + ".gz", "wb").write(gzip.compress(open(d, "rb").read(), compresslevel=1, mtime=1))' \
  "$work/site-unsigned/deb/dists/stable/main/binary-amd64/Packages"
pub sign-index --config /src/test/products.toml --public-key /work/keys/liberation-data.asc \
    --site-url "$site_url" --github "$github" --source local:/work/gh --site /work/site-unsigned --out /work/s-idx-signed --key-fpr "$fpr" > "$work/s-idx.log" 2>&1 && rc=0 || rc=$?
check "sign-index refuses a site whose Packages.gz isn't what Release lists" '[ "$rc" != 0 ] && grep -q "is not the file" "$work/s-idx.log"'
check "sign-index signed nothing then" '[ ! -e "$work/s-idx-signed/deb/dists/stable/InRelease" ] && [ ! -e "$work/s-idx-signed/rpm/repodata/repomd.xml.asc" ]'
pub sign-index --config /src/test/products.toml --public-key /work/keys/liberation-data.asc \
    --site-url "$site_url" --github "$github" --source local:/work/gh --site /work/site-1 --out /work/s-twice-signed --key-fpr "$fpr" > "$work/s-twice.log" 2>&1 && rc=0 || rc=$?
check "sign-index refuses a site already signed" '[ "$rc" != 0 ] && grep -q "signed already" "$work/s-twice.log"'
unsigned_copy() {  # unsigned_copy <name>: site-1 without its signatures, as the index step hands it on
  cp -r "$work/site-1" "$work/$1" && rm -f "$work/$1/rpm/repodata/repomd.xml.asc" \
    "$work/$1/deb/dists/stable/InRelease" "$work/$1/deb/dists/stable/Release.gpg"
}
sign_spoiled() {  # sign_spoiled <name>: sign-index on that copy, its output in $work/<name>.log
  pub sign-index --config /src/test/products.toml --public-key /work/keys/liberation-data.asc \
    --site-url "$site_url" --github "$github" --source local:/work/gh --site "/work/$1" --out "/work/$1-signed" --key-fpr "$fpr" > "$work/$1.log" 2>&1
}
unsigned_copy s-repo && sed -i 's/^gpgcheck=1$/gpgcheck=0/' "$work/s-repo/liberation-data.repo"
sign_spoiled s-repo && rc=0 || rc=$?
check "sign-index refuses a .repo that turns off gpgcheck" '[ "$rc" != 0 ] && grep -q "liberation-data.repo is not what" "$work/s-repo.log" && [ ! -e "$work/s-repo/deb/dists/stable/InRelease" ]'
unsigned_copy s-redir && printf '/deb/pool/* https://elsewhere.test/:splat 302\n' >> "$work/s-redir/_redirects"
sign_spoiled s-redir && rc=0 || rc=$?
check "sign-index refuses a _redirects with a rule of its own" '[ "$rc" != 0 ] && grep -q "_redirects is not what" "$work/s-redir.log"'
unsigned_copy s-key && printf 'x' >> "$work/s-key/liberation-data.asc"
sign_spoiled s-key && rc=0 || rc=$?
check "sign-index refuses a served key that isn't the key" '[ "$rc" != 0 ] && grep -q "liberation-data.asc is not what" "$work/s-key.log"'
unsigned_copy s-worker && printf 'export default {}\n' > "$work/s-worker/_worker.js"
sign_spoiled s-worker && rc=0 || rc=$?
check "sign-index refuses a site with a file the index step doesn't write (a Pages _worker.js)" '[ "$rc" != 0 ] && grep -q "_worker.js" "$work/s-worker.log" && [ ! -e "$work/s-worker/deb/dists/stable/InRelease" ]'
unsigned_copy s-page && printf '<h1>Install</h1>\n' > "$work/s-page/deb/install.html"
sign_spoiled s-page && rc=0 || rc=$?
check "sign-index refuses a site with a page below the top level the index step doesn't write" '[ "$rc" != 0 ] && grep -q "deb/install.html" "$work/s-page.log" && [ ! -e "$work/s-page/deb/dists/stable/InRelease" ]'
unsigned_copy s-repomd && sed -i 's|<revision>|<h:script xmlns:h="http://www.w3.org/1999/xhtml">alert(1)</h:script><revision>|' "$work/s-repomd/rpm/repodata/repomd.xml"
sign_spoiled s-repomd && rc=0 || rc=$?
check "sign-index refuses a repomd.xml a browser would run as a page" '[ "$rc" != 0 ] && grep -q "elements that aren" "$work/s-repomd.log"'
unsigned_copy s-front && sed -i 's|/liberation-data.repo |/elsewhere.repo |' "$work/s-front/index.html"
sign_spoiled s-front && rc=0 || rc=$?
check "sign-index refuses a front page that isn't the template's" '[ "$rc" != 0 ] && grep -q "index.html is not what" "$work/s-front.log"'
unsigned_copy s-digest && python3 -c 'import json, sys
p = sys.argv[1]; d = json.load(open(p)); x = d["packages"][0]
x["deb_sha256"] = ("0" if x["deb_sha256"][0] != "0" else "1") + x["deb_sha256"][1:]
json.dump(d, open(p, "w"), indent=1)' "$work/s-digest/packages.json"
sign_spoiled s-digest && rc=0 || rc=$?
check "sign-index refuses a listing whose .deb isn't the one GitHub holds" '[ "$rc" != 0 ] && grep -q "is the listed one" "$work/s-digest.log" && [ ! -e "$work/s-digest-signed/deb/dists/stable/InRelease" ]'
reindex() {  # reindex <name> [Packages.xz text]: compressed copies of that copy's Packages and a Release over them, as a
  # taken-over index step would write them, so only sign-index's checks against GitHub stand in the way
  local bin="$work/$1/deb/dists/stable/main/binary-amd64"
  python3 -I -c 'import gzip, lzma, sys
d = open(sys.argv[1] + "/Packages", "rb").read()
open(sys.argv[1] + "/Packages.gz", "wb").write(gzip.compress(d))
open(sys.argv[1] + "/Packages.xz", "wb").write(lzma.compress(sys.argv[2].encode() if len(sys.argv) > 2 else d))' "$bin" "${@:2}"
  b bash -c "cd /work/$1/deb/dists/stable && apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false \
    -o APT::FTPArchive::SHA512=false release . > /tmp/Release && mv /tmp/Release Release"
}
unsigned_copy s-pkgname && sed -i '0,/^Package: /s/^Package: .*/Package: other-name/' "$work/s-pkgname/deb/dists/stable/main/binary-amd64/Packages"
reindex s-pkgname
sign_spoiled s-pkgname && rc=0 || rc=$?
check "sign-index refuses an apt index naming a package the listing doesn't" '[ "$rc" != 0 ] && grep -q "is not that package" "$work/s-pkgname.log"'
unsigned_copy s-xz && reindex s-xz "$(cat "$work/s-xz/deb/dists/stable/main/binary-amd64/Packages")

$(sed 's/v1\.0\.0/v0.9.0/; s/^Version: 1\.0\.0/Version: 0.9.0/' "$work/s-xz/deb/dists/stable/main/binary-amd64/Packages")"
sign_spoiled s-xz && rc=0 || rc=$?
check "sign-index refuses a Packages.xz (what apt reads) that isn't Packages" '[ "$rc" != 0 ] && grep -q "Packages.xz is not Packages" "$work/s-xz.log"'
unsigned_copy s-good
sign_spoiled s-good && rc=0 || rc=$?
check "sign-index signs the index step's own site" '[ "$rc" = 0 ] && [ -s "$work/s-good-signed/deb/dists/stable/InRelease" ]'
unsigned_copy s-trim && cp "$(ls "$work"/s-trim/rpm/repodata/*-primary.xml.gz | head -1)" \
  "$work/s-trim/rpm/repodata/$(printf '%064d' 7)-other.xml.gz"
sign_spoiled s-trim && rc=0 || rc=$?
check "the signed site holds only what repomd.xml lists, not every file the index step left" '[ "$rc" = 0 ] && [ ! -e "$work/s-trim-signed/rpm/repodata/$(printf "%064d" 7)-other.xml.gz" ] && [ -s "$work/s-trim-signed/rpm/repodata/repomd.xml.asc" ]'
check "sign-index never writes into the index step's folder" '[ ! -e "$work/s-good/deb/dists/stable/InRelease" ]'

publish site-x --require ld-selftest=liberation-data/selftest@v0.9.0 > "$work/publish-x.log" 2>&1 && rc=0 || rc=$?
check "a dispatched release without the marker fails the run" '[ "$rc" != 0 ] && grep -q "installed-by-package marker" "$work/publish-x.log"'
publish site-y --require ld-selftest=liberation-data/selftest@v0.8.0 > "$work/publish-y.log" 2>&1 && rc=0 || rc=$?
check "a dispatched excluded release fails the run" '[ "$rc" != 0 ] && grep -q "excluded" "$work/publish-y.log"'
publish site-z --require ld-selftest=liberation-data/other@v1.0.0 > "$work/publish-z.log" 2>&1 && rc=0 || rc=$?
check "a dispatch from a repository not on the allowlist fails the run" '[ "$rc" != 0 ] && grep -q "is not in" "$work/publish-z.log"'
b env GNUPGHOME=/work/gnupg-other python3 -I /src/scripts/publish.py --config /src/test/products.toml --source local:/work/gh \
  --out /work/site-k --work /work/build --key-fpr "$fpr" --public-key /work/keys/liberation-data.asc > "$work/publish-k.log" 2>&1 && rc=0 || rc=$?
check "a keyring without the secret key fails the run, saying so" '[ "$rc" != 0 ] && grep -q "has no secret key" "$work/publish-k.log"'

ln -sfn site-1 "$work/site"
step "Hosts"
python3 -I "$src/test/mock_hosts.py" --site "$work/site" --releases "$work/gh" --cert "$work/tls/host.crt" \
  --key "$work/tls/host.key" --log "$work/access.log" --index-port 18443 --github-port 18444 --assets-port 18445 &
server_pid=$!
for _ in $(seq 50); do
  curl -fs --cacert "$work/tls/ca.crt" --resolve packages.test:18443:127.0.0.1 "$site_url/liberation-data.repo" >/dev/null && break
  sleep 0.2
done
check "the index host answers" 'curl -fs --cacert "$work/tls/ca.crt" --resolve packages.test:18443:127.0.0.1 "$site_url/liberation-data.repo" >/dev/null'

# --- clients ------------------------------------------------------------------------------------------------------

step "Clients"
client() { "$rt" run -d --network host "${hosts[@]}" -v "$work/tls/ca.crt:/e2e-ca.crt:ro,z" "$1" sleep 1800; }
F=$(client "$fedora_image"); containers+=("$F")
U=$(client "$ubuntu_image"); containers+=("$U")
fx() { "$rt" exec "$F" bash -c "$1"; }
ux() { "$rt" exec "$U" bash -c "$1"; }
dnfx="dnf -y -q --disablerepo='*' --enablerepo=liberation-data"
rpm_version() { fx 'rpm -q --qf "%{VERSION}" ld-selftest'; }
deb_version() { ux 'dpkg-query -W -f="\${Version}" ld-selftest'; }

# Fedora, as the README says (with sudo dropped and the test CA trusted).
fx "cp /e2e-ca.crt /etc/pki/ca-trust/source/anchors/e2e-ca.crt && update-ca-trust"
fx "curl -fsSLo /etc/yum.repos.d/liberation-data.repo $site_url/liberation-data.repo" \
  && fx "$dnfx install ld-selftest" > "$work/fedora-install.log" 2>&1 && rc=0 || rc=$?
[ "$rc" = 0 ] || cat "$work/fedora-install.log"
check "Fedora: dnf installs ld-selftest 1.0.0" '[ "$(rpm_version)" = 1.0.0 ]'
check "Fedora: the installed rpm is signed by the key" 'fx "rpm -q --qf \"%{RSAHEADER:pgpsig}\" ld-selftest" | grep -qi "${fpr: -16}"'
check "Fedora: the marker says dnf" 'fx "cat /usr/share/ld-selftest/installed-by-package" | grep -qx "manager=dnf"'

# Ubuntu, as the README says, with apt's own downloader standing in for curl (the image has no curl) and the test CA
# given to apt.
ux "mv /etc/apt/sources.list.d/ubuntu.sources /root/ubuntu.sources.off \
    && printf 'Acquire::https::CAInfo \"/e2e-ca.crt\";\n' > /etc/apt/apt.conf.d/99e2e-ca \
    && install -d -m 0755 /etc/apt/keyrings \
    && /usr/lib/apt/apt-helper download-file $site_url/liberation-data.asc /etc/apt/keyrings/liberation-data.asc \
    && /usr/lib/apt/apt-helper download-file $site_url/liberation-data.sources /etc/apt/sources.list.d/liberation-data.sources \
    && chmod 644 /etc/apt/keyrings/liberation-data.asc /etc/apt/sources.list.d/liberation-data.sources" >/dev/null 2>&1
ux "apt-get update -q && apt-get install -y -q ld-selftest" > "$work/ubuntu-install.log" 2>&1 && rc=0 || rc=$?
[ "$rc" = 0 ] || cat "$work/ubuntu-install.log"
check "Ubuntu: apt installs ld-selftest 1.0.0" '[ "$(deb_version)" = 1.0.0 ]'
check "Ubuntu: the marker says apt" 'ux "cat /usr/share/ld-selftest/installed-by-package" | grep -qx "manager=apt"'

step "Redirects followed (from the hosts' logs)"
logged() { grep -E -q "$1" "$work/access.log"; }
check "apt: the index host sent the .deb to github" 'logged "^\S+ index GET /deb/pool/selftest/v1\.0\.0/ld-selftest-linux-amd64\.deb 302 -> $github/liberation-data/selftest/releases/download/v1\.0\.0/ld-selftest-linux-amd64\.deb$"'
check "apt: github sent it on to the asset host" 'logged "^\S+ github GET /liberation-data/selftest/releases/download/v1\.0\.0/ld-selftest-linux-amd64\.deb 302 "'
check "apt: the asset host served it" 'logged "^\S+ assets GET \S+ 200 liberation-data/selftest/v1\.0\.0/ld-selftest-linux-amd64\.deb$"'
check "dnf: github sent the signed rpm to the asset host (xml:base)" 'logged "^\S+ github GET /liberation-data/packages/releases/download/ld-selftest-v1\.0\.0/ld-selftest-1\.0\.0-1\.x86_64\.rpm 302 "'
check "dnf: the asset host served it" 'logged "^\S+ assets GET \S+ 200 liberation-data/packages/ld-selftest-v1\.0\.0/ld-selftest-1\.0\.0-1\.x86_64\.rpm$"'
check "neither client fetched a package from the index host itself" '! logged "^\S+ index GET \S+\.(deb|rpm) 200"'

# --- upgrade and rollback -----------------------------------------------------------------------------------------

step "Publish v1.0.1; upgrade; roll back"
signed_before=$(sha256sum "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm")
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v1.0.1 1.0.1 >/dev/null
publish site-2 --require ld-selftest=liberation-data/selftest@v1.0.1 > "$work/publish-2.log" 2>&1 \
  || { cat "$work/publish-2.log"; failed "publish v1.0.1"; exit 1; }
check "v1.0.1 and v1.0.0 are published" '[ "$(versions "$work/site-2/packages.json")" = "1.0.1 1.0.0" ]'
check "v1.0.0's signed rpm is reused, not signed again" '[ "$(sha256sum "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm")" = "$signed_before" ] && grep -q "v1.0.0: signed rpm already on" "$work/publish-2.log"'
ln -sfn site-2 "$work/site"

fx "$dnfx --refresh upgrade ld-selftest" > "$work/fedora-upgrade.log" 2>&1 || cat "$work/fedora-upgrade.log"
check "Fedora: dnf upgrade brings 1.0.1" '[ "$(rpm_version)" = 1.0.1 ]'
ux "apt-get update -q && apt-get upgrade -y -q" > "$work/ubuntu-upgrade.log" 2>&1 || cat "$work/ubuntu-upgrade.log"
check "Ubuntu: apt upgrade brings 1.0.1" '[ "$(deb_version)" = 1.0.1 ]'
fx "$dnfx downgrade ld-selftest" > "$work/fedora-downgrade.log" 2>&1 || cat "$work/fedora-downgrade.log"
check "Fedora: dnf downgrade rolls back to 1.0.0" '[ "$(rpm_version)" = 1.0.0 ]'
ux "apt-get install -y -q --allow-downgrades ld-selftest=1.0.0" > "$work/ubuntu-downgrade.log" 2>&1 || cat "$work/ubuntu-downgrade.log"
check "Ubuntu: apt install ld-selftest=1.0.0 rolls back" '[ "$(deb_version)" = 1.0.0 ]'

step "Checked from outside (scripts/verify-site.py)"
b python3 -I /src/scripts/verify-site.py --site-url "$site_url" --public-key /work/keys/liberation-data.asc --expect /work/site-2 \
  --wait 5 > "$work/verify-good.log" 2>&1 && rc=0 || rc=$?
cat "$work/verify-good.log"
check "verify-site passes on the good site, both packages through redirects" '[ "$rc" = 0 ] && grep -q "^apt ld-selftest 1.0.1: 2 redirect(s), 200" "$work/verify-good.log" && grep -q "^dnf ld-selftest 1.0.1: 1 redirect(s), 200" "$work/verify-good.log"'

# --- refused ------------------------------------------------------------------------------------------------------

step "Tampered and unsigned files are refused"
n=0
bad_site() {  # bad_site <name>: a copy of site-2 to spoil, made live
  cp -a "$work/site-2" "$work/$1"
  ln -sfn "$1" "$work/site"
}
apt_fresh() {  # apt update into empty lists, as a client that hasn't seen this repository
  n=$((n + 1))
  ux "mkdir -p /tmp/lists-$n/partial && apt-get update -o Dir::State::Lists=/tmp/lists-$n 2>&1"
}
dnf_fresh() {  # dnf with an empty cache
  n=$((n + 1))
  fx "dnf -y --disablerepo='*' --enablerepo=liberation-data --setopt=system_cachedir=/var/tmp/dnf-$n \
      --setopt=cachedir=/var/tmp/dnf-$n --refresh $1 2>&1"
}
refused() {  # refused <name> <pattern> <command...>: the command fails, saying <pattern>
  local name=$1 pattern=$2 output rc
  shift 2
  output=$("$@") && rc=0 || rc=$?
  if [ "$rc" != 0 ] || grep -E -q "^(E:|Err:)" <<<"$output"; then
    if grep -E -q "$pattern" <<<"$output"; then pass "$name"; return; fi
  fi
  failed "$name"
  printf '%s\n' "$output" | tail -8 | sed 's/^/     /'
}
v=0
verify_refuses() {  # verify_refuses <name> <pattern>: scripts/verify-site.py fails on the live site, saying <pattern>
  local log rc
  v=$((v + 1)); log=$work/verify-bad-$v.log
  b python3 -I /src/scripts/verify-site.py --site-url "$site_url" --public-key /work/keys/liberation-data.asc --wait 0 > "$log" 2>&1 \
    && rc=0 || rc=$?
  if [ "$rc" != 0 ] && grep -E -q "$2" "$log"; then pass "$1"; else failed "$1"; tail -8 "$log" | sed 's/^/     /'; fi
}

bad_site bad-packages
python3 -I - "$work/bad-packages/deb/dists/stable/main/binary-amd64" <<'EOF'
import gzip, lzma, os, sys
d = sys.argv[1]
text = open(os.path.join(d, 'Packages'), 'rb').read().replace(b'Version: 1.0.1', b'Version: 1.0.9')
open(os.path.join(d, 'Packages'), 'wb').write(text)
open(os.path.join(d, 'Packages.gz'), 'wb').write(gzip.compress(text, mtime=0))
open(os.path.join(d, 'Packages.xz'), 'wb').write(lzma.compress(text))
EOF
refused "apt: a tampered Packages is refused" 'Hash Sum mismatch|unexpected size|Hashes of expected file' apt_fresh
verify_refuses "verify-site: a tampered Packages fails" "Packages doesn't match InRelease"

bad_site bad-unsigned
mkdir -p "$work/removed"
mv "$work/bad-unsigned/deb/dists/stable/InRelease" "$work/removed/InRelease"
mv "$work/bad-unsigned/deb/dists/stable/Release.gpg" "$work/removed/Release.gpg"
refused "apt: an unsigned index is refused" 'not signed' apt_fresh
verify_refuses "verify-site: a missing InRelease fails" "doesn't serve the expected indexes"

bad_site bad-otherkey
b bash -c 'cd /work/bad-otherkey/deb/dists/stable && export GNUPGHOME=/work/gnupg-other \
  && gpg --batch --yes --quiet --clearsign -o InRelease Release && gpg --batch --yes --quiet -abs -o Release.gpg Release \
  && gpgconf --kill all' 2>/dev/null
refused "apt: an index signed by another key is refused" 'NO_PUBKEY|not signed|BADSIG|public key is not available' apt_fresh
verify_refuses "verify-site: an index signed by another key fails" 'InRelease does not verify'

bad_site bad-repomd
sed -i 's|<revision>|<revision>9|' "$work/bad-repomd/rpm/repodata/repomd.xml"
# Fedora skips a repository whose repomd.xml fails its check (skip_if_unavailable is on there by default): the
# refusal is dnf's signature message and the install failing for want of the package.
refused "dnf: a tampered repomd.xml is refused" 'signature verification error|Bad PGP signature' \
  dnf_fresh "install ld-selftest-1.0.1"
verify_refuses "verify-site: a tampered repomd.xml fails" 'repomd.xml.asc does not verify'

bad_site bad-repomd-unsigned
mv "$work/bad-repomd-unsigned/rpm/repodata/repomd.xml.asc" "$work/removed/repomd.xml.asc"
refused "dnf: an unsigned repomd.xml is refused" 'GPG signature is not available|signature verification error' \
  dnf_fresh "install ld-selftest-1.0.1"
verify_refuses "verify-site: a missing repomd.xml.asc fails" 'repomd.xml.asc'

bad_site bad-filelists
filelists=$(find "$work/bad-filelists/rpm/repodata" -name '*filelists.xml.gz')
printf 'x' >> "$filelists"
verify_refuses "verify-site: a filelists that doesn't match repomd.xml fails" "filelists doesn't match repomd.xml"

bad_site bad-public-key
b bash -c 'GNUPGHOME=/work/gnupg-other gpg --batch --armor --export > /work/bad-public-key/liberation-data.asc' 2>/dev/null
verify_refuses "verify-site: a served public key that isn't the key fails" "liberation-data.asc is not the public key"

ln -sfn site-2 "$work/site"
rpm11=$work/gh/liberation-data/packages/ld-selftest-v1.0.1/ld-selftest-1.0.1-1.x86_64.rpm
cp -p "$rpm11" "$work/removed/good.rpm"
printf 'tampered' >> "$rpm11"
refused "dnf: a tampered rpm on the release is refused" '[Cc]hecksum|[Ss]ize|[Dd]igest|mismatch|[Ii]nterrupted|Curl error' \
  dnf_fresh "install ld-selftest-1.0.1"
verify_refuses "verify-site: a tampered rpm on the release fails" 'dnf ld-selftest 1.0.1: .* is not reachable as listed'
cp -p "$work/removed/good.rpm" "$rpm11"
check "Fedora: still 1.0.0 after the refused install" '[ "$(rpm_version)" = 1.0.0 ]'

out=$(apt_fresh) && rc=0 || rc=$?
check "apt: the good site is accepted again" '[ "$rc" = 0 ] && ! grep -E -q "^(E:|Err:|W:)" <<<"$out"'
out=$(dnf_fresh makecache) && rc=0 || rc=$?
check "dnf: the good site is accepted again" '[ "$rc" = 0 ]'

# --- retention ----------------------------------------------------------------------------------------------------

step "Retention: keep = 3"
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v1.0.2 1.0.2 >/dev/null
b /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v1.0.3 1.0.3 >/dev/null
publish site-3 > "$work/publish-3.log" 2>&1 || { cat "$work/publish-3.log"; failed "publish without --require"; }
check "the three newest are published, the oldest dropped" '[ "$(versions "$work/site-3/packages.json")" = "1.0.3 1.0.2 1.0.1" ]'
check "the dropped release's signed rpm stays on its release" '[ -f "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm" ]'

step "An attached signed rpm that isn't the key's, or isn't the release's package, is never used"
rpm13=$work/gh/liberation-data/packages/ld-selftest-v1.0.3/ld-selftest-1.0.3-1.x86_64.rpm
cp -p "$rpm13" "$work/removed/good-1.0.3.rpm"
cp "$releases/v1.0.3/ld-selftest-linux-x86_64.rpm" "$rpm13"
publish site-u > "$work/publish-u.log" 2>&1 && rc=0 || rc=$?
check "an unsigned rpm on the packages release fails the run" '[ "$rc" != 0 ] && grep -q "v1.0.3 ld-selftest-1.0.3-1.x86_64.rpm is not signed by the key" "$work/publish-u.log"'
cp "$work/gh/liberation-data/packages/ld-selftest-v1.0.2/ld-selftest-1.0.2-1.x86_64.rpm" "$rpm13"
publish site-v > "$work/publish-v.log" 2>&1 && rc=0 || rc=$?
check "another signed package on the packages release fails the run" '[ "$rc" != 0 ] && grep -q "is not the same package as" "$work/publish-v.log"'
cp -p "$work/removed/good-1.0.3.rpm" "$rpm13"

step "No gpg daemon outlives the test"
stop_gpg
no_daemons() {
  local _
  for _ in $(seq 50); do pgrep -f -- "--homedir ($work|/work)/" >/dev/null || return 0; sleep 0.1; done
  return 1
}
check "no gpg daemon is left running for any home this test made" 'no_daemons'

echo
if [ "$fails" = 0 ]; then echo "All end-to-end checks passed."; else echo "$fails check(s) failed."; exit 1; fi
