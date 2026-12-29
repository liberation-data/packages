#!/usr/bin/env bash
# check() takes its condition as code in single quotes and evals it, so variables in it are meant to expand later and
# variables set for it are used there.
# shellcheck disable=SC2016,SC2034
# End-to-end test of the package repository, in containers, with nothing from the real GitHub or Cloudflare:
#
# - a builder container (test/Containerfile: the publish runner's tools) makes a throwaway key and dummy releases of
#   two products (test/products.toml: ld-selftest, and ld-selftest-app, which depends on ld-selftest's line by name
#   and version), and runs scripts/publish.py on them, as the workflow does;
# - test/mock_hosts.py stands in for the index host (Cloudflare Pages, applying the built _redirects), github.com
#   and its asset host, over HTTPS with a test CA;
# - a Fedora client and an Ubuntu client add the repository as the README says, install, upgrade and roll back;
# - clean Fedora (dnf5), EL9 (dnf4) and Ubuntu clients install ld-selftest-app and get ld-selftest from the repository
#   with it, and read exactly the records sign-index checked (test/differential.py: apt-cache show, dnf repoquery);
#   the release that needs a version not published is not published;
# - one repository's releases split between two lines' packages (ld-line-1.0, ld-line-2.0), behind a gate of commit
#   statuses, each line's dependencies met by what is served with it;
# - with ld-selftest's former name (ld-selftest-old) installed from a file, dnf upgrade replaces it with ld-selftest,
#   while apt upgrade leaves it, and apt removes it only once ld-selftest is installed;
# - spoiled records.json files are refused by sign-index;
# - tampered or unsigned indexes and a tampered package are refused;
# - the hosts' logs prove apt and dnf followed the redirects to the asset host;
# - scripts/verify-site.py checks the site from outside, and fails on each spoiled one.
#
#   test/e2e.sh <empty work folder>
# Environment: CONTAINER_RUNTIME (podman or docker; default: whichever is found), UBUNTU_IMAGE, FEDORA_IMAGE, EL9_IMAGE.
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
el9_image=${EL9_IMAGE:-docker.io/library/almalinux:9}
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
# sign-index in the key's. Each step reads only the files the one before wrote: index writes <site>.records, which
# sign-index reads.
pub() { b python3 -I /src/scripts/publish.py "$@"; }
publish() {  # publish <site folder name> [--require ...]
  local out=$1; shift
  local common=(--config /src/test/products.toml --source local:/work/gh --work /work/build --github "$github")
  b env GNUPGHOME=/work/gnupg-none python3 -I /src/scripts/publish.py check "${common[@]}" --public-key /work/keys/liberation-data.asc \
      --plan "/work/$out.plan" "$@" \
    && pub sign-rpms "${common[@]}" --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" --plan "/work/$out.plan" \
      --signed "/work/$out.signed" \
    && b env GNUPGHOME=/work/gnupg-none python3 -I /src/scripts/publish.py index "${common[@]}" \
      --plan "/work/$out.plan" --signed "/work/$out.signed" --records "/work/$out.records" \
    && sign_index "$out" "$out"
}
sign_index() {  # sign_index <records name> <site name>: sign-index on /work/<records name>.records, into /work/<site name>
  pub sign-index --config /src/test/products.toml --public-key /work/keys/liberation-data.asc --site-url "$site_url" \
    --github "$github" --source local:/work/gh --records "/work/$1.records" --out "/work/$2" --key-fpr "$fpr"
}
mkdir -p "$work/build" "$work/gnupg-none" && chmod 700 "$work/gnupg-none"
step "Publish (expect only v1.0.0)"
publish site-1 --require ld-selftest=liberation-data/selftest@v1.0.0 > "$work/publish-1.log" 2>&1 \
  || { cat "$work/publish-1.log"; failed "publish v1.0.0"; exit 1; }
cat "$work/publish-1.log"
versions() {  # versions <site folder> [package]: the versions packages.json lists of that package (ld-selftest)
  python3 -I -c 'import json,sys
print(" ".join(p["version"] for p in json.load(open(sys.argv[1]))["packages"] if p["package"] == sys.argv[2]))' \
    "$1" "${2:-ld-selftest}"
}
check "only v1.0.0 is published" '[ "$(versions "$work/site-1/packages.json")" = "1.0.0" ]'
check "v0.9.0 is skipped for its missing marker" 'grep -q "v0.9.0.*installed-by-package marker" "$work/publish-1.log"'
check "v0.9.5 is skipped for its unreadable .deb" 'grep -q "v0.9.5: a package is not readable.*not published" "$work/publish-1.log"'
check "v0.9.7 is skipped for obsoleting another package" 'grep -q "v0.9.7 .*obsoletes other-product.*not published" "$work/publish-1.log"'
check "v0.9.8 is skipped for a .deb control that isn't UTF-8" 'grep -q "v0.9.8: a package is not readable.*utf-8.*not published" "$work/publish-1.log"'
check "the signed rpm is attached to the packages release" '[ -f "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm" ]'
check "_redirects sends the product's pool to its releases" 'grep -qx "/deb/pool/selftest/:tag/:file $github/liberation-data/selftest/releases/download/:tag/:file 302" "$work/site-1/_redirects"'
check "the setup files name the site" 'grep -q "^baseurl=$site_url/rpm$" "$work/site-1/liberation-data.repo" && grep -q "^URIs: $site_url/deb$" "$work/site-1/liberation-data.sources"'
check "the front page installs ld-selftest, the one package published, and names no other" \
  'grep -q "sudo dnf install ld-selftest</code>" "$work/site-1/index.html" && grep -q "sudo apt install ld-selftest</code>" "$work/site-1/index.html" && ! grep -q -e "For the others" -e "ld-selftest-app" -e "ld-line" "$work/site-1/index.html"'
check "the front page gives no earlier-version example with one version published" '! grep -q -e "downgrade" -e "ld-selftest=" "$work/site-1/index.html"'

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
    --source local:/work/gh --work /work/build --github "$github" \
    --plan "/work/$1.plan" --signed /work/site-1.signed --records "/work/$1.records"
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
spoil_plan p-prod 'p["releases"][0]["repo"] = "liberation-data/other"'
index_from p-prod > "$work/p-prod.log" 2>&1 && rc=0 || rc=$?
check "index refuses a plan naming a product products.toml doesn't list" '[ "$rc" != 0 ] && grep -q "does not list" "$work/p-prod.log"'
spoil_plan p-file 'p["releases"][0]["rpm_file"] = "../x.rpm"'
b env GNUPGHOME=/work/gnupg python3 -I /src/scripts/publish.py sign-rpms --config /src/test/products.toml \
  --source local:/work/gh --work /work/build --github "$github" --public-key /work/keys/liberation-data.asc --key-fpr "$fpr" \
  --plan /work/p-file.plan --signed /work/p-file.signed > "$work/p-file.log" 2>&1 && rc=0 || rc=$?
check "sign-rpms refuses a plan whose rpm file name isn't the package's" '[ "$rc" != 0 ] && grep -q "rpm file name" "$work/p-file.log"'
check "index writes records, not indexes" '[ -s "$work/p-deb.log" ] && [ -s "$work/site-1.records" ] && [ ! -e "$work/site-1.unsigned" ]'

# records.json is all sign-index reads from the steps before it: each spoiled copy of site-1's must be refused, naming
# why, with nothing signed.
spoil_records() {  # spoil_records <name> <python on d, the document, and r, its first record; may set text>
  python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1])); r = d["records"][0]; text = None
exec(sys.argv[3])
open(sys.argv[2], "w").write(text if text is not None else json.dumps(d))' "$work/site-1.records" "$work/$1.records" "$2"
}
refuses_records() {  # refuses_records <name> <what> <pattern> <python, as spoil_records>
  local name=$1 pattern=$3 rc
  spoil_records "$name" "$4"
  sign_index "$name" "$name-signed" > "$work/$name.log" 2>&1 && rc=0 || rc=$?
  check "sign-index refuses $2" '[ "$rc" != 0 ] && grep -q -- "$pattern" "$work/$name.log" && [ ! -e "$work/$name-signed/deb/dists/stable/InRelease" ] && [ ! -e "$work/$name-signed/rpm/repodata/repomd.xml.asc" ]'
}
refuses_records r-dup "a key given twice (JSON readers differ on which counts)" "repeats a key" \
  'text = json.dumps(d).replace("\"epoch\": 0", "\"epoch\": 0, \"epoch\": 1", 1)'
refuses_records r-extra "a key the schema doesn't have" "unknown keys" 'r["rpm"]["files"] = ["/usr/bin/x"]'
refuses_records r-epoch "an epoch" "has epoch 1" 'r["rpm"]["epoch"] = 1'
refuses_records r-arch "an architecture this repository doesn't serve" "is not one of" 'r["deb"]["Architecture"] = "i386"'
refuses_records r-obs "an Obsoletes" "Obsoletes" 'r["rpm"]["obsoletes"] = ["bash"]'
refuses_records r-breaks "a Breaks" "Breaks" 'r["deb"]["Breaks"] = ["libc6"]'
refuses_records r-prov "a Provides of another package" "Provides" 'r["rpm"]["provides"].append("bash = 5.2-1")'
refuses_records r-nl "a line break in a field" "outside the characters" 'r["rpm"]["release"] = "1\nEpoch: 9"'
refuses_records r-markup "markup in a dependency" "not package names" 'r["deb"]["Depends"] = ["libc6 <x>"]'
refuses_records r-path "a Requires on a path other than the shells and env" "a path not among" \
  'r["rpm"]["requires"].append("/opt/ld/run")'
refuses_records r-debpath "a Depends on a file" "not package names" 'r["deb"]["Depends"] = ["/bin/sh"]'
refuses_records r-prod "a package products.toml doesn't list" "is not a product" 'r["package"] = r["rpm"]["name"] = r["deb"]["Package"] = "bash"'
refuses_records r-digest "a .deb digest that isn't GitHub's" "is the listed one" 'r["deb"]["SHA256"] = "0" * 64'
refuses_records r-size "a signed rpm size that isn't GitHub's" "is not the listed signed rpm" 'r["rpm"]["size"] += 1'
refuses_records r-keep "more releases than keep" "more than keep" \
  'text = json.dumps({"records": [json.loads(json.dumps(r).replace("1.0.0", v)) for v in ("1.0.0", "1.0.1", "1.0.2", "1.0.3")]})'
sign_index site-1 s-good > "$work/s-good.log" 2>&1 && rc=0 || rc=$?
check "sign-index signs the index step's own records" '[ "$rc" = 0 ] && [ -s "$work/s-good/deb/dists/stable/InRelease" ] && [ -s "$work/s-good/rpm/repodata/repomd.xml.asc" ]'
sign_index site-1 s-good > "$work/s-twice.log" 2>&1 && rc=0 || rc=$?
check "sign-index writes only into an empty folder" '[ "$rc" != 0 ] && grep -q "must be empty" "$work/s-twice.log"'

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

step "Publish v1.0.1, and ld-selftest-app 0.1.0 (needs ld-selftest-1.0 >= 1.0.1) and 0.2.0 (>= 1.0.9, never published); upgrade; roll back"
signed_before=$(sha256sum "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm")
b env FORMER=ld-selftest-old /src/test/build-dummy.sh /work/gh/liberation-data/selftest/v1.0.1 1.0.1 >/dev/null
# ld-selftest's former name, as kiln-studio is fornax-studio's: installed from a file, never from this repository
b env PKG=ld-selftest-old PREFIX='/opt/LD Selftest Old' /src/test/build-dummy.sh /work/old 0.9.0 >/dev/null
app() {  # app <version> <the ld-selftest-1.0 version it needs>: a release of the dependent product (its rpm also has a
  # rich requirement, as electron-builder's rpms do)
  b env PKG=ld-selftest-app PREFIX='/opt/LD Selftest App' DEPENDS="ld-selftest-1.0 (>= $2)" \
    REQUIRES="ld-selftest-1.0 >= $2, (bash or dash)" \
    /src/test/build-dummy.sh "/work/gh/liberation-data/selftest-app/v$1" "$1" >/dev/null
}
app 0.1.0 1.0.1
app 0.2.0 1.0.9
publish site-2 --require ld-selftest=liberation-data/selftest@v1.0.1 > "$work/publish-2.log" 2>&1 \
  || { cat "$work/publish-2.log"; failed "publish v1.0.1"; exit 1; }
check "v1.0.1 and v1.0.0 are published" '[ "$(versions "$work/site-2/packages.json")" = "1.0.1 1.0.0" ]'
check "ld-selftest-app 0.1.0 is published" '[ "$(versions "$work/site-2/packages.json" ld-selftest-app)" = "0.1.0" ]'
check "ld-selftest-app 0.2.0 is not, as no ld-selftest-1.0 >= 1.0.9 is published with it" \
  'grep -q "selftest-app v0.2.0: it depends on .ld-selftest-1.0 >= 1.0.9., which no release published with it provides: not published" "$work/publish-2.log"'
check "the front page names ld-selftest-app among the others, and no unpublished line" \
  'grep -q "<p>For the others, install <code>ld-selftest-app</code> instead, or as well.</p>" "$work/site-2/index.html" && ! grep -q "ld-line" "$work/site-2/index.html"'
check "the front page's rollback example is a version published" 'grep -q "sudo apt install ld-selftest=1.0.0</code>" "$work/site-2/index.html"'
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

# --- a product that depends on another, on clean clients -----------------------------------------------------------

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

step "Clean clients: ld-selftest-app pulls in ld-selftest; the clients read exactly the records"
F2=$(client "$fedora_image"); containers+=("$F2")
E9=$(client "$el9_image"); containers+=("$E9")
U2=$(client "$ubuntu_image"); containers+=("$U2")
dnf_setup() {  # dnf_setup <container>: the repository added as the README says, the test CA trusted
  "$rt" exec "$1" bash -c "cp /e2e-ca.crt /etc/pki/ca-trust/source/anchors/e2e-ca.crt && update-ca-trust \
    && curl -fsSLo /etc/yum.repos.d/liberation-data.repo $site_url/liberation-data.repo"
}
apt_setup() {  # apt_setup <container>: as for the Ubuntu client above
  "$rt" exec "$1" bash -c "mv /etc/apt/sources.list.d/ubuntu.sources /root/ubuntu.sources.off \
    && printf 'Acquire::https::CAInfo \"/e2e-ca.crt\";\n' > /etc/apt/apt.conf.d/99e2e-ca \
    && install -d -m 0755 /etc/apt/keyrings \
    && /usr/lib/apt/apt-helper download-file $site_url/liberation-data.asc /etc/apt/keyrings/liberation-data.asc \
    && /usr/lib/apt/apt-helper download-file $site_url/liberation-data.sources /etc/apt/sources.list.d/liberation-data.sources \
    && chmod 644 /etc/apt/keyrings/liberation-data.asc /etc/apt/sources.list.d/liberation-data.sources \
    && apt-get update -q"
}
# What dnf reads of each package in the repository: a line of its NEVRA and location, then its relations.
dnf_dump='q() { dnf -q --disablerepo="*" --enablerepo=liberation-data repoquery "$@" 2>/dev/null; }
  q --qf "%{name} %{epoch} %{version} %{release} %{arch} %{location}\n" | grep . | sort | while read -r line; do
    set -- $line; echo "== $line"
    echo "-- requires"; q --requires "$1-$3-$4.$5"; echo "-- provides"; q --provides "$1-$3-$4.$5"
    echo "-- obsoletes"; q --obsoletes "$1-$3-$4.$5"; echo "-- conflicts"; q --conflicts "$1-$3-$4.$5"
  done'
for c in F2 E9; do
  dnf_setup "${!c}" > "$work/setup-$c.log" 2>&1 || cat "$work/setup-$c.log"
  "$rt" exec "${!c}" dnf -y -q --disablerepo='*' --enablerepo=liberation-data makecache > /dev/null 2>&1 || true
  "$rt" exec "${!c}" bash -c "$dnf_dump" > "$work/dnf-$c.txt" 2>&1 || true
  "$rt" exec "${!c}" dnf -y --disablerepo='*' --enablerepo=liberation-data install ld-selftest-app-0.1.0 \
    > "$work/app-$c.log" 2>&1 && rc=0 || rc=$?
  [ "$rc" = 0 ] || tail -20 "$work/app-$c.log"
  check "$c: dnf install ld-selftest-app 0.1.0 pulls in ld-selftest 1.0.1 from the repository" \
    '[ "$rc" = 0 ] && [ "$("$rt" exec "${!c}" rpm -q --qf "%{VERSION}" ld-selftest ld-selftest-app)" = "1.0.10.1.0" ]'
  # Then with only the former name installed (ld-selftest-app and ld-selftest removed, so the upgrade must install
  # ld-selftest in its place):
  "$rt" exec "${!c}" rpm -e ld-selftest-app ld-selftest > "$work/old-$c.log" 2>&1 || cat "$work/old-$c.log"
  "$rt" cp "$work/old/ld-selftest-old-linux-x86_64.rpm" "${!c}:/root/old.rpm"
  "$rt" exec "${!c}" rpm -i --nosignature /root/old.rpm >> "$work/old-$c.log" 2>&1 || cat "$work/old-$c.log"
  "$rt" exec "${!c}" bash -c 'rpm -q ld-selftest-old && ! rpm -q ld-selftest' >> "$work/old-$c.log" 2>&1 && pre=0 || pre=$?
  "$rt" exec "${!c}" dnf -y --disablerepo='*' --enablerepo=liberation-data upgrade > "$work/obsolete-$c.log" 2>&1 \
    || tail -20 "$work/obsolete-$c.log"
  check "$c: dnf upgrade replaces the installed former name, ld-selftest-old, with ld-selftest 1.0.1" \
    '[ "$pre" = 0 ] && ! "$rt" exec "${!c}" rpm -q ld-selftest-old >/dev/null && [ "$("$rt" exec "${!c}" rpm -q --qf "%{VERSION}" ld-selftest)" = 1.0.1 ]'
done
apt_setup "$U2" > "$work/setup-U2.log" 2>&1 || cat "$work/setup-U2.log"
"$rt" exec "$U2" apt-cache show ld-selftest ld-selftest-app > "$work/apt-U2.txt" 2>&1 || true
"$rt" cp "$work/old/ld-selftest-old-linux-amd64.deb" "$U2:/root/old.deb"
"$rt" exec "$U2" dpkg -i /root/old.deb > "$work/old-U2.log" 2>&1 || cat "$work/old-U2.log"
deb_installed() { "$rt" exec "$U2" dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii'; }
"$rt" exec "$U2" bash -c "apt-get upgrade -y -q && apt-get full-upgrade -y -q" > "$work/obsolete-U2.log" 2>&1 \
  || tail -20 "$work/obsolete-U2.log"
check "U2: apt upgrade and full-upgrade leave the former name, ld-selftest-old, and install nothing in its place" \
  'deb_installed ld-selftest-old && ! deb_installed ld-selftest'
"$rt" exec "$U2" apt-get install -y -q ld-selftest-app=0.1.0 > "$work/app-U2.log" 2>&1 && rc=0 || rc=$?
[ "$rc" = 0 ] || tail -20 "$work/app-U2.log"
check "U2: apt-get install ld-selftest-app 0.1.0 pulls in ld-selftest 1.0.1 from the repository" \
  '[ "$rc" = 0 ] && [ "$("$rt" exec "$U2" dpkg-query -W -f="\${Version}" ld-selftest ld-selftest-app)" = "1.0.10.1.0" ]'
check "U2: installing ld-selftest removes its former name, ld-selftest-old" '! deb_installed ld-selftest-old'
python3 -I "$src/test/differential.py" --config "$src/test/products.toml" --github "$github" --records "$work/site-2.records" \
  --apt "$work/apt-U2.txt" --dnf "$work/dnf-F2.txt" --dnf "$work/dnf-E9.txt" > "$work/differential.log" 2>&1 && rc=0 || rc=$?
cat "$work/differential.log"
check "apt (Ubuntu), dnf5 (Fedora) and dnf4 (EL9) read exactly the records sign-index checked" '[ "$rc" = 0 ]'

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

# Just after a deployment a cache can serve an old copy of one index beside the new others (the 0.1.6 publish run):
# with --expect, verify-site waits for every index, not only InRelease and repomd.xml, and names the one still old.
for stale in deb/dists/stable/Release rpm/repodata/repomd.xml.asc; do
  bad_site "stale-${stale##*/}"
  cp "$work/site-1/$stale" "$work/stale-${stale##*/}/$stale"
  v=$((v + 1)); log=$work/verify-bad-$v.log
  b python3 -I /src/scripts/verify-site.py --site-url "$site_url" --public-key /work/keys/liberation-data.asc \
    --expect /work/site-2 --wait 0 > "$log" 2>&1 && rc=0 || rc=$?
  if [ "$rc" != 0 ] && grep -q "doesn't serve the expected indexes after 0s: $stale\$" "$log"; then
    pass "verify-site --expect: an old ${stale##*/} beside the new indexes is waited for, and named"
  else
    failed "verify-site --expect: an old ${stale##*/} beside the new indexes is waited for, and named"; tail -8 "$log" | sed 's/^/     /'
  fi
done

bad_site bad-public-key
b bash -c 'GNUPGHOME=/work/gnupg-other gpg --batch --armor --export > /work/bad-public-key/liberation-data.asc' 2>/dev/null
verify_refuses "verify-site: a served public key that isn't the key fails" "liberation-data.asc is not the public key"

bad_site bad-front-page
sed -i 's|<code>ld-selftest-app</code>|<code>ld-selftest-app</code>, <code>ld-line-1.0</code>|' "$work/bad-front-page/index.html"
verify_refuses "verify-site: a front page naming an unpublished package fails" "index.html names ld-line-1.0"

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
check "ld-selftest-app's releases stay listed beside them" '[ "$(versions "$work/site-3/packages.json" ld-selftest-app)" = "0.1.0" ]'
check "the dropped release's signed rpm stays on its release" '[ -f "$work/gh/liberation-data/packages/ld-selftest-v1.0.0/ld-selftest-1.0.0-1.x86_64.rpm" ]'

step "Lines: one repository, a package per line; a gate on commit statuses; dependencies met by what is served"
lines=/work/gh/liberation-data/selftest-lines
line() {  # line <line> <version> [<needs ld-line-1.0 >= this>]: a release of ld-line-<line>, named as fornax4j's are
  local deps=()
  [ -z "${3:-}" ] || deps=("DEPENDS=ld-line-1.0 (>= $3)" "REQUIRES=ld-line-1.0 >= $3")
  b env PKG="ld-line-$1" ASSET=ld-line PREFIX="/opt/LD Line $1" "${deps[@]}" /src/test/build-dummy.sh "$lines/v$2" "$2" >/dev/null
}
statuses() {  # statuses <version> <json>: the commit statuses on the release's commit
  b sh -c 'printf "%s\n" "$2" > "$1/STATUSES"' - "$lines/v$1" "$2"
}
line 1.0 1.0.0
statuses 1.0.0 '{"downstream/a": "success", "downstream/b": "success", "other": "failure"}'
line 1.0 1.0.1
statuses 1.0.1 '{"downstream/a": "success", "downstream/b": "failure"}'
line 1.0 1.0.2
statuses 1.0.2 '{"downstream/a": "success"}'
line 2.0 2.0.0 1.0.1
line 2.0 2.0.1 1.0.0
publish site-4 > "$work/publish-4.log" 2>&1 || { cat "$work/publish-4.log"; failed "publish the lines"; }
check "ld-line-1.0: only v1.0.0, whose gate passed, is published" '[ "$(versions "$work/site-4/packages.json" ld-line-1.0)" = "1.0.0" ]'
check "v1.0.1 is skipped for a failed status" \
  'grep -q "selftest-lines v1.0.1: its gate has not passed (downstream/b is failure): not published" "$work/publish-4.log"'
check "v1.0.2 is skipped for a missing status" \
  'grep -q "selftest-lines v1.0.2: its gate has not passed (downstream/b is missing): not published" "$work/publish-4.log"'
check "ld-line-2.0: v2.0.1 is published; v2.0.0, which needs ld-line-1.0 >= 1.0.1, is not" \
  '[ "$(versions "$work/site-4/packages.json" ld-line-2.0)" = "2.0.1" ] && grep -q "selftest-lines v2.0.0: it depends on .ld-line-1.0 >= 1.0.1., which no release published with it provides: not published" "$work/publish-4.log"'
# A line reading the other's release would find the wrong package name, or (ld-line-1.0, gated) no statuses on it.
check "neither line looks at the other's releases" \
  '! grep -Eq "package name .ld-line-|selftest-lines v2\.0\.[0-9]+: its gate" "$work/publish-4.log"'
check "_redirects has the lines' repository once" '[ "$(grep -c "^/deb/pool/selftest-lines/:tag/:file " "$work/site-4/_redirects")" = 1 ]'
check "the signed rpm is attached as ld-line-1.0-v1.0.0" '[ -f "$work/gh/liberation-data/packages/ld-line-1.0-v1.0.0/ld-line-1.0-1.0.0-1.x86_64.rpm" ]'
publish site-g --require ld-line-1.0=liberation-data/selftest-lines@v1.0.1 > "$work/publish-g.log" 2>&1 && rc=0 || rc=$?
check "a dispatched release whose gate hasn't passed fails the run" '[ "$rc" != 0 ] && grep -q "its gate has not passed" "$work/publish-g.log"'
publish site-d --require ld-line-2.0=liberation-data/selftest-lines@v2.0.0 > "$work/publish-d.log" 2>&1 && rc=0 || rc=$?
check "a dispatched release whose dependency isn't served fails the run" '[ "$rc" != 0 ] && grep -q "v2.0.0: it depends on" "$work/publish-d.log"'
publish site-w --require ld-line-1.0=liberation-data/selftest-lines@v2.0.1 > "$work/publish-w.log" 2>&1 && rc=0 || rc=$?
check "a dispatch naming another line's release fails the run" '[ "$rc" != 0 ] && grep -q "is not one of its releases" "$work/publish-w.log"'
# The gate passes later (Worlds' tests went green): v1.0.1 is published, and with it v2.0.0, whose dependency it meets.
statuses 1.0.1 '{"downstream/a": "success", "downstream/b": "success"}'
publish site-5 --require ld-line-1.0=liberation-data/selftest-lines@v1.0.1 > "$work/publish-5.log" 2>&1 \
  || { cat "$work/publish-5.log"; failed "publish once the gate passed"; }
check "once its gate passes, v1.0.1 is published" '[ "$(versions "$work/site-5/packages.json" ld-line-1.0)" = "1.0.1 1.0.0" ]'
check "and v2.0.0, whose dependency it meets" '[ "$(versions "$work/site-5/packages.json" ld-line-2.0)" = "2.0.1 2.0.0" ]'
ln -sfn site-5 "$work/site"
"$rt" exec "$F2" dnf -y --refresh --disablerepo='*' --enablerepo=liberation-data install ld-line-2.0 \
  > "$work/line-F2.log" 2>&1 && rc=0 || rc=$?
[ "$rc" = 0 ] || tail -20 "$work/line-F2.log"
check "F2: dnf install ld-line-2.0 pulls in ld-line-1.0 1.0.1" \
  '[ "$rc" = 0 ] && [ "$("$rt" exec "$F2" rpm -q --qf "%{VERSION} " ld-line-1.0 ld-line-2.0)" = "1.0.1 2.0.1 " ]'
"$rt" exec "$U2" bash -c "apt-get update -q && apt-get install -y -q ld-line-2.0" > "$work/line-U2.log" 2>&1 && rc=0 || rc=$?
[ "$rc" = 0 ] || tail -20 "$work/line-U2.log"
check "U2: apt-get install ld-line-2.0 pulls in ld-line-1.0 1.0.1" \
  '[ "$rc" = 0 ] && [ "$("$rt" exec "$U2" dpkg-query -W -f="\${Version} " ld-line-1.0 ld-line-2.0)" = "1.0.1 2.0.1 " ]'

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
