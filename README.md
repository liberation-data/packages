# Liberation Data packages

Signed dnf and apt repositories at **https://packages.liberation-data.com** for:
- Fornax4j Studio (`fornax-studio`), which also installs the `fornax` command;
- Drivine Studio (`drivine-studio`);
- Liberation Mail (`liberation-mail`);
- Fornax4j (`fornax4j`), the model server the apps' packages depend on, once a release carries its packages.

Add the repository once, and `sudo dnf upgrade` or `sudo apt update && sudo apt upgrade` brings each new release.

This repository holds the publishing: the allowlist of products, the workflow that rebuilds and signs the indexes, the
public key, the setup files and the tests. **The packages themselves stay on each product's GitHub Releases**; the
indexes point at them.

## Install

**Fedora, RHEL and other dnf systems:**

```sh
sudo curl -fsSLo /etc/yum.repos.d/liberation-data.repo https://packages.liberation-data.com/liberation-data.repo && sudo dnf install PACKAGE
```

**Ubuntu and Debian:**

```sh
sudo apt update && sudo apt install -y curl && sudo curl -fsSLo /etc/apt/keyrings/liberation-data.asc https://packages.liberation-data.com/liberation-data.asc && sudo curl -fsSLo /etc/apt/sources.list.d/liberation-data.sources https://packages.liberation-data.com/liberation-data.sources && sudo apt update && sudo apt install PACKAGE
```

Notes:
- **`PACKAGE`:** one of the packages published, which the site's [front page](https://packages.liberation-data.com)
  lists. Install others the same way, instead or as well.
- **`/etc/apt/keyrings`** exists on Ubuntu 22.04+ and Debian 12+. On older systems, make it first with
  `sudo install -d -m 0755 /etc/apt/keyrings`.
- **The key** is trusted only for this repository, through `Signed-By:` in the `.sources` file, and never system-wide.

| File | What it is |
|---|---|
| [`liberation-data.repo`](setup/repo.in) | `/etc/yum.repos.d/`: `gpgcheck=1` (each rpm is signed), `repo_gpgcheck=1` (the index is signed) |
| [`liberation-data.sources`](setup/sources.in) | `/etc/apt/sources.list.d/`, deb822: suite `stable`, component `main`, `Signed-By: /etc/apt/keyrings/liberation-data.asc` |
| [`liberation-data.asc`](keys/liberation-data.asc) | The public key. Its fingerprint is on the site's front page and in `gpg --show-keys keys/liberation-data.asc` |

**Earlier versions:** the newest three releases of each product stay in the indexes.

```sh
sudo dnf downgrade PACKAGE                # or: sudo dnf install PACKAGE-VERSION
sudo apt install --allow-downgrades PACKAGE=VERSION
```

Older releases are still on the product's GitHub Releases page.

**Removing the repository:**

```sh
sudo rm /etc/yum.repos.d/liberation-data.repo
sudo rm /etc/apt/sources.list.d/liberation-data.sources /etc/apt/keyrings/liberation-data.asc
```

## How it works

```
packages.liberation-data.com (Cloudflare Pages: static files plus _redirects)
├── index.html, liberation-data.asc, liberation-data.repo, liberation-data.sources, packages.json
├── rpm/repodata/repomd.xml (+ .asc) and the hashed metadata
└── deb/dists/stable/InRelease, Release, Release.gpg, main/binary-amd64/Packages(.gz, .xz)
    deb/pool/<repo>/<tag>/<asset>  → 302 → github.com/liberation-data/<repo>/releases/download/<tag>/<asset>
```

**apt.** A `Packages` entry's `Filename:` is `pool/<repo>/<tag>/<asset>`. apt can only append that to the
repository's own URL, so the site answers each pool path with a 302 to the release asset. `_redirects` has one rule per
product, so nothing else is redirected. apt checks every `.deb` against the hashes in the signed `InRelease`.

**dnf.** Each package's location in `primary.xml` is absolute, through `xml:base` (`https://github.com/liberation-data/`,
then `packages/releases/download/<package>-v<version>/<file>`). It is the copy of the product's `.rpm` signed with
this repository's key and attached to a release of this repository named `<package>-v<version>`. Signing changes an
rpm's bytes, which is why there is a copy. So this repository must be **public**: dnf downloads those copies without
signing in, and so does the publish workflow. dnf checks the signed `repomd.xml`, the checksums it lists, and the rpm's
own signature.

**Publishing.** `.github/workflows/publish.yml` → `scripts/publish.py`. Every run rebuilds the indexes for **every**
product in [`products.toml`](products.toml):
1. Find the product's newest three full releases (`vX.Y.Z` of its `tags`, not drafts or pre-releases, not `exclude`d,
   its `gate` passed: **Gates**, below).
2. Download each release's `.deb` and `.rpm` and check them against the digests GitHub gives.
3. Check each package's name, version and architecture, and the [installed-by-package marker](#installed-by-package-packaged-apps-dont-update-themselves).
   An `.rpm` may not obsolete any other package: dnf would install it in place of that package on every machine with
   this repository, including machines that never installed this product. The one exception is a product's former
   names, which `products.toml` lists for it (`obsoletes`: a rename, such as fornax-studio's from kiln-studio). Where
   the old package is installed, `dnf upgrade` replaces it with the new one; `apt upgrade` installs no new package, so
   apt removes the old one only when the new one is installed (`apt install fornax-studio`). Then leave out each
   release whose dependency on this repository's packages the releases published with it don't meet (**Dependencies**,
   below).
4. Sign each new `.rpm` once (a signed copy already attached is checked and reused, never signed again).
5. Read each package's record (name, version, size, digest, dependencies), check every record, then write the indexes
   from the checked records and sign them.
6. Deploy a preview to Cloudflare Pages and check it from outside (`scripts/verify-site.py`).
7. Deploy it live, one atomic switch, so `InRelease` and `Packages` never disagree, and check that too. If the live
   site doesn't check out, the run rolls back to the deployment that was live before it, and fails.

**The key never meets a package tool, or an index it didn't write.** Steps 1–3 run in a job with no secrets
(`publish.py check`), which writes a plan: which releases passed, and their digests. Each job downloads an artifact into
a folder of its own, never over its checkout, so nothing a job puts in one can replace the scripts the next runs. The
keyed jobs trust the plan only for that choice:
- `sign-rpms` signs a planned `.rpm` only once GitHub confirms its bytes are that release's asset, and runs no package
  tool but `rpmsign`, `rpmkeys` and `rpm -qp` (for the header digests);
- `index` (no secrets) checks the plan against GitHub and `products.toml` again (full releases of listed products,
  within `keep`, assets' digests), downloads each `.deb` and signed `.rpm` by digest, and writes **no index**: only
  `records.json`, one record a release, holding what the indexes need, read with `rpm -qp --qf` and `dpkg-deb -f`:
  - the rpm's name, epoch, version, release, arch, size, installed size and sha256, and its Requires, Provides,
    Obsoletes and Conflicts as `name [op version]` (Requires without `rpmlib()` features or what the package satisfies
    itself, as `createrepo_c` leaves them out);
  - the deb's Package, Version, Architecture, Installed-Size, Size and SHA256, and its Pre-Depends, Depends, Recommends,
    Provides, Conflicts, Breaks and Replaces as lists of clauses;
- `sign-index` loads `records.json` strictly (a key twice, a key it doesn't know, a missing one, a number that isn't a
  whole number, are each refused), holds every record to policy, checks it with GitHub, and only then **writes every
  file of the site itself**, from the checked values alone, in an empty folder, and signs it. The policy:
  - a product `products.toml` lists, from its repository; a full `vX.Y.Z` release, one of the product's `tags`, not
    excluded, at most `keep` a product, each once; its `.deb` the release's asset and its signed `.rpm` this
    repository's, by sha256 and size as GitHub gives them; its `gate`, if it has one, passed (below), as GitHub says
    when `sign-index` asks;
  - the package named for the product, at the tag's version (a `.deb` may add a `-revision`), epoch 0, arch `x86_64`
    or `noarch` (rpm) and `amd64` or `all` (deb);
  - every string in a narrow charset: `[A-Za-z0-9._+~:-]` for names and versions, and for relations those and
    `()|,<>=`, space and (rpm file requirements) `/`; `<` and `>` only in an operator. No line break, and none of
    `&"'`. The writers escape every value even so;
  - no Obsoletes, Conflicts, Breaks or Replaces, each of which acts on packages a machine got elsewhere, except the
    product's former names from `products.toml`, exactly and unversioned;
  - Provides only the package's own name, its arch-qualified name (`name(x86-64)`, which rpm adds) and, for a package
    not named for a line, its line's name (`kit-0.4` for any `kit 0.4.x`), at the package's own version (an rpm's
    always with `= version`: rpm takes an unversioned provide as meeting any version); so no file path, soname or other
    package;
  - dependencies as below, and each dependency on this repository's packages met by a record signed with it.

  No text from a package reaches an index but those values: descriptions and the maintainer are fixed text made from
  `products.toml`. The indexes are `rpm/repodata/primary.xml.gz`, `filelists.xml.gz` and `other.xml.gz` (named by
  their sha256; no files and no changelogs), `repomd.xml`, and `deb/dists/stable/main/binary-amd64/Packages`, `.gz`
  and `.xz`, and `Release` over them. The setup files (`<slug>.repo`, `<slug>.sources`, `_headers`, `_redirects`), the
  front page, `packages.json` and the served key come from this checkout's templates and key and the records. Nothing
  signs those for the client, so a `.repo` with `gpgcheck=0` or a redirect of its own would undo the
  signatures: no other job writes them. And since `sign-index` writes the site, the site holds nothing else: Cloudflare
  Pages serves every file it is given and runs a `_worker.js`.

  `sign-index` never parses an index. Five reviews in a row found ways in which its own reading of `createrepo_c`'s and
  `apt-ftparchive`'s output differed from apt's, dnf's, libsolv's or librepo's (an unchecked `Packages.xz`, field names
  in any case, repeated fields, namespaced or repeated elements, fields nested in `<format>`, `filelists` and `other`
  redefining packages, `xml:base`, epochs, `Release`'s other fields). With nothing parsed, there is nothing to read
  differently: the one reader of each index is the client, and `test/e2e.sh` checks what the clients read
  (`test/differential.py`).
- `deploy` publishes only the site `sign-index` built: `sign-index` records a hash over every path and file
  (`scripts/site-hash.sh`), and `deploy` checks the site it downloaded against it before Cloudflare sees it.
- `_headers` serves everything with `Content-Security-Policy: … sandbox` and no script source, so nothing served under
  the site's name can run script, should a page ever get through.

**Dependencies.** The indexes list no files, so nothing in this repository provides a file path, and the only names a
package here provides are its own (above). So:
- **rpm Requires** may name a package, a soname or capability (`libc.so.6()(64bit)`, `rtld(GNU_HASH)`), or a file the
  distribution's own repositories provide, which is only the shells and env rpm adds itself (`/bin/sh`, `/bin/bash`,
  `/usr/bin/sh`, `/usr/bin/bash`, `/usr/bin/env`), each as `name [op version]` in the charset, or alternatives of
  those as rpm writes them, `(libXtst or libXtst6)` (no `and`, `if`, `unless` or `with`, and no paths in them). Any other path
  is refused: it could be a file one of this repository's products installs, and those install commands outside their
  prefix too. A release whose rpm needs another is skipped with a warning by `check`.
- **A dependency on another repository.** If no release here provides a required name at the required version, an
  enabled repository elsewhere could; the client takes whichever it finds. Name dependencies that only this
  repository's products provide (`fornax4j-0.4`).
- **A dependency between products names the package**, with a version where it needs one: worlds'
  `fornax4j-0.4 >= 0.4.6`, the package of fornax4j's 0.4 line. Never a file the other product installs.
- **Weak dependencies reach no index**: the records carry no rpm Recommends, Suggests, Supplements or Enhances and no
  deb Suggests or Enhances, so neither client sees them.
- **deb Depends, Pre-Depends and Recommends** are package names only, each `name [(op version)]`, alternatives with
  ` | `; apt has no file dependencies. No architecture qualifier but `:any`, no `[arch]` restriction.
- **A dependency on this repository's packages is met by what is served with it.** A dependency (deb Recommends too,
  which apt installs by default) naming a product's package (or the line a product not named for one provides,
  `kit-0.4`, or a line product's base or another line of it, `fornax4j` or `fornax4j-0.5` beside `fornax4j-0.4`) must be
  met by a release published in the same run, every alternative that names one: so the client never finds it
  elsewhere, or not at all. Only two forms, which apt and dnf read alike for `vX.Y.Z` releases: the bare name, and
  `name >= X.Y.Z` (`(>= X.Y.Z)` in a `.deb`). `=`, `>`, `<`, versions with a release or epoch and a deb `:any` are
  refused there, since rpm ignores a release the requirement leaves out and dpkg does not, and apt meets `:any` only from
  a `Multi-Arch: allowed` package. An rpm's arch-qualified name (`kit(x86-64)`) is met only by a record providing it, and
  a `.deb` whose revision dpkg sorts below its version (`0.4.6-~1`) does not meet `>= 0.4.6`. A dependency (any field,
  any alternative) on a product's former name (`kiln-studio`), or a line of one, is refused too: no package here
  provides it, so only another repository could. `check` drops a release whose dependency won't be met, and then any release that
  depended on it, with a warning (a dispatched one fails the run); `sign-index` refuses to sign such records.

**Lines.** A product built in compatible lines, installed side by side, is one package per line: `fornax4j-0.4` takes
fornax4j's `v0.4.*` releases, and `fornax4j-0.5` would be another entry, with its own `keep`. A package name's one dot
is its line (`-<major>.<minor>`), and its `tags` must be that line's. One repository may be listed once a line, as long
as no release could match two entries' `tags` (`v0.*` and `v0.4.*` could, and are refused). A former name has no dot,
so it is never a line, and a product may not share its name with a line's base (`fornax4j` beside `fornax4j-0.4`):
that would give two packages providing one name. Apps depend on the line, `fornax4j-0.4 >= 0.4.6`.

**Gates.** A product's `gate` lists commit statuses (`downstream/worlds-voice`) that must each be `success` on the
release's commit, the latest of each context, before the release is published: another project's tests, run against the
release candidate, vouch for it. `check` reads them from GitHub (the tag, followed to its commit, and the commit's
combined status) and skips a release whose gate hasn't passed, loudly, so the releases before it stay served; a
dispatch that names it fails. `sign-rpms`, `index` and `sign-index` each read the statuses again, so a plan can't skip
the gate. Whoever can write statuses on the product's repository can open its gate.

**What the split doesn't cover, on purpose.** The trust boundary is the key, not every parser:
- The plan still chooses which releases pass. A check job taken over through a crafted package could name another
  full release of a listed product (one without the marker, say), and it would be signed and listed. That release is
  still our own repository's, with GitHub's digest, and `sign-index` checks it is a full release within `keep`.
- The index job reads each package with `rpm` and `dpkg-deb`. Taken over through a crafted package, it could put other
  dependencies or provides in a record, within the policy: a dependency on another package name, a soname or a
  distribution file, a provide of the package's own names at its own version. It cannot name another package or
  version, another digest or size, an Obsoletes, Conflicts, Breaks or Replaces of anything but its former names, a
  provide of anything else, or any text
  that isn't a value of that shape. apt and dnf still check each package's bytes against the indexes, and dnf each
  rpm's own signature, and rpm and dpkg install from the package's own header, not the index.
- `index` takes a signed `.rpm` on this repository's releases by its digest. Only `sign-rpms` and the maintainers
  attach files there, and dnf checks every rpm's own signature.

No job restores a cache. `apt`'s indexes carry SHA256 alone, the hash GitHub gives for a release asset, so every hash
apt checks is one the run checked.

A release that fails a check is left out with a warning, unless it is the one the run was asked to publish, which
fails the run.

**Another brand.** The publishing code takes the brand from `products.toml`: its `[site]` table gives the name, the
slug (`<slug>.repo`, `<slug>.sources`, `<slug>.asc`, `keys/<slug>.asc`, the dnf repository id) and the address.
Embabel's repository for Embabel Worlds is this code with its own `products.toml` and its own key; its copy of
`scripts/new-signing-key.sh` changes the names at its top (repository, user ID, key file) and the backup files' names.

## Publishing a release (for each product's release workflow)

When a release becomes a full release, send this repository a `repository_dispatch`:

```
POST https://api.github.com/repos/liberation-data/packages/dispatches
{"event_type": "publish-packages",
 "client_payload": {"repo": "liberation-data/<product repo>", "tag": "vX.Y.Z", "package": "<package name>"}}
```

- **The release:** a full release (not a draft or pre-release) of a repository listed for that package in
  `products.toml`. It has exactly the `.deb` and `.rpm` assets named there.
- **The packages:**
  - each package's own name is `package`, and its version is the tag without the `v` (the `.rpm` with no epoch);
  - each carries the installed-by-package marker (below);
  - each keeps to the policy above: no Obsoletes, Conflicts, Breaks or Replaces but of its former names in
    `products.toml`, provides only its own names, and
    depends on other products by package name (see **Dependencies**). A release that doesn't is skipped, and a
    dispatched one fails the run.
- **The token:** a fine-grained personal access token owned by **liberation-data**, for the repository
  `liberation-data/packages` only, with **Contents: Read and write** (the permission `repository_dispatch` requires).
  It goes in the product repository's `release` environment as `PACKAGES_DISPATCH_TOKEN`.
- **Reference:** Fornax4j Studio's
  [`.github/workflows/packages.yml`](https://github.com/liberation-data/fornax-studio/blob/main/.github/workflows/packages.yml).
  It runs on `release: released`, waits for approval in the `release` environment, checks the release and its two
  assets, then dispatches. Copy it and change `package:`. It stays off until the repository variable
  `PACKAGES_PUBLISH` is `true`.

The core of that step:

```yaml
      - name: Dispatch to liberation-data/packages
        env:
          GH_TOKEN: ${{ secrets.PACKAGES_DISPATCH_TOKEN }}
          TAG: ${{ github.event.release.tag_name }}
        run: |
          jq -n --arg repo "$GITHUB_REPOSITORY" --arg tag "$TAG" \
              '{event_type: "publish-packages", client_payload: {repo: $repo, tag: $tag, package: "<package name>"}}' \
            | gh api repos/liberation-data/packages/dispatches --input -
```

**By hand:** Actions › Publish › Run workflow publishes a given repo, tag and package. Left empty, it rebuilds
everything, for instance after a change to `products.toml`.

**Pulling a release:** add its tag to the product's `exclude` in `products.toml`, merge, and run the workflow by hand.
The indexes drop it, and the release itself is left alone.

**Adding a product:** add a `[[product]]` to `products.toml` with its package name, repository and asset names. Its
packages need the marker below. **A new line** of a product in lines is a new `[[product]]`, named for the line, with
its `tags` (and the old line's `gate`, if it has one); its packages are named for the line too, and so is the marker's
folder, `/usr/share/fornax4j-0.5/installed-by-package`.

## Installed-by-package: packaged apps don't update themselves

An app installed from a `.deb` or `.rpm` is updated by apt or dnf. It must never download or replace itself, and it
should say to use the package manager instead. Every package this repository carries **owns** the file:

```
/usr/share/<package>/installed-by-package
```

where `<package>` is the package name (`fornax-studio`, `drivine-studio`, `liberation-mail`). The file holds key=value
lines:

```
manager=dnf                 # apt in the .deb
package=fornax-studio
prefix=/opt/Fornax Studio   # where the package installs the app
setup=https://packages.liberation-data.com
```

**An app is package-installed** when the file exists, names its package, and `prefix` is the folder the *running* app
is in (real paths compared). A copy elsewhere is not package-installed, whatever the file says: a development build,
an unpacked zip, or a second copy.

**Why this shape:**
- **The path is fixed** because install folders vary: electron-builder uses `/opt/<Product Name>`, with spaces.
- **`prefix` ties the file to one copy** of the app.
- **The package owns the file,** so removing the package removes it.
- **One line differs between the `.deb` and the `.rpm`** (`manager=`). electron-builder builds both from the same app
  folder, so the file goes in with a per-target `fpm` file mapping in `package.json`, not in the app's resources:

  ```json
  "deb": { "fpm": ["build/linux/installed-by-package.deb=/usr/share/fornax-studio/installed-by-package"] },
  "rpm": { "fpm": ["build/linux/installed-by-package.rpm=/usr/share/fornax-studio/installed-by-package"] }
  ```

  electron-builder (26.18) passes a target's `fpm` arguments to fpm just before its own file mappings. Paths are
  relative to the project folder.

`scripts/publish.py` refuses a package without the file, or with the wrong `manager`, `package` or `prefix`.

**Node / Electron:**

```js
const fs = require('node:fs');
const path = require('node:path');

/**
 * 'dnf' or 'apt' when this running copy of the app was installed by that package manager (so it must not update
 * itself), else null. `pkg` is the package name, e.g. 'fornax-studio'.
 */
function installedByPackage(pkg, file = `/usr/share/${pkg}/installed-by-package`) {
  if (process.platform !== 'linux') return null;
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch { return null; }
  const fields = {};
  for (const line of text.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0 && !line.startsWith('#')) fields[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  if (fields.package !== pkg || !['dnf', 'apt'].includes(fields.manager) || !fields.prefix) return null;
  try {
    const here = fs.realpathSync(path.dirname(process.execPath));
    const prefix = fs.realpathSync(fields.prefix);
    if (here !== prefix && !here.startsWith(prefix + path.sep)) return null;
  } catch { return null; }
  return fields.manager;
}
```

**Java** (a JVM app, or a JVM server inside an app; `appHome` is the folder of the running install, e.g. the
launcher's):

```java
static Optional<String> installedByPackage(String pkg, Path appHome) {
    if (!System.getProperty("os.name", "").startsWith("Linux")) return Optional.empty();
    Properties p = new Properties();
    try (Reader r = Files.newBufferedReader(Path.of("/usr/share", pkg, "installed-by-package"))) {
        p.load(r);
        String manager = p.getProperty("manager", "").strip();
        String prefix = p.getProperty("prefix", "").strip();
        if (!pkg.equals(p.getProperty("package", "").strip()) || !Set.of("dnf", "apt").contains(manager)
                || prefix.isEmpty()) {
            return Optional.empty();
        }
        return appHome.toRealPath().startsWith(Path.of(prefix).toRealPath()) ? Optional.of(manager) : Optional.empty();
    } catch (IOException | IllegalArgumentException e) {
        return Optional.empty();
    }
}
```

**When it says `dnf` or `apt`:** never download or apply an update. Where the app would offer one, show "Installed
with dnf: update with `sudo dnf upgrade fornax-studio`", or the apt equivalent.

## The signing key

**The key:** one OpenPGP key, RSA 4096, certify + sign, no expiry. It signs:
- each `.rpm`;
- `repomd.xml` (as `repomd.xml.asc`);
- apt's `InRelease` and `Release.gpg`.

**Who makes it:** the maintainer, once, with [`scripts/new-signing-key.sh`](scripts/new-signing-key.sh). The script:
- puts the private key straight into the `publish` environment's secret `PACKAGES_SIGNING_KEY` through `gh`'s stdin;
- writes encrypted backups of the key and its revocation certificate to a folder he names;
- writes the public key to `keys/liberation-data.asc` and prints only the fingerprint.

The key exists nowhere else.

**Rotating it** changes every user's keyring, so it isn't automated. Plan it as a release:
- publish the new public key next to the old;
- sign with both for a while;
- tell users.

| Where | Name | Kind | What |
|---|---|---|---|
| The repository | `PACKAGES_SIGNING_FINGERPRINT` | variable | The key's fingerprint, checked against the key and `keys/liberation-data.asc` |
| The `publish` environment (only `main` deploys) | `PACKAGES_SIGNING_KEY` | secret | The armoured private key (from `scripts/new-signing-key.sh`) |
| The `publish` environment | `CLOUDFLARE_API_TOKEN` | secret | A token for Account › Cloudflare Pages › Edit only |
| The `publish` environment | `CLOUDFLARE_ACCOUNT_ID` | variable | The Cloudflare account |
| The `publish` environment | `PAGES_PROJECT` | variable | The Pages project, deployed to its production branch `main` |

**Who sees which secret:** `sign-rpms` and `sign-index` see only the signing key, `deploy` only the Cloudflare token,
and `check` and `index`, which read the packages, none.

## Tests

```sh
test/e2e.sh <empty folder>                # containers: podman or docker
test/signing-key-test.sh <empty folder>   # the key script, with a stub gh and a throwaway HOME
python3 -I test/publish_test.py           # publish.py's checks and release choice, no tools needed
```

**`test/e2e.sh`** builds dummy releases of four products in a container with the publish runner's tools (one,
`ld-selftest-app`, depends on the other's line, `ld-selftest-1.0 >= 1.0.1`), signs them with a throwaway key, and
publishes them with `scripts/publish.py`'s four steps, as the workflow runs them: `check` and `index` in a keyring with
no secret key. Spoiled plans must be refused by the step that reads them (`sign-rpms` or `index`), and spoiled
`records.json` files by `sign-index`, one for each kind of finding the old index checks had. Local stand-ins replace
the site (applying the built `_redirects`), github.com and GitHub's asset host. Then Fedora and Ubuntu clients:
- add the repository as above;
- install, upgrade and roll back;
- with `ld-selftest`'s former name installed from a file: replace it on `dnf upgrade` (dnf5 and dnf4), keep it on
  `apt upgrade`, and remove it on `apt install` of the new name;
- on clean Fedora (dnf5), EL9 (AlmaLinux, dnf4) and Ubuntu clients, install `ld-selftest-app` and get `ld-selftest`
  from the repository with it (its release that needs a version not published is never published);
- one repository's releases split between two lines' packages (`ld-line-1.0`, `ld-line-2.0`), the first behind a
  gate of two commit statuses: a release with one failed or missing is skipped, a dispatch of it fails, and once the
  statuses pass it is published, and with it the other line's release that needed it; dnf and apt then install
  `ld-line-2.0` with `ld-line-1.0`;
- read exactly the records `sign-index` checked: `apt-cache show` and `dnf repoquery` (name, epoch, version, release,
  arch, location, requires, provides, obsoletes, conflicts), compared by `test/differential.py`;
- refuse tampered and unsigned indexes, and a tampered package.

The hosts' logs must show apt and dnf following the redirects to the asset host. All three run on every pull request
(`.github/workflows/test.yml`).

## Licence

[Apache 2.0](LICENSE), for the files in this repository. Each package the site lists keeps its own licence.
