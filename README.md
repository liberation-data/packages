# Liberation Data packages

Signed dnf and apt repositories at **https://packages.liberation-data.com** for:
- Fornax4j Studio (`fornax-studio`), which also installs the `fornax` command;
- Drivine Studio (`drivine-studio`);
- Liberation Mail (`liberation-mail`);
- Fornax4j (`fornax4j`), the model server the apps' packages depend on, once a release carries its packages.

Add the repository once, and `dnf upgrade` or `apt upgrade` brings each new release.

This repository holds the publishing: the allowlist of products, the workflow that rebuilds and signs the indexes, the
public key, the setup files and the tests. **The packages themselves stay on each product's GitHub Releases**; the
indexes point at them.

## Install

**Fedora, RHEL and other dnf systems:**

```sh
sudo curl -fsSLo /etc/yum.repos.d/liberation-data.repo https://packages.liberation-data.com/liberation-data.repo && sudo dnf install fornax-studio
```

**Ubuntu and Debian:**

```sh
sudo curl -fsSLo /etc/apt/keyrings/liberation-data.asc https://packages.liberation-data.com/liberation-data.asc && sudo curl -fsSLo /etc/apt/sources.list.d/liberation-data.sources https://packages.liberation-data.com/liberation-data.sources && sudo apt update && sudo apt install fornax-studio
```

Notes:
- **Other products:** install `drivine-studio` or `liberation-mail` the same way, instead or as well.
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
sudo dnf downgrade fornax-studio                # or: sudo dnf install fornax-studio-0.4.2
sudo apt install --allow-downgrades fornax-studio=0.4.2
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

**dnf.** Each package's location in `primary.xml` is absolute, through `xml:base`
(`createrepo_c --baseurl https://github.com/liberation-data/`). It is the copy of the product's `.rpm` signed with
this repository's key and attached to a release of this repository named `<package>-v<version>`. Signing changes an
rpm's bytes, which is why there is a copy. So this repository must be **public**: dnf downloads those copies without
signing in, and so does the publish workflow. dnf checks the signed `repomd.xml`, the checksums it lists, and the rpm's
own signature.

**Publishing.** `.github/workflows/publish.yml` → `scripts/publish.py`. Every run rebuilds the indexes for **every**
product in [`products.toml`](products.toml):
1. Find the product's newest three full releases (`vX.Y.Z`, not drafts or pre-releases, not `exclude`d).
2. Download each release's `.deb` and `.rpm` and check them against the digests GitHub gives.
3. Check each package's name, version and architecture, and the [installed-by-package marker](#installed-by-package-packaged-apps-dont-update-themselves).
   An `.rpm` may not obsolete any other package: dnf would install it in place of that package on every machine with
   this repository, including machines that never installed this product.
4. Sign each new `.rpm` once (a signed copy already attached is checked and reused, never signed again).
5. Rebuild the indexes, then sign them.
6. Deploy a preview to Cloudflare Pages and check it from outside (`scripts/verify-site.py`).
7. Deploy it live, one atomic switch, so `InRelease` and `Packages` never disagree, and check that too. If the live
   site doesn't check out, the run rolls back to the deployment that was live before it, and fails.

**The key never meets a package tool.** Steps 1–3 run in a job with no secrets (`publish.py check`), which writes a
plan: which releases passed, their digests, and apt's `Packages` text. Each job downloads an artifact into a folder of
its own, never over its checkout, so nothing a job puts in one can replace the scripts the next runs. The keyed jobs trust
the plan only for that choice:
- `sign-rpms` signs a planned `.rpm` only once GitHub confirms its bytes are that release's asset, and runs no package
  tool but `rpmsign`, `rpmkeys` and `rpm -qp` (for the header digests);
- `index` (no secrets) checks the plan against GitHub and `products.toml` again (full releases of listed products,
  within `keep`, assets' digests, every apt stanza, which `apt-ftparchive` must give again from the `.deb` files), then
  runs `createrepo_c`;
- `sign-index` signs `repomd.xml` and `Release` only after checking that `Release`'s hashes are the site's files, and
  that `<slug>.repo`, `<slug>.sources`, `_headers`, `_redirects`, `packages.json` (written again from the site's, each
  entry this repository's own URLs and digests, with the key's fingerprint), the front page (made from that listing)
  and the served key are exactly what this checkout's templates and key give. Nothing signs those for the client, so a
  `.repo` with `gpgcheck=0` or a redirect of its own would otherwise undo the signatures. The site may hold nothing
  else, at any depth, but the index files by name (`rpm/repodata/repomd.xml` and its hashed
  `primary`, `filelists` and `other`; `deb/dists/stable/Release` and `Packages`), and `repomd.xml` only repomd's own
  elements: Cloudflare Pages serves every file it is given and runs a `_worker.js`, so anything else could be a page
  under the site's name. Having checked it, `sign-index` never signs or uploads the index step's folder: it builds a
  fresh one from only what it checked (the files it made itself, `repomd.xml` with the metadata files
  it lists by sha256, the files `Release` lists by sha256, and a `Release` of its own listing them: the index step's other
  `Release` fields, which apt obeys too, never get signed) and signs and uploads that. A check it forgets
  then leaves a file out of the site rather than letting it in.
- Before signing, `sign-index` also checks with GitHub itself what the key is about to vouch for: each listed package
  is a full, not excluded release of a listed product (at most `keep` each), its `.deb` and signed `.rpm` are the
  assets GitHub holds by digest, and the apt and dnf indexes name exactly those packages and digests: `Packages` and
  each compressed copy apt may fetch instead, which must be `Packages` itself, read as apt reads it (field names in
  any case, each once), and `primary.xml` read as dnf's libsolv reads it (element names as written; no doctype, no
  namespace declared below the root, one name, arch, version, checksum and location per package and none inside
  `<format>`, epoch 0 and the signed rpm's release and arch), from a `repomd.xml` listing only `primary`, `filelists`
  and `other`, each at its own path on the site, read as dnf's librepo reads it (element names as written, each once in
  its `<data>`). libsolv reads `filelists` and `other` with the same parser as `primary`, so a package in either must
  be a listed rpm by its `pkgid` and hold only what `createrepo_c` writes there: a name or location in one would
  replace the primary's.
- `deploy` publishes only the site `sign-index` built: `sign-index` records a hash over every path and file
  (`scripts/site-hash.sh`), and `deploy` checks the site it downloaded against it before Cloudflare sees it.
- `_headers` serves everything with `Content-Security-Policy: … sandbox` and no script source, so nothing served under
  the site's name can run script, should a page ever get through.

**What the split doesn't cover, on purpose.** The trust boundary is the key, not every parser:
- The plan still chooses which releases pass. A check job taken over through a crafted package could name another
  full release of a listed product (one without the marker, say), and it would be signed and listed. That release is
  still our own repository's, with GitHub's digest, and `sign-index` checks it is a full release within `keep`.
- The index job runs `createrepo_c` and `apt-ftparchive` over product packages. A parser exploit there could shape the
  rest of the index metadata (dependencies, file lists); `sign-index` checks which packages and digests the indexes
  name, not every field. apt and dnf still check each package's bytes against them.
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
  - each carries the installed-by-package marker (below).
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
packages need the marker below.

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
| The repository | `PACKAGES_SIGNING_FINGERPRINT` | variable | The key's fingerprint, checked against the key and `keys/liberation-data.asc` (the `index` job, which has no environment, reads it too) |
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

**`test/e2e.sh`** builds dummy releases in a container with the publish runner's tools, signs them with a throwaway
key, and publishes them with `scripts/publish.py`'s four steps, as the workflow runs them: `check` and `index` in a
keyring with no secret key. Spoiled plans and sites must be refused by the step that reads them (`sign-rpms`,
`index` or `sign-index`). Local stand-ins replace the site (applying the built `_redirects`),
github.com and GitHub's asset host. Then Fedora and Ubuntu clients:
- add the repository as above;
- install, upgrade and roll back;
- refuse tampered and unsigned indexes, and a tampered package.

The hosts' logs must show apt and dnf following the redirects to the asset host. All three run on every pull request
(`.github/workflows/test.yml`).
