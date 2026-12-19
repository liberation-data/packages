#!/usr/bin/env python3
"""Builds the static site of a package repository (products.toml's [site], e.g. packages.liberation-data.com): the
signed dnf and apt indexes, the public key and the setup files. The packages themselves stay on GitHub Releases.

Every run rebuilds everything from the allowlist (products.toml): for each product, its newest `keep` full releases
(vX.Y.Z, not drafts or pre-releases, not excluded) whose .deb and .rpm pass the checks below. So a run that a newer
one cancelled loses nothing, and the indexes never depend on what an earlier run did.

For each release:
- Downloads its .deb and .rpm (named in products.toml), checks each against the digest GitHub's API gives for it,
  checks the package's own name, version (the tag's) and architecture, and the installed-by-package marker:
  /usr/share/<package>/installed-by-package with manager=apt (deb) or manager=dnf (rpm), package=<package> and a
  prefix= that the package installs under; and that the .rpm obsoletes no other package. A release that fails a check
  is skipped with a warning, unless it is the one --require names, which fails the run.
- rpm: signs a copy once and attaches it to this repository's release <package>-v<version>. A later run finds it
  there, checks it is signed by the key and is the same package (header and payload digests), and uses it as it is:
  it is never signed again (a new signature would change its bytes).
- deb: used as it is, from the product's own release. apt checks it against the signed index.

The site:
  rpm/repodata/...            createrepo_c --baseurl <github>/<owner>/ : each package's location is its signed copy on
                              this repository's release (xml:base); repomd.xml.asc signs repomd.xml
  deb/dists/stable/...        apt-ftparchive; InRelease (clearsigned) and Release.gpg sign Release
  _redirects                  /deb/pool/<repo>/:tag/:file -> 302 <github>/<owner>/<repo>/releases/download/:tag/:file
                              (Cloudflare Pages), one line per product: the apt Filename: is pool/<repo>/<tag>/<asset>
  _headers, index.html, <slug>.asc, <slug>.repo, <slug>.sources, packages.json   (slug: products.toml [site])

usage: publish.py check      --config products.toml --work DIR --public-key keys/<slug>.asc --plan PLAN
                             [--require PACKAGE=OWNER/REPO@vX.Y.Z]
       publish.py sign-rpms  --config products.toml --work DIR --public-key KEY --key-fpr FPR --plan PLAN --signed SIGNED
       publish.py index      --config products.toml --work DIR --public-key KEY --key-fpr FPR --plan PLAN --signed SIGNED
                             --out SITE [--site-url URL (default: [site] url)]
       publish.py sign-index --config products.toml --public-key KEY --key-fpr FPR --site SITE --out SIGNED
                             [--site-url URL]
       publish.py [all]      the four in turn, for the tests: --config --work --public-key --key-fpr --out [--require]
                             [--site-url]
       Every step takes [--github https://github.com] and [--source github | --source local:DIR].
The keyed steps (sign-rpms, sign-index; all) need GNUPGHOME to hold the secret key FPR. Tools: gh (github source),
curl; check: dpkg-deb, rpm, rpm2cpio, cpio, rpmkeys, apt-ftparchive; sign-rpms: rpm, rpmsign, rpmkeys; index:
createrepo_c, apt-ftparchive; sign-index: gpg.
"""
import argparse
import gzip
import hashlib
import html
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
import zlib
from xml.parsers import expat

TAG = re.compile(r'^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')
PACKAGE = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')
NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')
FPR = re.compile(r'^[0-9A-F]{40}$')
URL = re.compile(r'^https://[A-Za-z0-9.-]+(:\d+)?$')
CANDIDATES = 10  # newest full releases looked at per product, to find `keep` that pass the checks


def die(msg):
    print(f'::error::{msg}', file=sys.stderr, flush=True)
    sys.exit(1)


def warn(msg):
    print(f'::warning::{msg}', flush=True)


def note(msg):
    print(msg, flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def out(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def link(src, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        os.link(src, dest)
    except OSError:
        shutil.copyfile(src, dest)


# --- configuration -------------------------------------------------------------------------------------------------

def load_config(path):
    with open(path, 'rb') as f:
        cfg = tomllib.load(f)
    owner, packages_repo, keep = cfg.get('owner'), cfg.get('packages_repo'), cfg.get('keep')
    if not (isinstance(owner, str) and NAME.match(owner)):
        die(f'{path}: owner must be a GitHub owner name')
    if not (isinstance(packages_repo, str) and NAME.match(packages_repo)):
        die(f'{path}: packages_repo must be a repository name')
    if not (isinstance(keep, int) and 1 <= keep <= 10):
        die(f'{path}: keep must be 1 to 10')
    site = cfg.get('site')
    if not isinstance(site, dict):
        die(f'{path}: needs a [site] table: name, slug and url')
    name, slug, url = site.get('name'), site.get('slug'), site.get('url')
    if not (isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 .-]{0,40}', name)):
        die(f'{path}: site.name must be a short plain name, such as "Liberation Data"')
    if not (isinstance(slug, str) and PACKAGE.match(slug)):
        die(f'{path}: site.slug must be lower case letters, digits and hyphens, such as "liberation-data"')
    if not (isinstance(url, str) and URL.match(url)):
        die(f'{path}: site.url must be https://host, no path')
    products, seen = [], set()
    for p in cfg.get('product', []):
        pkg, repo = p.get('package'), p.get('repo')
        deb, rpm, exclude = p.get('deb_asset'), p.get('rpm_asset'), p.get('exclude', [])
        if not (isinstance(pkg, str) and PACKAGE.match(pkg)):
            die(f'{path}: package {pkg!r} is not a valid package name')
        if not (isinstance(repo, str) and repo.count('/') == 1 and repo.split('/')[0] == owner
                and NAME.match(repo.split('/')[1])):
            die(f'{path}: {pkg}: repo {repo!r} must be {owner}/<name>')
        for a in (deb, rpm):
            if not (isinstance(a, str) and NAME.match(a)):
                die(f'{path}: {pkg}: asset name {a!r} is not valid')
        if not deb.endswith('.deb') or not rpm.endswith('.rpm'):
            die(f'{path}: {pkg}: deb_asset must end .deb and rpm_asset .rpm')
        if not (isinstance(exclude, list) and all(isinstance(t, str) and TAG.match(t) for t in exclude)):
            die(f'{path}: {pkg}: exclude must be a list of vX.Y.Z tags')
        if pkg in seen or repo in {q['repo'] for q in products}:
            die(f'{path}: {pkg}: each package and each repo may be listed once')
        seen.add(pkg)
        products.append({'package': pkg, 'repo': repo, 'deb_asset': deb, 'rpm_asset': rpm, 'exclude': set(exclude)})
    return {'owner': owner, 'packages_repo': packages_repo, 'keep': keep, 'products': products,
            'name': name, 'slug': slug, 'url': url}


# --- where releases come from --------------------------------------------------------------------------------------

class GitHubSource:
    """Public releases on GitHub, read with gh (GH_TOKEN) and downloaded with curl."""

    def releases(self, repo):
        data = json.loads(out(['gh', 'api', f'repos/{repo}/releases?per_page=100']))
        return [{'tag': r['tag_name'], 'full': not r['draft'] and not r['prerelease'],
                 'assets': {a['name']: {'url': a['browser_download_url'], 'digest': a.get('digest'),
                                        'uploaded': a.get('state') == 'uploaded'} for a in r['assets']}}
                for r in data]

    def fetch(self, asset, dest):
        run(['curl', '-fsSL', '--retry', '3', '--proto', '=https', '--proto-redir', '=https', '-o', dest, asset['url']])

    def signed_asset(self, repo, tag, name):
        """The asset `name` on `repo`'s release `tag`, or None when there's no such release or asset."""
        r = subprocess.run(['gh', 'api', f'repos/{repo}/releases/tags/{tag}'], capture_output=True, text=True)
        if r.returncode != 0:
            if '404' in r.stderr or 'Not Found' in r.stderr:
                return None
            die(f'reading {repo} release {tag}: {r.stderr.strip()}')
        for a in json.loads(r.stdout)['assets']:
            if a['name'] == name and a.get('state') == 'uploaded':
                return {'url': a['browser_download_url'], 'digest': a.get('digest'), 'uploaded': True}
        return None

    def attach(self, repo, tag, path, title, site_url):
        if subprocess.run(['gh', 'release', 'view', tag, '-R', repo], capture_output=True).returncode == 0:
            run(['gh', 'release', 'upload', tag, path, '-R', repo])
        else:
            run(['gh', 'release', 'create', tag, path, '-R', repo, '--title', title, '--latest=false',
                 '--notes', f'The signed .rpm that {site_url} serves for this release. '
                            'Made once by the publish workflow; never replaced.'])


class LocalSource:
    """A directory standing in for GitHub, for the tests: <root>/<owner>/<repo>/<tag>/<asset>. A tag folder holding a
    file named PRERELEASE is a pre-release."""

    def __init__(self, root):
        self.root = root

    def _asset(self, path):
        return {'url': path, 'digest': 'sha256:' + sha256(path), 'uploaded': True}

    def releases(self, repo):
        base = os.path.join(self.root, repo)
        if not os.path.isdir(base):
            return []
        rel = []
        for tag in os.listdir(base):
            d = os.path.join(base, tag)
            rel.append({'tag': tag, 'full': not os.path.exists(os.path.join(d, 'PRERELEASE')),
                        'assets': {n: self._asset(os.path.join(d, n)) for n in os.listdir(d) if n != 'PRERELEASE'}})
        return rel

    def fetch(self, asset, dest):
        shutil.copyfile(asset['url'], dest)

    def signed_asset(self, repo, tag, name):
        p = os.path.join(self.root, repo, tag, name)
        return self._asset(p) if os.path.isfile(p) else None

    def attach(self, repo, tag, path, title, site_url):
        d = os.path.join(self.root, repo, tag)
        os.makedirs(d, exist_ok=True)
        shutil.copyfile(path, os.path.join(d, os.path.basename(path)))


def download(source, asset, cache, label):
    """The asset, in the cache under its sha256, checked against the digest GitHub gives for it."""
    digest = asset.get('digest') or ''
    if not (asset.get('uploaded') and re.fullmatch(r'sha256:[0-9a-f]{64}', digest)):
        raise Check(f'{label} has no sha256 digest or isn\'t fully uploaded')
    want = digest.split(':', 1)[1]
    path = os.path.join(cache, want)
    if os.path.isfile(path) and sha256(path) == want:
        return path
    tmp = path + '.part'
    source.fetch(asset, tmp)
    got = sha256(tmp)
    if got != want:
        os.unlink(tmp)
        raise Check(f'{label}: downloaded sha256 {got} is not the release\'s {want}')
    os.replace(tmp, path)
    return path


class Check(Exception):
    """A release that can't be published, and why."""


# --- the packages --------------------------------------------------------------------------------------------------

def parse_marker(text, label):
    fields = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        k, sep, v = line.partition('=')
        if not sep:
            raise Check(f'{label}: installed-by-package line {line!r} is not key=value')
        fields[k.strip()] = v.strip()
    return fields


def check_marker(fields, manager, package, paths, label):
    if fields.get('manager') != manager:
        raise Check(f'{label}: installed-by-package says manager={fields.get("manager")!r}, not {manager}')
    if fields.get('package') != package:
        raise Check(f'{label}: installed-by-package says package={fields.get("package")!r}, not {package}')
    prefix = fields.get('prefix', '').rstrip('/')
    if not prefix.startswith('/') or not any(p.startswith(prefix + '/') for p in paths):
        raise Check(f'{label}: installed-by-package prefix={fields.get("prefix")!r} is not a folder the package installs')


def inspect_deb(path, product, version, label):
    f = dict(line.split(': ', 1) for line in out(['dpkg-deb', '-f', path, 'Package', 'Version', 'Architecture']).splitlines()
             if ': ' in line)
    if f.get('Package') != product['package']:
        raise Check(f'{label}: package name {f.get("Package")!r} is not {product["package"]}')
    if not (f.get('Version') == version or f.get('Version', '').startswith(version + '-')):
        raise Check(f'{label}: version {f.get("Version")!r} is not the tag\'s {version}')
    if f.get('Architecture') not in ('amd64', 'all'):
        raise Check(f'{label}: architecture {f.get("Architecture")!r} is not amd64')
    # apt-ftparchive copies the whole control file into Packages, which build_apt reads as UTF-8: check it reads now.
    out(['dpkg-deb', '-f', path])
    marker_path = f'./usr/share/{product["package"]}/installed-by-package'
    marker, paths = None, []
    proc = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', path], stdout=subprocess.PIPE)
    with tarfile.open(fileobj=proc.stdout, mode='r|') as tar:
        for m in tar:
            n = m.name[2:] if m.name.startswith('./') else m.name
            paths.append('/' + n.strip('/'))
            if m.name in (marker_path, marker_path[2:]) and m.isfile():
                marker = tar.extractfile(m).read(4096).decode('utf-8', 'replace')
    if proc.wait() != 0:
        raise Check(f'{label}: dpkg-deb couldn\'t read the package')
    if marker is None:
        raise Check(f'{label}: no {marker_path[1:]} (the installed-by-package marker)')
    check_marker(parse_marker(marker, label), 'apt', product['package'], paths, label)
    return f


def rpm_query(path, fmt):
    return out(['rpm', '-qp', '--nosignature', '--nodigest', '--qf', fmt, path])


def inspect_rpm(path, product, version, label):
    # rpm prints header strings as they are: a crafted one with a line break must be a Check, not a traceback.
    fields = rpm_query(path, '%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{EPOCH}\\n').split('\n')
    if len(fields) != 6 or fields[5]:
        raise Check(f'{label}: a name, version, release, architecture or epoch holds a line break')
    name, ver, rel, arch, epoch = fields[:5]
    # sign-index takes dnf's index only with epoch 0: an epoch would rank this release above every later one.
    if epoch != '(none)':
        raise Check(f'{label}: it has an epoch ({epoch[:20]!r}); a package here has none')
    if name != product['package']:
        raise Check(f'{label}: package name {name!r} is not {product["package"]}')
    if ver != version:
        raise Check(f'{label}: version {ver!r} is not the tag\'s {version}')
    if arch not in ('x86_64', 'noarch'):
        raise Check(f'{label}: architecture {arch!r} is not x86_64')
    # Checked here, not when signing, so a bad release is skipped rather than stopping every product's publish.
    file_name = f'{name}-{ver}-{rel}.{arch}.rpm'
    if not NAME.match(file_name):
        raise Check(f'{label}: {file_name!r} is not a usable asset name (release {rel!r})')
    # dnf upgrade installs a repository package that obsoletes an installed one, on every machine with this repository:
    # so one product could replace another product, or a system package, where it was never installed.
    obsoletes = [o for o in rpm_query(path, '[%{OBSOLETENAME}\\n]').splitlines() if o and o != name]
    if obsoletes:
        raise Check(f'{label}: it obsoletes {", ".join(obsoletes)}; a package here may obsolete only itself')
    identity = rpm_identity(path)
    paths = out(['rpm', '-qlp', '--nosignature', '--nodigest', path]).splitlines()
    marker_path = f'/usr/share/{product["package"]}/installed-by-package'
    if marker_path not in paths:
        raise Check(f'{label}: no {marker_path} (the installed-by-package marker)')
    r2c = subprocess.Popen(['rpm2cpio', path], stdout=subprocess.PIPE)
    marker = subprocess.run(['cpio', '-i', '--quiet', '--to-stdout', '.' + marker_path], stdin=r2c.stdout,
                            capture_output=True).stdout.decode('utf-8', 'replace')
    r2c.stdout.close()
    r2c.wait()
    check_marker(parse_marker(marker, label), 'dnf', product['package'], paths, label)
    return {'name': name, 'version': ver, 'release': rel, 'arch': arch, 'file': file_name, 'identity': identity}


def rpm_identity(path):
    """The digests a signature doesn't change: the header's and the payload's."""
    ident = rpm_query(path, '%{SHA256HEADER} %{PAYLOADDIGEST}')
    if ident.startswith('(none)'):
        raise Check(f'{path}: the rpm has no SHA256 header digest')
    return ident


def rpm_signed_by_key(path, rpmdb):
    r = subprocess.run(['rpmkeys', '--dbpath', rpmdb, '--checksig', path], capture_output=True, text=True)
    return r.returncode == 0 and 'signatures OK' in r.stdout


# --- signing -------------------------------------------------------------------------------------------------------

def gpg(fpr, *args):
    run(['gpg', '--batch', '--yes', '--no-tty', '--pinentry-mode', 'loopback', '--passphrase', '',
         '--digest-algo', 'SHA512', '--local-user', fpr, *args])


def key_fingerprints(public_key):
    lines = out(['gpg', '--batch', '--with-colons', '--import-options', 'show-only', '--import', public_key]).splitlines()
    fprs, primary = [], False
    for line in lines:
        f = line.split(':')
        if f[0] == 'pub':
            primary = True
        elif f[0] == 'fpr' and primary:
            fprs.append(f[9])
            primary = False
    return fprs


# --- the build -----------------------------------------------------------------------------------------------------

def select_releases(cfg, product, source, cache, require):
    """The product's newest `keep` releases that pass the checks: [(tag, deb path, rpm path, rpm info)]."""
    full = [r for r in source.releases(product['repo']) if r['full'] and TAG.match(r['tag'])]
    full.sort(key=lambda r: tuple(int(x) for x in TAG.match(r['tag']).groups()), reverse=True)
    required_tag = require['tag'] if require and require['package'] == product['package'] else None
    if required_tag and required_tag in product['exclude']:
        die(f'{product["package"]} {required_tag} is excluded in products.toml')
    if required_tag and required_tag not in [r['tag'] for r in full]:
        die(f'{product["repo"]} has no full release {required_tag}')
    chosen = []
    for r in full[:CANDIDATES]:
        if len(chosen) == cfg['keep']:
            break
        tag, label = r['tag'], f'{product["repo"]} {r["tag"]}'
        if tag in product['exclude']:
            note(f'{label}: excluded in products.toml')
            continue
        try:
            for a in (product['deb_asset'], product['rpm_asset']):
                if a not in r['assets']:
                    raise Check(f'{label} has no asset {a}')
            version = tag[1:]
            deb = download(source, r['assets'][product['deb_asset']], cache, f'{label} {product["deb_asset"]}')
            rpm = download(source, r['assets'][product['rpm_asset']], cache, f'{label} {product["rpm_asset"]}')
            try:
                inspect_deb(deb, product, version, f'{label} {product["deb_asset"]}')
                info = inspect_rpm(rpm, product, version, f'{label} {product["rpm_asset"]}')
            except (subprocess.CalledProcessError, tarfile.TarError, UnicodeDecodeError) as e:
                # A release asset that dpkg-deb or rpm can't read, or whose header strings aren't UTF-8 (out() decodes
                # them), is a bad release, not a reason to stop publishing every other product. (A failed download
                # still stops the run: it would silently drop a release.)
                raise Check(f'{label}: a package is not readable ({e})')
            chosen.append((tag, deb, rpm, info))
            note(f'{label}: checked')
        except Check as e:
            if tag == required_tag:
                die(str(e))
            warn(f'{e}: not published')
    if required_tag and required_tag not in [c[0] for c in chosen]:
        die(f'{product["repo"]} {required_tag} is not among the {cfg["keep"]} newest publishable releases')
    return chosen


def existing_signed(cfg, product, tag, info, source, cache, rpmdb):
    """The release's signed rpm already attached to this repository's release <package>-<tag>, checked to be signed by
    the key and to be the same package as the product's; or None when there is none yet."""
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    rtag = f'{product["package"]}-{tag}'
    name = info['file']
    asset = source.signed_asset(repo, rtag, name)
    if not asset:
        return None
    path = download(source, asset, cache, f'{repo} {rtag} {name}')
    if not rpm_signed_by_key(path, rpmdb):
        die(f'{repo} {rtag} {name} is not signed by the key: remove that asset by hand after checking it')
    if rpm_identity(path) != info['identity']:
        die(f'{repo} {rtag} {name} is not the same package as {product["repo"]} {tag}\'s')
    note(f'{product["package"]} {tag}: signed rpm already on {repo} {rtag}')
    return {'rtag': rtag, 'name': name, 'sha256': sha256(path)}


def apt_packages(products_debs, work):
    """The apt Packages text for the chosen .deb files, each at pool/<repo name>/<tag>/<asset>."""
    tree = tempfile.mkdtemp(dir=work, prefix='deb-tree-')
    os.makedirs(os.path.join(tree, 'pool'))
    for repo_name, tag, asset, path in products_debs:
        link(path, os.path.join(tree, 'pool', repo_name, tag, asset))
    return out(['apt-ftparchive', *WEAK, 'packages', 'pool'], cwd=tree)


# Only SHA256: MD5 and SHA1 are weak, and SHA512 is a hash the index step can't check, as GitHub gives a release asset's
# sha256 alone. apt then checks each .deb against the one hash this repository verified.
WEAK = ['-o', 'APT::FTPArchive::MD5=false', '-o', 'APT::FTPArchive::SHA1=false', '-o', 'APT::FTPArchive::SHA512=false']


# --- the four steps --------------------------------------------------------------------------------------------------
#
# check       no key. Reads every release, downloads and checks the packages with dpkg-deb, rpm, cpio and
#             apt-ftparchive, and writes the plan: which releases to publish, their digests, the apt Packages text.
# sign-rpms   the key. Signs each planned .rpm not yet signed, after checking with GitHub that its bytes are the
#             release asset the plan names; attaches it here. Runs no package tool but rpmsign, rpmkeys and rpm -qp
#             (the header digests).
# index       no key. Checks the plan against GitHub again (full releases of listed products, assets' digests, each
#             apt stanza, which apt-ftparchive must give again from the .deb files), downloads the signed .rpm files
#             and writes the unsigned site.
# sign-index  the key. Checks Release's hashes are the site's files, that the setup files, _redirects, the front page,
#             packages.json and the key are what this checkout's templates give, and that the site holds nothing else
#             at any depth but the index files by name, and with GitHub that the packages the indexes name are full
#             releases' assets (check_served); then signs a fresh copy of only what it checked (assemble).

def check_step(cfg, source, require, work, cache, public_key):
    rpmdb = tempfile.mkdtemp(dir=work, prefix='rpmdb-')
    run(['rpmkeys', '--dbpath', rpmdb, '--import', public_key])
    releases, debs = [], []
    for p in cfg['products']:
        repo_name = p['repo'].split('/')[1]
        for tag, deb, rpm, info in select_releases(cfg, p, source, cache, require):
            releases.append({'package': p['package'], 'repo': p['repo'], 'tag': tag,
                             'deb_sha256': sha256(deb), 'rpm_sha256': sha256(rpm),
                             'rpm_file': info['file'], 'rpm_identity': info['identity'],
                             'signed': existing_signed(cfg, p, tag, info, source, cache, rpmdb)})
            debs.append((repo_name, tag, p['deb_asset'], deb))
    return {'releases': releases, 'packages': apt_packages(debs, work)}


def product_of(cfg, release):
    for p in cfg['products']:
        if p['package'] == release.get('package') and p['repo'] == release.get('repo'):
            return p
    die(f'the plan names {release.get("package")!r} from {release.get("repo")!r}, which products.toml does not list')


def planned(cfg, plan, source):
    """The plan's releases, each checked against products.toml and GitHub: a full, not excluded vX.Y.Z release of a
    listed product, at most `keep` per product, whose assets' digests are the plan's. Returns [(product, release,
    release's assets)]. Trusts nothing the check step wrote but which of these releases passed its checks."""
    if not isinstance(plan, dict) or not isinstance(plan.get('releases'), list) or not isinstance(plan.get('packages'), str):
        die('the plan is not a check step\'s output')
    by_repo, result, seen = {}, [], set()
    for r in plan['releases']:
        p = product_of(cfg, r)
        tag = r.get('tag')
        if not (isinstance(tag, str) and TAG.match(tag)) or tag in p['exclude'] or (p['package'], tag) in seen:
            die(f'the plan\'s {p["package"]} {tag!r} is not a publishable tag')
        seen.add((p['package'], tag))
        if sum(1 for q in result if q[0] is p) >= cfg['keep']:
            die(f'the plan has more than {cfg["keep"]} releases of {p["package"]}')
        if p['repo'] not in by_repo:
            by_repo[p['repo']] = {x['tag']: x for x in source.releases(p['repo'])}
        rel = by_repo[p['repo']].get(tag)
        if not rel or not rel['full']:
            die(f'{p["repo"]} {tag} is not a full release')
        for kind, asset_name in (('deb', p['deb_asset']), ('rpm', p['rpm_asset'])):
            asset = rel['assets'].get(asset_name)
            want = r.get(f'{kind}_sha256')
            if not (asset and asset.get('uploaded') and isinstance(want, str) and asset.get('digest') == 'sha256:' + want):
                die(f'{p["repo"]} {tag} {asset_name}: its digest is not the plan\'s')
        f = r.get('rpm_file')
        if not (isinstance(f, str) and NAME.match(f) and f.startswith(f'{p["package"]}-{tag[1:]}-')
                and re.search(r'\.(x86_64|noarch)\.rpm$', f)):
            die(f'the plan\'s rpm file name {f!r} is not {p["package"]}-{tag[1:]}-<release>.<arch>.rpm')
        result.append((p, r, rel['assets']))
    return result


def sign_rpms_step(cfg, plan, source, work, cache, public_key, fpr):
    rpmdb = tempfile.mkdtemp(dir=work, prefix='rpmdb-')
    run(['rpmkeys', '--dbpath', rpmdb, '--import', public_key])
    signed = []
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    for p, r, assets in planned(cfg, plan, source):
        if r.get('signed'):
            continue
        tag, name = r['tag'], r['rpm_file']
        rtag = f'{p["package"]}-{tag}'
        if source.signed_asset(repo, rtag, name):
            die(f'{repo} {rtag} {name} exists, but the plan says it is not signed yet: run again')
        try:
            rpm = download(source, assets[p['rpm_asset']], cache, f'{p["repo"]} {tag} {p["rpm_asset"]}')
        except Check as e:
            die(str(e))
        d = tempfile.mkdtemp(dir=work, prefix='sign-')
        path = os.path.join(d, name)
        shutil.copyfile(rpm, path)
        run(['rpmsign', '--define', f'__gpg {shutil.which("gpg")}', '--define', f'_gpg_name {fpr}',
             '--define', '_gpg_digest_algo sha512', '--addsign', path],
            stdout=subprocess.DEVNULL)
        if not rpm_signed_by_key(path, rpmdb) or rpm_identity(path) != r['rpm_identity']:
            die(f'{name}: signing didn\'t give a package signed by the key with the same contents')
        source.attach(repo, rtag, path, f'{p["package"]} {tag[1:]} (signed rpm)', cfg['url'])
        note(f'{p["package"]} {tag}: signed rpm attached to {repo} {rtag}')
        signed.append({'package': p['package'], 'tag': tag, 'rtag': rtag, 'name': name, 'sha256': sha256(path)})
    return signed


APT_FIELDS = {k.lower(): k for k in ('Package', 'Version', 'Architecture', 'Filename', 'Size', 'SHA256', 'MD5sum', 'SHA1',
                                     'SHA512')}


def split_stanzas(text):
    return [s for s in re.split(r'\n\n+', text.strip('\n')) if s] if text.strip() else []


def check_packages(text, expected):
    """apt-ftparchive's Packages text from the check step, against what each planned .deb must be: its stanza names
    that package, its version, pool/<repo>/<tag>/<asset> and the release asset's sha256. Every stanza is one planned
    .deb and every planned .deb has one stanza. expected: {Filename: (package, version, sha256)}."""
    stanzas = split_stanzas(text)
    if len(stanzas) != len(expected):
        die(f'the plan\'s Packages has {len(stanzas)} stanzas for {len(expected)} packages')
    seen = set()
    for s in stanzas:
        fields = {}
        for line in s.split('\n'):
            if line[:1] in (' ', '\t'):
                continue
            # apt reads a field's name without case or the blanks before its colon, and a repeated one as its last:
            # 'sha256 :' after 'SHA256:' would be the hash apt checks.
            k, sep, v = line.partition(':')
            k = k.strip().lower()
            if not sep or k in fields:
                die(f'the plan\'s Packages has a line {line[:80]!r} that isn\'t one field')
            fields[k] = v.strip()
        fields = {APT_FIELDS.get(k, k): v for k, v in fields.items()}
        fn = fields.get('Filename')
        if fn not in expected or fn in seen:
            die(f'the plan\'s Packages names {fn!r}, which is not a planned .deb')
        seen.add(fn)
        package, version, digest = expected[fn]
        v = fields.get('Version', '')
        if (fields.get('Package') != package or not (v == version or v.startswith(version + '-'))
                or fields.get('SHA256') != digest or fields.get('Architecture') not in ('amd64', 'all')
                or not re.fullmatch(r'[1-9]\d*', fields.get('Size', ''))):
            die(f'the plan\'s Packages stanza for {fn} is not that package')
        for k in ('MD5sum', 'SHA1', 'SHA512'):
            if k in fields:
                die(f'the plan\'s Packages stanza for {fn} carries {k}, which this repository never writes')


def build_dnf(cfg, rpms, site, work, github):
    tree = tempfile.mkdtemp(dir=work, prefix='rpm-tree-')
    for rtag, name, path in rpms:
        link(path, os.path.join(tree, cfg['packages_repo'], 'releases', 'download', rtag, name))
    outdir = os.path.join(site, 'rpm')
    os.makedirs(outdir)
    run(['createrepo_c', '--quiet', '--no-database', '--general-compress-type', 'gz',
         '--baseurl', f'{github}/{cfg["owner"]}/', '--outputdir', outdir, tree])


def build_apt(cfg, packages, site):
    dist = os.path.join(site, 'deb', 'dists', 'stable')
    bindir = os.path.join(dist, 'main', 'binary-amd64')
    os.makedirs(bindir)
    data = packages.encode()
    with open(os.path.join(bindir, 'Packages'), 'wb') as f:
        f.write(data)
    with open(os.path.join(bindir, 'Packages.gz'), 'wb') as f:
        f.write(gzip.compress(data, mtime=0))
    with open(os.path.join(bindir, 'Packages.xz'), 'wb') as f:
        f.write(lzma.compress(data))
    opts = [x for k, v in release_fields(cfg).items() for x in ('-o', f'APT::FTPArchive::Release::{k}={v}')]
    release = out(['apt-ftparchive', *WEAK, *opts, 'release', '.'], cwd=dist)
    with open(os.path.join(dist, 'Release'), 'w') as f:
        f.write(release)


def release_fields(cfg):
    return {'Origin': cfg['name'], 'Label': cfg['name'], 'Suite': 'stable', 'Codename': 'stable',
            'Architectures': 'amd64', 'Components': 'main', 'Description': f'{cfg["name"]} packages: {cfg["url"]}'}


def release_text(fields, hashes):
    """The Release sign-index signs: these fields, today's date and the SHA256 list it checked, nothing else. Not the
    index step's Release, whose other fields apt also obeys (Acquire-By-Hash, Signed-By, Valid-Until, a future Date)."""
    date = time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())
    return (''.join(f'{k}: {v}\n' for k, v in {**fields, 'Date': date}.items()) + 'SHA256:\n'
            + ''.join(f' {d} {n:>16} {p}\n' for p, (n, d) in sorted(hashes.items())))


def setup_files(cfg, setup, site_url, github, fpr):
    """The files that tell clients where and how to fetch, from this checkout's templates: <slug>.repo, <slug>.sources,
    _headers and _redirects. sign-index makes them again and signs nothing unless the site's are these, as nothing
    signs them for the client: a .repo with gpgcheck=0, or a redirect elsewhere, would undo the signatures."""
    files = {'_redirects': '# apt: each package\'s Filename is pool/<repo>/<tag>/<asset>, a 302 to that release asset.\n'
             + ''.join(f'/deb/pool/{p["repo"].split("/")[1]}/:tag/:file {github}/{cfg["owner"]}/'
                       f'{p["repo"].split("/")[1]}/releases/download/:tag/:file 302\n' for p in cfg['products'])}
    pretty = ' '.join(fpr[i:i + 4] for i in range(0, 40, 4))
    values = {'SITE_URL': site_url, 'FINGERPRINT': pretty, 'NAME': cfg['name'], 'SLUG': cfg['slug']}
    for template, name in (('repo.in', cfg['slug'] + '.repo'), ('sources.in', cfg['slug'] + '.sources'),
                           ('_headers.in', '_headers')):
        with open(os.path.join(setup, template)) as f:
            files[name] = fill(f.read(), values)
    return files


def front_page(cfg, setup, site_url, fpr, listing):
    """index.html, the install instructions people copy. sign-index makes it again from packages.json's listing."""
    pretty = ' '.join(fpr[i:i + 4] for i in range(0, 40, 4))
    values = {'SITE_URL': site_url, 'FINGERPRINT': pretty, 'NAME': cfg['name'], 'SLUG': cfg['slug']}
    rows = ''.join(f'<tr><td><code>{html.escape(x["package"])}</code></td><td>{html.escape(x["version"])}</td></tr>\n'
                   for x in listing) or '<tr><td colspan="2">None yet.</td></tr>\n'
    with open(os.path.join(setup, 'index.html.in')) as f:
        names = [p['package'] for p in cfg['products']]
        others = (f'<p>For the others, install {", ".join(f"<code>{html.escape(n)}</code>" for n in names[1:])} '
                  'instead, or as well.</p>') if len(names) > 1 else ''
        return fill(f.read(), {**values, 'NAME': html.escape(cfg['name']), 'SITE_URL_HTML': html.escape(site_url),
                               'PACKAGES': rows, 'EXAMPLE': html.escape(names[0] if names else 'PACKAGE'),
                               'OTHERS': others, 'KEEP': str(cfg['keep'])})


def index_step(cfg, plan, signed, source, work, cache, site, github, site_url, setup, public_key, fpr):
    by_key = {}
    for s in signed:
        if not isinstance(s, dict):
            die('the signed list is not a sign-rpms step\'s output')
        by_key[(s.get('package'), s.get('tag'))] = s
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    rpms, debs, listing, expected = [], [], [], {}
    for p, r, assets in planned(cfg, plan, source):
        tag = r['tag']
        s = r.get('signed') or by_key.get((p['package'], tag))
        rtag, name = f'{p["package"]}-{tag}', r['rpm_file']
        if not (isinstance(s, dict) and s.get('rtag') == rtag and s.get('name') == name
                and isinstance(s.get('sha256'), str)):
            die(f'{p["package"]} {tag} has no signed rpm {rtag}/{name}')
        asset = source.signed_asset(repo, rtag, name)
        if not asset or asset.get('digest') != 'sha256:' + s['sha256']:
            die(f'{repo} {rtag} {name} is not the signed rpm the signing step made')
        try:
            path = download(source, asset, cache, f'{repo} {rtag} {name}')
            deb = download(source, assets[p['deb_asset']], cache, f'{p["repo"]} {tag} {p["deb_asset"]}')
        except Check as e:
            die(str(e))
        rpms.append((rtag, name, path))
        repo_name = p['repo'].split('/')[1]
        debs.append((repo_name, tag, p['deb_asset'], deb))
        expected[f'pool/{repo_name}/{tag}/{p["deb_asset"]}'] = (p['package'], tag[1:], r['deb_sha256'])
        listing.append({'package': p['package'], 'version': tag[1:], 'repo': p['repo'],
                        'deb': f'{github}/{p["repo"]}/releases/download/{tag}/{p["deb_asset"]}',
                        'deb_sha256': r['deb_sha256'],
                        'rpm': f'{github}/{repo}/releases/download/{rtag}/{name}', 'rpm_sha256': s['sha256']})
    check_packages(plan['packages'], expected)
    # Every field of every stanza, not just those above (Depends, Conflicts, Provides...): the .deb files GitHub vouches
    # for must give the plan's Packages. (Order aside: apt-ftparchive lists the pool as the file system does.)
    if sorted(split_stanzas(apt_packages(debs, work))) != sorted(split_stanzas(plan['packages'])):
        die('the plan\'s Packages is not what the release .deb files give')

    build_dnf(cfg, rpms, site, work, github)
    build_apt(cfg, plan['packages'], site)
    for name, text in setup_files(cfg, setup, site_url, github, fpr).items():
        with open(os.path.join(site, name), 'w') as f:
            f.write(text)
    with open(os.path.join(site, 'index.html'), 'w') as f:
        f.write(front_page(cfg, setup, site_url, fpr, listing))
    shutil.copyfile(public_key, os.path.join(site, cfg['slug'] + '.asc'))
    with open(os.path.join(site, 'packages.json'), 'w') as f:
        json.dump({'fingerprint': fpr, 'packages': listing}, f, indent=1)
    note(f'Built {site}: ' + (', '.join(f'{x["package"]} {x["version"]}' for x in listing) or 'no packages yet'))


def release_hashes(release_text):
    """Release's SHA256 list: {path: (size, sha256)}."""
    hashes, inside = {}, False
    for line in release_text.split('\n'):
        if line.startswith('SHA256:'):
            inside = True
            continue
        if inside and line.startswith(' '):
            digest, size, path = line.split()
            if path in hashes:
                die(f'Release lists {path} twice: not signing')
            hashes[path] = (int(size), digest)
        else:
            inside = False
    return hashes


# Every file the index step writes below the top level, by name: Cloudflare Pages serves whatever else the site holds
# (a phishing page, a 404.html, a _worker.js folder), so sign-index refuses anything that isn't one of these.
INDEX_DIRS = {'rpm', 'rpm/repodata', 'deb', 'deb/dists', 'deb/dists/stable', 'deb/dists/stable/main',
              'deb/dists/stable/main/binary-amd64'}
INDEX_FILE = re.compile(r'rpm/repodata/(repomd\.xml|[0-9a-f]{64}-(primary|filelists|other)\.xml\.gz)'
                        r'|deb/dists/stable/(Release|main/binary-amd64/Packages(\.gz|\.xz)?)')
REPOMD_NS = ('{http://linux.duke.edu/metadata/repo}', '{http://linux.duke.edu/metadata/rpm}')
PRIMARY_NS = ('http://linux.duke.edu/metadata/common', 'http://linux.duke.edu/metadata/rpm')


def unexpected_entries(site, expected_files):
    """Every path in the site that the index step doesn't write, symbolic links included: [relative path]."""
    extra = []
    for d, dirs, files in os.walk(site):
        for n in dirs + files:
            rel = os.path.relpath(os.path.join(d, n), site).replace(os.sep, '/')
            if os.path.islink(os.path.join(d, n)):
                extra.append(rel)
            elif n in dirs:
                if rel not in INDEX_DIRS:
                    extra.append(rel)
            elif rel not in expected_files and not INDEX_FILE.fullmatch(rel):
                extra.append(rel)
    return sorted(extra)


# repomd.xml's elements, each under the one createrepo_c writes it in. dnf's librepo reads element names as written (no
# namespace processing), and a repeated one as its last.
REPOMD_TREE = {'repomd': {'revision', 'data'},
               'data': {'checksum', 'open-checksum', 'location', 'timestamp', 'size', 'open-size'}}


def check_repomd(path):
    """repomd.xml is served as XML, which a browser renders: only repomd elements, and no doctype, stylesheet or
    other markup that could make it a page (XHTML elements in it would run as one). Read as librepo reads it: element
    names as written, so only createrepo_c's, each where it writes it and once in its <data>, and no namespace declared
    below the root, so ElementTree, which processes namespaces and takes a repeated element's first, reads the same."""
    with open(path, 'rb') as f:
        data = f.read()
    head, sep, body = data.partition(b'?>')
    if not (data.startswith(b'<?xml ') and sep) or re.search(rb'<[!?]', body):
        die(f'{path} is not createrepo_c\'s repomd.xml: not signing')
    parser, stack = expat.ParserCreate(), []

    def start(name, attrs):
        if stack:
            ok = (name in REPOMD_TREE.get(stack[-1][0], ()) and name not in stack[-1][1]
                  and not any(k == 'xmlns' or k.startswith('xmlns:') for k in attrs))
            if stack[-1][0] == 'data':
                stack[-1][1].add(name)
        else:
            ok = (name == 'repomd' and attrs.get('xmlns') == REPOMD_NS[0][1:-1]
                  and attrs.get('xmlns:rpm', REPOMD_NS[1][1:-1]) == REPOMD_NS[1][1:-1])
        if not ok:
            die(f'{path} holds elements that aren\'t repomd\'s, or one twice: not signing')
        stack.append((name, set()))

    parser.StartElementHandler, parser.EndElementHandler = start, lambda name: stack.pop()
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        die(f'{path} is not XML: {e}')


def assemble(site, out, expected_files, hashes, fields):
    """The site to sign and deploy, built afresh in `out` from what sign-index has checked, never the index step's
    folder as it is: the files it made itself (expected_files, packages.json among them), repomd.xml and the metadata
    files it lists by sha256, and a Release of its own (release_text: `fields`) listing the files the index step's
    Release lists by sha256, which it copies. Nothing else the index step wrote can reach the site."""
    def put(rel, data):
        dest = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, 'wb') as f:
            f.write(data)

    def read(rel):
        with open(os.path.join(site, rel), 'rb') as f:
            return f.read()

    for name, data in expected_files.items():
        put(name, data)
    repomd = read('rpm/repodata/repomd.xml')
    root = ET.fromstring(repomd)
    ns = REPOMD_NS[0]
    for data in root.findall(ns + 'data'):
        loc, cks = data.find(ns + 'location'), data.find(ns + 'checksum')
        href = loc.get('href') if loc is not None else None
        if (cks is None or cks.get('type') != 'sha256'
                or not (isinstance(href, str) and INDEX_FILE.fullmatch('rpm/' + href) and href != 'repodata/repomd.xml')):
            die(f'repomd.xml lists {href!r}, which is not a metadata file this repository writes')
        body = read('rpm/' + href)
        if hashlib.sha256(body).hexdigest() != (cks.text or '').strip():
            die(f'repomd.xml\'s sha256 for {href} is not the file\'s')
        put('rpm/' + href, body)
    put('rpm/repodata/repomd.xml', repomd)
    put('deb/dists/stable/Release', release_text(fields, hashes).encode())
    for path in hashes:
        put('deb/dists/stable/' + path, read('deb/dists/stable/' + path))


def sign_index_step(site, out, fpr, expected_files, fields):
    """Checks the index step's site and signs a copy of it in `out` (assemble). expected_files: {name: bytes} the site
    must hold exactly, made from this checkout (expected_site_files). The site may hold nothing else but the index
    files (INDEX_FILE): a site that does is refused outright rather than quietly trimmed."""
    repomd = os.path.join(site, 'rpm', 'repodata', 'repomd.xml')
    dist = os.path.join(site, 'deb', 'dists', 'stable')
    for f in ('InRelease', 'Release.gpg'):
        if os.path.lexists(os.path.join(dist, f)):
            die(f'{dist}/{f} already exists: the site is signed already')
    if os.path.lexists(repomd + '.asc'):
        die(f'{repomd}.asc already exists: the site is signed already')
    extra = unexpected_entries(site, expected_files)
    if extra:
        die(f'the site holds {extra}, which the index step doesn\'t write: not signing')
    for name, want in expected_files.items():
        path = os.path.join(site, name)
        if not os.path.isfile(path) or os.path.islink(path):
            die(f'{name} is missing from the site')
        with open(path, 'rb') as f:
            if f.read() != want:
                die(f'{name} is not what this repository\'s templates give: not signing')
    release = os.path.join(dist, 'Release')
    for f in (repomd, release):
        if not os.path.isfile(f) or os.path.islink(f):
            die(f'{f} is missing: not an index step\'s site')
    check_repomd(repomd)
    with open(release) as f:
        hashes = release_hashes(f.read())
    files = sorted(os.path.relpath(os.path.join(d, n), dist) for d, _, ns in os.walk(dist) for n in ns
                   if os.path.join(d, n) != release)
    if sorted(hashes) != files:
        die(f'Release lists {sorted(hashes)}, but the site has {files}')
    for path, (size, digest) in hashes.items():
        full = os.path.join(dist, path)
        if os.path.islink(full) or os.path.getsize(full) != size or sha256(full) != digest:
            die(f'Release\'s hash for {path} is not the file\'s')
    empty_dir(out)
    assemble(site, out, expected_files, hashes, fields)
    repomd = os.path.join(out, 'rpm', 'repodata', 'repomd.xml')
    dist = os.path.join(out, 'deb', 'dists', 'stable')
    release = os.path.join(dist, 'Release')
    gpg(fpr, '--armor', '--detach-sign', '--output', repomd + '.asc', repomd)
    gpg(fpr, '--clearsign', '--output', os.path.join(dist, 'InRelease'), release)
    gpg(fpr, '--armor', '--detach-sign', '--output', os.path.join(dist, 'Release.gpg'), release)
    note(f'Signed {repomd} and {release}')


def fill(template, values):
    for k, v in values.items():
        template = template.replace('@' + k + '@', v)
    left = re.findall(r'@[A-Z_]+@', template)
    if left:
        die(f'unfilled placeholders: {left}')
    return template


# --- the command line ----------------------------------------------------------------------------------------------

def parse_require(value, cfg, config_path):
    if not value:
        return None
    m = re.fullmatch(r'([a-z0-9-]+)=([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@(v\d+\.\d+\.\d+)', value)
    if not m or not TAG.match(m.group(3)):
        die(f'--require {value!r}: expected package=owner/repo@vX.Y.Z')
    require = {'package': m.group(1), 'repo': m.group(2), 'tag': m.group(3)}
    if not any(p['package'] == require['package'] and p['repo'] == require['repo'] for p in cfg['products']):
        die(f'{require["package"]} from {require["repo"]} is not in {config_path}')
    return require


def checked_key(public_key, fpr, secret):
    fpr = fpr.upper()
    if not FPR.match(fpr):
        die('--key-fpr must be a 40-hex-digit fingerprint')
    if not os.path.isfile(public_key):
        die(f'{public_key} is missing: the maintainer makes the key with scripts/new-signing-key.sh')
    if key_fingerprints(public_key) != [fpr]:
        die(f'{public_key} is not exactly the public key {fpr}')
    if secret and fpr not in subprocess.run(['gpg', '--batch', '--with-colons', '--list-secret-keys', fpr],
                                            capture_output=True, text=True).stdout:
        die(f'GNUPGHOME has no secret key {fpr}')
    return fpr


def read_json(path):
    with open(path) as f:
        return json.load(f)


def write_json(path, data):
    with open(path, 'w') as f:
        json.dump(data, f, indent=1)


def empty_dir(path):
    if os.path.exists(path) and os.listdir(path):
        die(f'{path} must be empty')
    os.makedirs(path, exist_ok=True)


def main():
    steps = ('check', 'sign-rpms', 'index', 'sign-index', 'all')
    argv = sys.argv[1:]
    step = argv.pop(0) if argv and argv[0] in steps else 'all'
    ap = argparse.ArgumentParser(prog=f'publish.py {step}')
    ap.add_argument('--config', required=True)
    ap.add_argument('--work', required=step != 'sign-index')
    ap.add_argument('--source', default='github')
    ap.add_argument('--github', default='https://github.com')
    if step in ('check', 'all'):
        ap.add_argument('--require', default='')
    ap.add_argument('--public-key', required=True)
    if step in ('sign-rpms', 'index', 'sign-index', 'all'):
        ap.add_argument('--key-fpr', required=True)
    if step in ('check', 'sign-rpms', 'index'):
        ap.add_argument('--plan', required=True, help='the plan file (check writes it; the others read it)')
    if step in ('sign-rpms', 'index'):
        ap.add_argument('--signed', required=True, help='the signed list (sign-rpms writes it; index reads it)')
    if step in ('index', 'all'):
        ap.add_argument('--out', required=True, help='the site folder the step writes')
    if step == 'sign-index':
        ap.add_argument('--site', required=True, help='the index step\'s site, checked and never changed')
        ap.add_argument('--out', required=True, help='an empty folder: the signed site, built from what was checked')
    if step in ('index', 'sign-index', 'all'):
        ap.add_argument('--site-url', default='')
        ap.add_argument('--setup', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup'))
    a = ap.parse_args(argv)

    cfg = load_config(a.config)
    if step == 'sign-index':
        fpr = checked_key(a.public_key, a.key_fpr, True)
        site_url = a.site_url or cfg['url']
        if not URL.match(site_url) or not URL.match(a.github):
            die(f'{site_url} and {a.github}: must be https://host[:port], no path')
        if a.source != 'github' and not a.source.startswith('local:'):
            die('--source must be github or local:DIR')
        source = LocalSource(a.source[6:]) if a.source.startswith('local:') else GitHubSource()
        files = expected_site_files(cfg, a.setup, site_url, a.github, fpr, a.public_key, a.site)
        check_served(cfg, a.site, source, a.github, json.loads(files['packages.json'])['packages'])
        sign_index_step(a.site, a.out, fpr, files, release_fields(cfg))
        return
    if not URL.match(a.github):
        die(f'{a.github}: must be https://host[:port], no path')
    if a.source != 'github' and not a.source.startswith('local:'):
        die('--source must be github or local:DIR')
    source = LocalSource(a.source[6:]) if a.source.startswith('local:') else GitHubSource()
    os.makedirs(a.work, exist_ok=True)
    work = tempfile.mkdtemp(dir=a.work, prefix=f'{step}-')
    cache = os.path.join(a.work, 'cache')
    os.makedirs(cache, exist_ok=True)
    fpr = checked_key(a.public_key, a.key_fpr, step in ('sign-rpms', 'all')) if step != 'check' else None
    site_url = getattr(a, 'site_url', '') or cfg['url']
    if not URL.match(site_url):
        die(f'{site_url}: must be https://host[:port], no path')

    if step == 'check':
        write_json(a.plan, check_step(cfg, source, parse_require(a.require, cfg, a.config), work, cache, a.public_key))
    elif step == 'sign-rpms':
        write_json(a.signed, sign_rpms_step(cfg, read_json(a.plan), source, work, cache, a.public_key, fpr))
    elif step == 'index':
        empty_dir(a.out)
        index_step(cfg, read_json(a.plan), read_json(a.signed), source, work, cache, a.out, a.github, site_url,
                   a.setup, a.public_key, fpr)
    else:
        empty_dir(a.out)
        plan = check_step(cfg, source, parse_require(a.require, cfg, a.config), work, cache, a.public_key)
        plan = json.loads(json.dumps(plan))
        signed = sign_rpms_step(cfg, plan, source, work, cache, a.public_key, fpr)
        unsigned = tempfile.mkdtemp(dir=work, prefix='unsigned-site-')
        index_step(cfg, plan, signed, source, work, cache, unsigned, a.github, site_url, a.setup, a.public_key, fpr)
        files = expected_site_files(cfg, a.setup, site_url, a.github, fpr, a.public_key, unsigned)
        check_served(cfg, unsigned, source, a.github, json.loads(files['packages.json'])['packages'])
        sign_index_step(unsigned, a.out, fpr, files, release_fields(cfg))


LISTING_KEYS = ('package', 'version', 'repo', 'deb', 'deb_sha256', 'rpm', 'rpm_sha256')


def check_served(cfg, site, source, github, listing):
    """What the key is about to vouch for, checked against GitHub by the keyed job itself rather than taken from the
    unprivileged steps: every listed package is a full, not excluded release of a listed product (at most `keep` each),
    its .deb and signed .rpm are the assets GitHub holds by digest, and the apt and dnf indexes name exactly those
    packages and digests. listing: packages.json's entries, already shaped by listing_entry_ok."""
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    by_package, expected_debs, expected_rpms, releases = {}, {}, {}, {}
    for x in listing:
        p = next(p for p in cfg['products'] if p['package'] == x['package'])
        tag = 'v' + x['version']
        by_package.setdefault(p['package'], set()).add(tag)
        if p['repo'] not in releases:
            releases[p['repo']] = {r['tag']: r for r in source.releases(p['repo'])}
        r = releases[p['repo']].get(tag)
        deb = r and r['assets'].get(p['deb_asset'])
        if not (r and r['full'] and tag not in p['exclude'] and deb and deb.get('uploaded')
                and deb.get('digest') == 'sha256:' + x['deb_sha256']):
            die(f'{p["repo"]} {tag}: not a full release whose {p["deb_asset"]} is the listed one')
        rtag, name = f'{p["package"]}-{tag}', x['rpm'].rsplit('/', 1)[1]
        rpm = source.signed_asset(repo, rtag, name)
        if not (rpm and rpm.get('digest') == 'sha256:' + x['rpm_sha256']):
            die(f'{repo} {rtag} {name} is not the listed signed rpm')
        repo_name = p['repo'].split('/')[1]
        expected_debs[f'pool/{repo_name}/{tag}/{p["deb_asset"]}'] = (p['package'], x['version'], x['deb_sha256'])
        expected_rpms[x['rpm_sha256']] = (p['package'], x['version'],
                                          f'{cfg["packages_repo"]}/releases/download/{rtag}/{name}')
    for package, tags in by_package.items():
        if len(tags) > cfg['keep']:
            die(f'{package}: {len(tags)} versions listed, more than keep = {cfg["keep"]}')
    if len(expected_debs) != len(listing) or len(expected_rpms) != len(listing):
        die('packages.json lists a package twice')
    # apt fetches Packages.xz (or .gz) when Release lists it, so each must be Packages itself, not other stanzas.
    binary = os.path.join(site, 'deb', 'dists', 'stable', 'main', 'binary-amd64')
    with open(os.path.join(binary, 'Packages'), 'rb') as f:
        packages = f.read()
    for ext, opener in (('.gz', gzip.open), ('.xz', lzma.open)):
        if os.path.lexists(os.path.join(binary, 'Packages' + ext)):
            if decompressed(opener, os.path.join(binary, 'Packages' + ext), 'Packages' + ext) != packages:
                die(f'Packages{ext} is not Packages: not signing')
    check_packages(packages.decode(), expected_debs)
    check_primary(site, expected_rpms, f'{github}/{cfg["owner"]}/')


INDEX_MAX = 64 << 20  # the most a compressed index file may expand to: more is a bomb, not three releases a product


def decompressed(opener, path, label):
    """A compressed index file's bytes, read at most INDEX_MAX of them: a bomb fails the run, not the job's memory."""
    try:
        with opener(path) as f:
            data = f.read(INDEX_MAX + 1)
    except (OSError, EOFError, zlib.error, lzma.LZMAError) as e:
        die(f'{label} does not decompress: {e}')
    if len(data) > INDEX_MAX:
        die(f'{label} expands to more than {INDEX_MAX} bytes: not signing')
    return data


PRIMARY_FIELDS = ('name', 'arch', 'version', 'checksum', 'location')


def primary_packages(data):
    """primary.xml's packages as dnf's libsolv reads them, element names as written (no namespace processing):
    [{field: [(attributes, text)]}] for each <package> child of <metadata>, each field a direct child of that package
    and nowhere else in it, with no element inside.
    Only the root may declare a namespace, and only createrepo_c's, so a name means the same to an XML reader that
    does process them; a doctype (entities) or any other child of <metadata> is refused."""
    parser = expat.ParserCreate()
    packages, stack = [], []

    def start(name, attrs):
        if stack and any(k == 'xmlns' or k.startswith('xmlns:') for k in attrs):
            die('primary.xml declares a namespace below its root: not signing')
        if not stack and not (name == 'metadata' and attrs.get('xmlns') == PRIMARY_NS[0]
                              and attrs.get('xmlns:rpm', PRIMARY_NS[1]) == PRIMARY_NS[1]):
            die('primary.xml\'s root is not createrepo_c\'s <metadata>: not signing')
        if len(stack) == 1:
            # libsolv takes a package with a pkgid as more about an earlier package, not a package of its own.
            if name != 'package' or set(attrs) - {'type'}:
                die(f'primary.xml holds a <{name[:40]}> beside its packages: not signing')
            packages.append({})
        elif len(stack) == 2 and name in PRIMARY_FIELDS:
            packages[-1].setdefault(name, []).append((attrs, []))
        elif len(stack) > 2 and (name in PRIMARY_FIELDS or stack[2] in PRIMARY_FIELDS):
            # libsolv reads a field inside <format> too, and drops a field's text at an element inside it.
            die(f'primary.xml has a <{name[:40]}> inside a package\'s <{stack[2][:40]}>: not signing')
        stack.append(name)

    def text(t):
        if len(stack) == 3 and stack[2] in PRIMARY_FIELDS:
            packages[-1][stack[2]][-1][1].append(t)

    def doctype(*_):
        die('primary.xml has a doctype: not signing')

    parser.StartElementHandler, parser.EndElementHandler = start, lambda name: stack.pop()
    parser.CharacterDataHandler, parser.StartDoctypeDeclHandler = text, doctype
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        die(f'primary.xml is not XML: {e}')
    return [{k: [(a, ''.join(t)) for a, t in v] for k, v in pkg.items()} for pkg in packages]


def check_primary(site, expected, base):
    """The dnf index names exactly the expected rpms: expected {sha256: (package, version, href)}, each served from
    base. repomd.xml lists createrepo_c's three metadata files and nothing dnf might take instead (a primary_zck, say),
    and filelists and other say nothing more about them than their files and changes (check_extension)."""
    ns = REPOMD_NS[0]
    path = os.path.join(site, 'rpm', 'repodata', 'repomd.xml')
    check_repomd(path)
    hrefs = {}
    for d in ET.parse(path).getroot().findall(ns + 'data'):
        loc = d.find(ns + 'location')
        href, kind = loc.get('href') if loc is not None else None, d.get('type')
        # Only href: dnf's librepo fetches a file from a location's xml:base, which this site's checks never read.
        if (kind not in ('primary', 'filelists', 'other') or kind in hrefs or loc is None or set(loc.attrib) != {'href'}
                or not re.fullmatch(rf'repodata/[0-9a-f]{{64}}-{kind}\.xml\.gz', href or '')):
            die(f'repomd.xml lists {kind!r} at {href!r}: not createrepo_c\'s primary, filelists and other')
        hrefs[kind] = href
    if len(hrefs) != 3:
        die('repomd.xml does not list primary, filelists and other')
    primary = decompressed(gzip.open, os.path.join(site, 'rpm', hrefs['primary']), 'the primary metadata')
    seen = set()
    for pkg in primary_packages(primary):
        if any(len(pkg.get(k, [])) != 1 for k in PRIMARY_FIELDS):
            die('the dnf index lists a package without exactly one name, arch, version, checksum and location')
        (_, name), (_, arch), (ver, _), (cks, digest), (loc, _) = (pkg[k][0] for k in PRIMARY_FIELDS)
        want = expected.get(digest) if cks.get('type') == 'sha256' else None
        # The whole version dnf compares, epoch and release too (epoch="9" would rank it above every later release), and
        # the architecture: the signed rpm's file name is <name>-<version>-<release>.<arch>.rpm.
        nevra = f'{want[0]}-{ver.get("ver")}-{ver.get("rel")}.{arch}.rpm' if want else None
        if (not want or digest in seen or name != want[0] or ver.get('ver') != want[1] or ver.get('epoch') != '0'
                or want[2].rsplit('/', 1)[1] != nevra or loc.get('href') != want[2]
                or loc.get('xml:base') != base):
            die(f'the dnf index lists a package that is not a listed signed rpm: {name[:80]!r}')
        seen.add(digest)
    if seen != set(expected):
        die('the dnf index leaves out a listed signed rpm')
    for kind, (root, children) in EXTENSIONS.items():
        check_extension(decompressed(gzip.open, os.path.join(site, 'rpm', hrefs[kind]), f'the {kind} metadata'),
                        kind, root, children, seen)


# filelists and other: dnf reads each with libsolv's primary parser, as more about the packages primary lists. A
# <package> without a pkgid there is a package of its own, and a name, arch, checksum or location in one replaces the
# primary's, so each may hold only what createrepo_c writes: {kind: (root, the package's elements)}.
EXTENSIONS = {'filelists': ('filelists', {'version', 'file'}), 'other': ('otherdata', {'version', 'changelog'})}


def check_extension(data, kind, root, children, digests):
    """filelists.xml or other.xml read as libsolv reads it: element names as written, the root createrepo_c writes,
    each <package> naming a listed rpm by pkgid, and holding only `children`, with no element inside one."""
    parser, stack = expat.ParserCreate(), []

    def start(name, attrs):
        if stack and any(k == 'xmlns' or k.startswith('xmlns:') for k in attrs):
            ok = False
        elif not stack:
            ok = name == root and attrs.get('xmlns') == f'http://linux.duke.edu/metadata/{kind}'
        elif len(stack) == 1:
            ok = name == 'package' and attrs.get('pkgid') in digests and not set(attrs) - {'pkgid', 'name', 'arch'}
        else:
            ok = len(stack) == 2 and name in children
        if not ok:
            die(f'the {kind} metadata holds a <{name[:40]}> that isn\'t createrepo_c\'s: not signing')
        stack.append(name)

    def doctype(*_):
        die(f'the {kind} metadata has a doctype: not signing')

    parser.StartElementHandler, parser.EndElementHandler = start, lambda name: stack.pop()
    parser.StartDoctypeDeclHandler = doctype
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        die(f'the {kind} metadata is not XML: {e}')


def listing_entry_ok(cfg, github, x):
    """One packages.json entry as index_step writes it: a listed product, a vX.Y.Z version, its release's .deb URL and
    a signed .rpm URL on this repository's release <package>-v<version>, and sha256 digests."""
    if not (isinstance(x, dict) and tuple(x) == LISTING_KEYS and all(isinstance(v, str) for v in x.values())):
        return False
    p = next((p for p in cfg['products'] if p['package'] == x['package']), None)
    tag = 'v' + x['version']
    rpm_base = f'{github}/{cfg["owner"]}/{cfg["packages_repo"]}/releases/download/{x["package"]}-{tag}/'
    return bool(p and TAG.fullmatch(tag) and x['repo'] == p['repo']
                and x['deb'] == f'{github}/{p["repo"]}/releases/download/{tag}/{p["deb_asset"]}'
                and x['rpm'].startswith(rpm_base) and NAME.fullmatch(x['rpm'][len(rpm_base):])
                and all(re.fullmatch(r'[0-9a-f]{64}', x[k]) for k in ('deb_sha256', 'rpm_sha256')))


def expected_site_files(cfg, setup, site_url, github, fpr, public_key, site):
    """The top-level files the site must hold byte for byte: the setup files, the key, packages.json written again from
    the site's own (each entry as index_step writes it, the key's fingerprint, nothing else), and the front page made
    from that listing (whose package and version it shows only escaped). Written again, so the served packages.json is
    the listing sign-index read, not other bytes (a duplicate key, say) that another reader takes differently."""
    files = {n: t.encode() for n, t in setup_files(cfg, setup, site_url, github, fpr).items()}
    with open(public_key, 'rb') as f:
        files[cfg['slug'] + '.asc'] = f.read()
    try:
        doc = read_json(os.path.join(site, 'packages.json'))
    except (OSError, ValueError) as e:
        die(f'{site}/packages.json is not an index step\'s listing: {e}')
    if not (isinstance(doc, dict) and tuple(doc) == ('fingerprint', 'packages') and doc['fingerprint'] == fpr
            and isinstance(doc['packages'], list) and all(listing_entry_ok(cfg, github, x) for x in doc['packages'])):
        die(f'{site}/packages.json is not an index step\'s listing')
    files['packages.json'] = json.dumps(doc, indent=1).encode()
    files['index.html'] = front_page(cfg, setup, site_url, fpr, doc['packages']).encode()
    return files


if __name__ == '__main__':
    main()
