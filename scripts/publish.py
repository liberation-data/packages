#!/usr/bin/env python3
"""Builds the static site of a package repository (products.toml's [site], e.g. packages.liberation-data.com): the
signed dnf and apt indexes, the public key and the setup files. The packages themselves stay on GitHub Releases.

Every run rebuilds everything from the allowlist (products.toml): for each product, its newest `keep` full releases
(vX.Y.Z of its tags, not drafts or pre-releases, not excluded, its gate's commit statuses all success) whose .deb and
.rpm pass the checks below, and whose dependencies on this repository's packages are met by the releases published
with them (unmet_dependencies). So a run that a newer
one cancelled loses no packages (only its failure on a release it was asked to publish), and the indexes never depend
on what an earlier run did.

For each release:
- Downloads its .deb and .rpm (named in products.toml), checks each against the digest GitHub's API gives for it,
  checks the package's own name, version (the tag's) and architecture, and the installed-by-package marker:
  /usr/share/<package>/installed-by-package with manager=apt (deb) or manager=dnf (rpm), package=<package> and a
  prefix= that the package installs under; that the .rpm obsoletes no other package but its former names; and its
  record (below) against sign-index's policy. A release that fails a check is skipped with a warning, unless it is
  the one --require names, which fails the run.
- rpm: signs a copy once and attaches it to this repository's release <package>-v<version>. A later run finds it
  there, checks it is signed by the key and is the same package (header and payload digests), and uses it as it is:
  it is never signed again (a new signature would change its bytes).
- deb: used as it is, from the product's own release. apt checks it against the signed index.

The site, every file of it written by sign-index from checked records (records.json, below), never by a package tool:
  rpm/repodata/...            primary, filelists and other (no files, no changelogs), repomd.xml: each package's
                              location is its signed copy on this repository's release, xml:base <github>/<owner>/;
                              repomd.xml.asc signs repomd.xml
  deb/dists/stable/...        Packages (.gz, .xz) and Release; InRelease (clearsigned) and Release.gpg sign Release
  _redirects                  /deb/pool/<repo>/:tag/:file -> 302 <github>/<owner>/<repo>/releases/download/:tag/:file
                              (Cloudflare Pages), one line per product: the apt Filename: is pool/<repo>/<tag>/<asset>
  _headers, index.html, <slug>.asc, <slug>.repo, <slug>.sources, packages.json   (slug: products.toml [site])

usage: publish.py check      --config products.toml --work DIR --public-key keys/<slug>.asc --plan PLAN
                             [--require PACKAGE=OWNER/REPO@vX.Y.Z]
       publish.py sign-rpms  --config products.toml --work DIR --public-key KEY --key-fpr FPR --plan PLAN --signed SIGNED
       publish.py index      --config products.toml --work DIR --plan PLAN --signed SIGNED --records RECORDS
       publish.py sign-index --config products.toml --public-key KEY --key-fpr FPR --records RECORDS --out SITE
                             [--site-url URL (default: [site] url)]
       publish.py [all]      the four in turn, for the tests: --config --work --public-key --key-fpr --out [--require]
                             [--site-url]
       Every step takes [--github https://github.com] and [--source github | --source local:DIR].
The keyed steps (sign-rpms, sign-index; all) need GNUPGHOME to hold the secret key FPR. Tools: gh (github source),
curl; check: dpkg-deb, rpm, rpm2cpio, cpio, rpmkeys; sign-rpms: rpm, rpmsign, rpmkeys, gpg; index: dpkg-deb, rpm;
sign-index: gpg.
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
from collections.abc import Mapping

TAG = re.compile(r'^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')
# A package name: lower case letters, digits and hyphens, and a line's name ends -<major>.<minor> (fornax4j-0.4), the
# one place a dot may be. A former name and the site's slug never have one, so neither can be a line's name.
PLAIN_NAME = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')
PACKAGE = re.compile(r'^(?=[a-z0-9.-]{1,63}$)[a-z0-9][a-z0-9-]*(?:-(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))?$')
LINE = re.compile(r'^(?P<base>[a-z0-9][a-z0-9-]*)-(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)$')
TAGS = re.compile(r'^v(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?\.\*$')   # a product's releases: v0.4.* or v1.*
CONTEXT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$')      # a commit status a gate names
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
    if not (isinstance(slug, str) and PLAIN_NAME.match(slug)):
        die(f'{path}: site.slug must be lower case letters, digits and hyphens, such as "liberation-data"')
    if not (isinstance(url, str) and URL.match(url)):
        die(f'{path}: site.url must be https://host, no path')
    products, seen = [], set()
    for p in cfg.get('product', []):
        pkg, repo = p.get('package'), p.get('repo')
        deb, rpm, exclude = p.get('deb_asset'), p.get('rpm_asset'), p.get('exclude', [])
        obsoletes, tags, gate = p.get('obsoletes', []), p.get('tags'), p.get('gate', [])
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
        if not (isinstance(obsoletes, list) and all(isinstance(o, str) and PLAIN_NAME.match(o) and o != pkg
                                                    for o in obsoletes)):
            die(f'{path}: {pkg}: obsoletes must be a list of other package names (the product\'s former names)')
        prefix = tags_prefix(path, pkg, tags)
        if not (isinstance(gate, list) and len(gate) <= 10 and len(set(gate)) == len(gate)
                and all(isinstance(c, str) and CONTEXT.match(c) for c in gate)):
            die(f'{path}: {pkg}: gate must be a list of commit status names, such as "downstream/worlds-voice"')
        if pkg in seen:
            die(f'{path}: {pkg}: each package may be listed once')
        # Two entries of one repo (one per line) must never both claim a release: a tag one's tags match, the other's
        # never do. With tags only vX.* or vX.Y.*, that is exact: neither prefix is the other's.
        for q in products:
            if q['repo'].lower() == repo.lower() and q['tags'][:len(prefix)] == prefix[:len(q['tags'])]:
                die(f'{path}: {pkg}: {repo} is also {q["package"]}\'s, and their tags could match the same release: '
                    f'give each its own line (tags = "vX.Y.*")')
        seen.add(pkg)
        products.append({'package': pkg, 'repo': repo, 'deb_asset': deb, 'rpm_asset': rpm, 'exclude': set(exclude),
                         'obsoletes': frozenset(obsoletes), 'tags': prefix, 'gate': tuple(gate)})
    names = {q['package'] for q in products}
    bases = {LINE.match(q['package'])['base'] for q in products if LINE.match(q['package'])}
    for q in products:
        # A product named fornax4j would provide fornax4j-0.4, its line, as the line's own package fornax4j-0.4 does:
        # which one a dependency gets would be the client's choice.
        if q['package'] in bases:
            die(f'{path}: {q["package"]}: a line of it ({q["package"]}-X.Y) is a product too; name each line instead')
        if q['obsoletes'] & (names | bases):
            die(f'{path}: {q["package"]}: obsoletes names {sorted(q["obsoletes"] & (names | bases))}, a product of this '
                f'repository')
        # Two products obsoleting one name would each replace it: which one dnf installs is libsolv's choice, not ours.
        if any(q['obsoletes'] & o['obsoletes'] for o in products if o is not q):
            die(f'{path}: {q["package"]}: a former name in obsoletes is another product\'s too')
    return {'owner': owner, 'packages_repo': packages_repo, 'keep': keep, 'products': products,
            'name': name, 'slug': slug, 'url': url}


def tags_prefix(path, pkg, tags):
    """A product's tags (v0.4.* or v1.*; none: every release) as the version prefix they match: (0, 4), (1,) or ().
    A line's package (fornax4j-0.4) must have its own line's tags, so it never takes another line's release."""
    line = LINE.match(pkg)
    if tags is None and not line:
        return ()
    m = TAGS.match(tags) if isinstance(tags, str) else None
    if not m:
        die(f'{path}: {pkg}: tags must be "vX.*" or "vX.Y.*"' + (' (a line\'s package needs its line\'s)' if line else ''))
    prefix = tuple(int(x) for x in m.groups() if x is not None)
    if line and prefix != (int(line['major']), int(line['minor'])):
        die(f'{path}: {pkg}: tags must be "v{line["major"]}.{line["minor"]}.*", its line\'s')
    return prefix


def in_tags(product, tag):
    """Whether vX.Y.Z `tag` is one of the product's releases (its tags)."""
    m = TAG.match(tag)
    return bool(m) and tuple(int(x) for x in m.groups())[:len(product['tags'])] == product['tags']


# --- where releases come from --------------------------------------------------------------------------------------

class GitHubSource:
    """Public releases on GitHub, read with gh (GH_TOKEN) and downloaded with curl. Every list is read to its last page,
    and a release's assets from its own assets list when first asked for, since a release can hold more than 100."""

    def _all(self, path):
        return [x for page in json.loads(out(['gh', 'api', '--paginate', '--slurp', path])) for x in page]

    def _assets(self, repo, release_id):
        return {a['name']: {'url': a['browser_download_url'], 'digest': a.get('digest'), 'size': a.get('size'),
                            'uploaded': a.get('state') == 'uploaded'}
                for a in self._all(f'repos/{repo}/releases/{int(release_id)}/assets?per_page=100')}

    def releases(self, repo):
        return [{'tag': r['tag_name'], 'full': not r['draft'] and not r['prerelease'],
                 'assets': Lazy(lambda r=r: self._assets(repo, r['id']))}
                for r in self._all(f'repos/{repo}/releases?per_page=100')]

    def fetch(self, asset, dest):
        run(['curl', '-fsSL', '--retry', '3', '--proto', '=https', '--proto-redir', '=https', '-o', dest, asset['url']])

    def signed_asset(self, repo, tag, name):
        """The asset `name` on `repo`'s release `tag`, or None when there's no such release or asset."""
        r = subprocess.run(['gh', 'api', f'repos/{repo}/releases/tags/{tag}'], capture_output=True, text=True)
        if r.returncode != 0:
            if '404' in r.stderr or 'Not Found' in r.stderr:
                return None
            die(f'reading {repo} release {tag}: {r.stderr.strip()}')
        asset = self._assets(repo, json.loads(r.stdout)['id']).get(name)
        return asset if asset and asset['uploaded'] else None

    def statuses(self, repo, tag):
        """The commit statuses on the commit `tag` names, the latest of each context: {context: state}; or None when
        there is no such tag. An annotated tag is followed to its commit."""
        r = subprocess.run(['gh', 'api', f'repos/{repo}/git/ref/tags/{tag}'], capture_output=True, text=True)
        if r.returncode != 0:
            if '404' in r.stderr or 'Not Found' in r.stderr:
                return None
            die(f'reading {repo} tag {tag}: {r.stderr.strip()}')
        obj = json.loads(r.stdout)['object']
        for _ in range(5):
            if obj.get('type') != 'tag':
                break
            obj = json.loads(out(['gh', 'api', f'repos/{repo}/git/tags/{obj["sha"]}']))['object']
        sha = obj.get('sha', '')
        if obj.get('type') != 'commit' or not re.fullmatch(r'[0-9a-f]{40}', sha):
            die(f'{repo} tag {tag} does not name a commit')
        # The combined status lists the latest status of each context, newest first.
        pages = json.loads(out(['gh', 'api', '--paginate', '--slurp', f'repos/{repo}/commits/{sha}/status?per_page=100']))
        states = {}
        for page in pages:
            for st in page.get('statuses', []):
                states.setdefault(st['context'], st['state'])
        return states

    def attach(self, repo, tag, path, title, site_url):
        if subprocess.run(['gh', 'release', 'view', tag, '-R', repo], capture_output=True).returncode == 0:
            run(['gh', 'release', 'upload', tag, path, '-R', repo])
        else:
            run(['gh', 'release', 'create', tag, path, '-R', repo, '--title', title, '--latest=false',
                 '--notes', f'The signed .rpm that {site_url} serves for this release. '
                            'Made once by the publish workflow; never replaced.'])


class Lazy(Mapping):
    """A mapping read only when first used: GitHubSource's assets of a release."""

    def __init__(self, load):
        self._load, self._items = load, None

    def _get(self):
        if self._items is None:
            self._items = self._load()
        return self._items

    def __getitem__(self, key):
        return self._get()[key]

    def __iter__(self):
        return iter(self._get())

    def __len__(self):
        return len(self._get())


class LocalSource:
    """A directory standing in for GitHub, for the tests: <root>/<owner>/<repo>/<tag>/<asset>. A tag folder holding a
    file named PRERELEASE is a pre-release, and its STATUSES ({context: state}, JSON) are its commit's statuses."""

    NOT_ASSETS = ('PRERELEASE', 'STATUSES')

    def __init__(self, root):
        self.root = root

    def _asset(self, path):
        return {'url': path, 'digest': 'sha256:' + sha256(path), 'size': os.path.getsize(path), 'uploaded': True}

    def releases(self, repo):
        base = os.path.join(self.root, repo)
        if not os.path.isdir(base):
            return []
        rel = []
        for tag in os.listdir(base):
            d = os.path.join(base, tag)
            rel.append({'tag': tag, 'full': not os.path.exists(os.path.join(d, 'PRERELEASE')),
                        'assets': {n: self._asset(os.path.join(d, n)) for n in os.listdir(d)
                                   if n not in self.NOT_ASSETS}})
        return rel

    def fetch(self, asset, dest):
        shutil.copyfile(asset['url'], dest)

    def signed_asset(self, repo, tag, name):
        p = os.path.join(self.root, repo, tag, name)
        return self._asset(p) if os.path.isfile(p) else None

    def statuses(self, repo, tag):
        d = os.path.join(self.root, repo, tag)
        if not os.path.isdir(d):
            return None
        try:
            with open(os.path.join(d, 'STATUSES')) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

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


def check_gate(product, source, tag, label):
    """The product's gate: every commit status it names is success on the commit of the release's tag, as GitHub
    says now. A product with no gate passes. Check otherwise, naming each status that isn't."""
    if not product['gate']:
        return
    states = source.statuses(product['repo'], tag)
    if states is None:
        raise Check(f'{label}: no tag {tag}, so its gate can\'t be read')
    failed = [f'{c} is {str(states[c])[:20] if c in states else "missing"}' for c in product['gate']
              if states.get(c) != 'success']
    if failed:
        raise Check(f'{label}: its gate has not passed ({", ".join(failed)})')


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
    # deb_record reads the control fields as UTF-8: a control file that isn't is a bad release, found here.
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
    obsoletes = [o for o in rpm_query(path, '[%{OBSOLETENAME}\\n]').splitlines()
                 if o and o != name and o not in product['obsoletes']]
    if obsoletes:
        raise Check(f'{label}: it obsoletes {", ".join(obsoletes)}; a package here may obsolete only itself '
                    f'(and the former names products.toml lists for it)')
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
    """The product's newest `keep` releases that pass the checks: [(tag, deb path, rpm path, rpm info, record)]."""
    full = [r for r in source.releases(product['repo']) if r['full'] and in_tags(product, r['tag'])]
    full.sort(key=lambda r: tuple(int(x) for x in TAG.match(r['tag']).groups()), reverse=True)
    required_tag = require['tag'] if require and require['package'] == product['package'] else None
    if required_tag and required_tag in product['exclude']:
        die(f'{product["package"]} {required_tag} is excluded in products.toml')
    if required_tag and not in_tags(product, required_tag):
        die(f'{product["package"]} {required_tag} is not one of its releases (its tags in products.toml)')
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
            check_gate(product, source, tag, label)
            for a in (product['deb_asset'], product['rpm_asset']):
                if a not in r['assets']:
                    raise Check(f'{label} has no asset {a}')
            version = tag[1:]
            deb = download(source, r['assets'][product['deb_asset']], cache, f'{label} {product["deb_asset"]}')
            rpm = download(source, r['assets'][product['rpm_asset']], cache, f'{label} {product["rpm_asset"]}')
            try:
                inspect_deb(deb, product, version, f'{label} {product["deb_asset"]}')
                info = inspect_rpm(rpm, product, version, f'{label} {product["rpm_asset"]}')
                rec = inspect_record(cfg, product, version, deb, rpm, label)
            except (subprocess.CalledProcessError, tarfile.TarError, UnicodeDecodeError) as e:
                # A release asset that dpkg-deb or rpm can't read, or whose header strings aren't UTF-8 (out() decodes
                # them), is a bad release, not a reason to stop publishing every other product. (A failed download
                # still stops the run: it would silently drop a release.)
                raise Check(f'{label}: a package is not readable ({e})')
            chosen.append((tag, deb, rpm, info, rec))
            note(f'{label}: checked')
        except Check as e:
            if tag == required_tag:
                die(str(e))
            warn(f'{e}: not published')
    if required_tag and required_tag not in [c[0] for c in chosen]:
        die(f'{product["repo"]} {required_tag} is not among the {cfg["keep"]} newest publishable releases')
    return chosen


def inspect_record(cfg, product, version, deb, rpm, label):
    """The release's record (the unsigned .rpm's, whose header the signed copy keeps) held to sign-index's policy
    now, so that a release sign-index would refuse is skipped here rather than failing every product's publish."""
    rec = {'package': product['package'], 'repo': product['repo'], 'version': version,
           'rpm': rpm_record(rpm), 'deb': deb_record(deb)}
    try:
        check_record(cfg, rec)
    except Check as e:
        raise Check(f'{label}: {e}')
    return rec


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



# --- records: what the indexes say about each package ---------------------------------------------------------------
#
# The index step writes no index. It writes records.json, {"records": [record]}, one record per published release:
#   {"package", "repo", "version": the tag without v,
#    "rpm": {"name", "epoch" (int), "version", "release", "arch", "size" (int), "installed_size" (int), "sha256",
#            "requires", "provides", "obsoletes", "conflicts": ["name [op version]"]},
#    "deb": {"Package", "Version", "Architecture", "Installed-Size" (int), "Size" (int), "SHA256",
#            "Pre-Depends", "Depends", "Recommends", "Provides", "Conflicts", "Breaks", "Replaces": [clause]}}
# read from the signed .rpm with rpm -qp --qf and from the .deb with dpkg-deb -f. sign-index loads it strictly
# (load_records), holds every value to policy (check_record) and to GitHub (check_served), and writes every index from
# those values alone (index_files). It parses no index, so no index can mean one thing to it and another to apt, dnf,
# libsolv or librepo: the only reader of an index is the client.

RECORD_KEYS = {'package': str, 'repo': str, 'version': str, 'rpm': dict, 'deb': dict}
RPM_KEYS = {'name': str, 'epoch': int, 'version': str, 'release': str, 'arch': str, 'size': int, 'installed_size': int,
            'sha256': str, 'requires': list, 'provides': list, 'obsoletes': list, 'conflicts': list}
DEB_KEYS = {'Package': str, 'Version': str, 'Architecture': str, 'Installed-Size': int, 'Size': int, 'SHA256': str,
            'Pre-Depends': list, 'Depends': list, 'Recommends': list, 'Provides': list, 'Conflicts': list,
            'Breaks': list, 'Replaces': list}
RPM_RELATIONS = {'requires': 'REQUIRENEVRS', 'provides': 'PROVIDENEVRS', 'obsoletes': 'OBSOLETENEVRS',
                 'conflicts': 'CONFLICTNEVRS'}
RECORDS_MAX = 4 << 20  # records.json's most bytes: a few releases of a few products is kilobytes
LONGEST = 200          # the longest string a record may hold
MOST = 200             # the most entries a relation list may hold


def rpm_record(path):
    """The rpm's record, read with rpm -qp --qf. Requires leave out what createrepo_c leaves out of an index: rpmlib()
    features, which rpm checks itself, and what the package satisfies itself (its own provides and files), since the
    indexes list no files and only the package's own names as provides."""
    fields = rpm_query(path, '%{NAME}\\n%{EPOCH}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{LONGSIZE}\\n').split('\n')
    if len(fields) != 7 or fields[6]:
        raise Check(f'{path}: a header field holds a line break')
    name, epoch, version, release, arch, installed = fields[:6]
    rel = {k: list(dict.fromkeys(x for x in rpm_query(path, f'[%{{{tag}}}\\n]').splitlines() if x))
           for k, tag in RPM_RELATIONS.items()}
    own = {x.split(' ')[0] for x in rel['provides']} | set(
        out(['rpm', '-qlp', '--nosignature', '--nodigest', path]).splitlines())
    rel['requires'] = [x for x in rel['requires'] if not x.startswith('rpmlib(') and x.split(' ')[0] not in own]
    try:
        epoch, installed = 0 if epoch == '(none)' else int(epoch), int(installed)
    except ValueError:
        raise Check(f'{path}: its epoch {epoch[:20]!r} or installed size {installed[:20]!r} is not a number')
    return {'name': name, 'epoch': epoch, 'version': version, 'release': release, 'arch': arch,
            'size': os.path.getsize(path), 'installed_size': installed, 'sha256': sha256(path), **rel}


def deb_relations(text):
    """A dependency field as dpkg-deb -f gives it, as its comma-separated clauses, each alternative and version spaced
    the one way check_record takes them."""
    clauses = [' | '.join(re.sub(r'\(\s*([<>=]+)\s*([^)\s]*)\s*\)', r'(\1 \2)', a.strip()) for a in c.split('|'))
               for c in text.split(',')]
    return [c for c in clauses if c.strip(' |')]


def deb_record(path):
    """The .deb's record, read with dpkg-deb -f, one field at a time; Size and SHA256 are the file's own."""
    def field(name):
        return ' '.join(out(['dpkg-deb', '-f', path, name]).split())
    try:
        installed = int(field('Installed-Size') or 0)
    except ValueError:
        raise Check(f'{path}: its Installed-Size is not a number')
    return {'Package': field('Package'), 'Version': field('Version'), 'Architecture': field('Architecture'),
            'Installed-Size': installed, 'Size': os.path.getsize(path), 'SHA256': sha256(path),
            **{k: deb_relations(field(k)) for k in DEB_KEYS if DEB_KEYS[k] is list}}


def load_records(path):
    """records.json, read strictly: a key twice in one object (which json.load takes as its last, and another reader
    as its first), a constant such as NaN or a fraction is refused, so the values held to policy are all it says."""
    def pairs(kv):
        keys = [k for k, _ in kv]
        if len(keys) != len(set(keys)):
            raise Check(f'records.json repeats a key in one object: {sorted(k for k in keys if keys.count(k) > 1)[0]!r}')
        return dict(kv)

    def refuse(v):
        raise Check(f'records.json holds {v!r}, which no record holds')

    try:
        with open(path, 'rb') as f:
            data = f.read(RECORDS_MAX + 1)
        if len(data) > RECORDS_MAX:
            raise Check(f'records.json is more than {RECORDS_MAX} bytes')
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=refuse, parse_float=refuse)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as e:
        raise Check(f'records.json is not JSON: {e}')
    if not (isinstance(doc, dict) and set(doc) == {'records'} and isinstance(doc['records'], list)):
        raise Check('records.json is not {"records": [...]}')
    return doc['records']


def shape(d, keys, label):
    """d has exactly `keys`, each of its type (an int that is no bool, a list of strings), every string plain."""
    if not isinstance(d, dict):
        raise Check(f'{label} is not an object')
    if set(d) != set(keys):
        extra, missing = sorted(set(d) - set(keys)), sorted(set(keys) - set(d))
        raise Check(f'{label} has unknown keys {extra}' if extra else f'{label} lacks {missing}')
    for k, kind in keys.items():
        v = d[k]
        if kind is int and not (type(v) is int and 0 <= v < 1 << 53):
            raise Check(f'{label}: {k} is not a whole number')
        if kind is list and not (isinstance(v, list) and len(v) <= MOST and all(isinstance(s, str) for s in v)):
            raise Check(f'{label}: {k} is not a list of strings')
        if kind is str and not isinstance(v, str):
            raise Check(f'{label}: {k} is not a string')
        for s in v if kind is list else [v] if kind is str else []:
            if len(s) > LONGEST or not PLAIN.fullmatch(s):
                raise Check(f'{label}: {k} holds {s[:60]!r}, outside the characters an index may carry')


# The characters a record's strings may hold: names and versions [A-Za-z0-9._+~:-], dependencies those and ()|,<>=
# and space, file-path requirements /. No line break and none of &"' (and < only in an operator: RPM_DEP, DEB_ALT).
PLAIN = re.compile(r'[A-Za-z0-9._+~:/()|,<>= -]*')
VERSION = re.compile(r'[A-Za-z0-9._+~]+')
SHA256 = re.compile(r'[0-9a-f]{64}')
EVR = r'(?:(?P<epoch>\d+):)?(?P<ver>[A-Za-z0-9._+~]+)(?:-(?P<rel>[A-Za-z0-9._+~]+))?'
RPM_NAME = r'[A-Za-z0-9._+~:-]+(?:\([A-Za-z0-9._+~:-]*\))*'
RPM_DEP = re.compile(rf'(?P<name>{RPM_NAME}|(?:/[A-Za-z0-9._+~:-]+)+)(?: (?P<op><|<=|=|>=|>) (?P<evr>{EVR}))?')
# A rich requirement of alternatives only, as electron-builder writes (libXtst or libXtst6): names, no paths, no and,
# if or with. createrepo_c lists it whole as one entry's name.
RPM_SIMPLE = rf'{RPM_NAME}(?: (?:<|<=|=|>=|>) (?:\d+:)?[A-Za-z0-9._+~]+(?:-[A-Za-z0-9._+~]+)?)?'
RPM_RICH = re.compile(rf'\({RPM_SIMPLE}(?: or {RPM_SIMPLE})+\)')
DEB_ALT = re.compile(r'(?P<name>[a-z0-9][a-z0-9.+-]*)(?P<any>:any)?'
                     r'(?: \((?P<op><<|<=|=|>=|>>) (?P<ver>(?:\d+:)?[A-Za-z0-9.+~-]+)\))?')
RPM_ARCHES, DEB_ARCHES = ('x86_64', 'noarch'), ('amd64', 'all')
RPM_FLAGS = {'<': 'LT', '<=': 'LE', '=': 'EQ', '>=': 'GE', '>': 'GT'}


def own_names(package, version):
    """The names a package may provide: its own, and its line's (fornax4j 0.4.6 is the fornax4j-0.4 line), which
    another product depends on to take any release of that line. A package named for its line (fornax4j-0.4) is that
    line already, and provides only its own name."""
    if LINE.match(package):
        return {package}
    return {package, f'{package}-{".".join(version.split(".")[:2])}'}


def check_record(cfg, x):
    """One record held to policy, or Check: a listed product's package from its own repo, the release's version, epoch
    0, an architecture this repository serves, every string plain (shape), no relation that acts on other packages
    (Obsoletes, Conflicts, Breaks, Replaces) but on its former names, Provides of its own names only, and Requires and
    Depends on package names, or for rpm on files the distribution provides, never on a path of this repository's
    products."""
    shape(x, RECORD_KEYS, 'a record')
    label = f'{x["package"]} {x["version"]}'
    p = next((p for p in cfg['products'] if p['package'] == x['package'] and p['repo'] == x['repo']), None)
    if not p:
        raise Check(f'{label}: {x["package"]!r} from {x["repo"]!r} is not a product products.toml lists')
    if not in_tags(p, 'v' + x['version']) or 'v' + x['version'] in p['exclude']:
        raise Check(f'{label}: not a publishable vX.Y.Z release (one of its tags in products.toml, not excluded)')
    check_rpm(cfg, p, x['version'], x['rpm'], label)
    check_deb(p, x['version'], x['deb'], label)


def check_rpm(cfg, p, version, r, label):
    shape(r, RPM_KEYS, f'{label}: the rpm record')
    if r['name'] != p['package'] or r['version'] != version:
        raise Check(f'{label}: the rpm is {r["name"]} {r["version"]}, not the release')
    if r['epoch'] != 0:
        raise Check(f'{label}: the rpm has epoch {r["epoch"]}; a package here has none')
    if r['arch'] not in RPM_ARCHES:
        raise Check(f'{label}: the rpm\'s arch {r["arch"]!r} is not one of {RPM_ARCHES}')
    if not (VERSION.fullmatch(r['release']) and NAME.fullmatch(rpm_file(r))):
        raise Check(f'{label}: the rpm\'s release {r["release"]!r} does not make a usable file name')
    if r['size'] < 1 or not SHA256.fullmatch(r['sha256']):
        raise Check(f'{label}: the rpm\'s size or sha256 is not a file\'s')
    # A former name products.toml lists (a rename, so the old package is replaced, not installed beside): exactly that
    # name, unversioned. Nothing else: dnf would act on it on every machine with this repository.
    for k in ('obsoletes', 'conflicts'):
        for d in r[k]:
            if d not in p['obsoletes']:
                raise Check(f'{label}: the rpm {k.capitalize()} {d!r}; a package here {k[:-1]}s only the former names '
                            f'products.toml lists for it, unversioned')
    for d in r['requires']:
        m = RPM_DEP.fullmatch(d)
        if not (m or RPM_RICH.fullmatch(d)):
            raise Check(f'{label}: the rpm Requires {d!r}, which is not "name [op version]" or "(a or b)" of those')
        if m and m['name'].startswith('/') and m['name'] not in FILE_REQUIRES:
            raise Check(f'{label}: the rpm Requires {d!r}, a path not among {sorted(FILE_REQUIRES)}: name the package')
    names = own_names(p['package'], version)
    for d in r['provides']:
        m = RPM_DEP.fullmatch(d)
        ok = m and m['name'] in names | {f'{n}({ISA[r["arch"]]})' for n in names if r['arch'] in ISA}
        # Versioned: rpm and libsolv let an unversioned provide satisfy any versioned requirement of its name, so an
        # old release would meet `fornax4j-0.4 >= 0.4.6`. (apt does not, so a .deb's may be unversioned.)
        if not (ok and m['op'] == '=' and m['epoch'] in (None, '0') and m['ver'] == version
                and m['rel'] in (None, r['release'])):
            raise Check(f'{label}: the rpm Provides {d!r}; a package here provides only {sorted(names)}, at its version')


ISA = {'x86_64': 'x86-64'}  # rpm's arch-qualified provide, name(x86-64), which rpm adds itself


# The only files an rpm here may require: the shells and env rpm adds for scriptlets and #! lines, which every
# distribution's own repositories provide. Any other path could be one of this repository's products (they install
# commands outside their prefix too), which a dependency between products must name as a package.
FILE_REQUIRES = frozenset({'/bin/sh', '/bin/bash', '/usr/bin/sh', '/usr/bin/bash', '/usr/bin/env'})


def check_deb(p, version, d, label):
    shape(d, DEB_KEYS, f'{label}: the deb record')
    v = d['Version']
    if d['Package'] != p['package'] or not (v == version or (v.startswith(version + '-')
                                                             and VERSION.fullmatch(v[len(version) + 1:]))):
        raise Check(f'{label}: the deb is {d["Package"]} {v}, not the release (and a package here has no epoch)')
    if d['Architecture'] not in DEB_ARCHES:
        raise Check(f'{label}: the deb\'s architecture {d["Architecture"]!r} is not one of {DEB_ARCHES}')
    if d['Size'] < 1 or not SHA256.fullmatch(d['SHA256']):
        raise Check(f'{label}: the deb\'s size or SHA256 is not a file\'s')
    for k in ('Conflicts', 'Breaks', 'Replaces'):
        for c in d[k]:
            if c not in p['obsoletes']:
                raise Check(f'{label}: the deb {k} {c!r}; a package here names so only the former names products.toml '
                            f'lists for it, unversioned')
    for k in ('Pre-Depends', 'Depends', 'Recommends'):
        for c in d[k]:
            if not all(DEB_ALT.fullmatch(a) for a in c.split(' | ')):
                raise Check(f'{label}: the deb {k} {c!r}, which is not package names, each "name [(op version)]"')
    names = own_names(p['package'], version)
    for c in d['Provides']:
        m = DEB_ALT.fullmatch(c)
        if not (m and m['name'] in names and not m['any'] and m['op'] in (None, '=') and m['ver'] in (None, v)):
            raise Check(f'{label}: the deb Provides {c!r}; a package here provides only {sorted(names)}, at its version')


def check_records(cfg, records):
    """Every record to policy, each release once, at most `keep` releases a product: [record] or Check."""
    seen = set()
    for x in records:
        check_record(cfg, x)
        if (x['package'], x['version']) in seen:
            raise Check(f'{x["package"]} {x["version"]} is listed twice')
        seen.add((x['package'], x['version']))
    for p in cfg['products']:
        n = sum(1 for x in records if x['package'] == p['package'])
        if n > cfg['keep']:
            raise Check(f'{p["package"]}: {n} versions listed, more than keep = {cfg["keep"]}')
    return records


# --- dependencies between this repository's packages ----------------------------------------------------------------
#
# A record that depends on one of this repository's packages (fornax4j-0.4 >= 0.4.6) must find it among the records
# served with it, at a version that satisfies the requirement: not merely somewhere a client might look. Only two forms
# are taken, the ones apt and dnf read the same way for vX.Y.Z releases: the bare name, and name >= X.Y.Z. (= and > on
# a release-numbered package differ between them: rpm ignores the release a requirement leaves out, dpkg does not.)

REQ_VERSION = re.compile(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)')


def ours(cfg, name):
    """Whether a dependency on `name` (an rpm's arch-qualified name(x86-64) too) is on this repository's packages: a
    product's own name, the line (<package>-X.Y) a product not named for a line provides, or a line product's base or
    another line of it (kit or kit-0.5 beside kit-0.4), which load_config keeps from every other product."""
    name = name.split('(')[0].removesuffix(':any')
    bases = {m['base'] for m in map(LINE.match, (p['package'] for p in cfg['products'])) if m}
    line = LINE.match(name)
    return name in bases or bool(line and line['base'] in bases) or any(
        name == p['package'] or (line and line['base'] == p['package'] and not LINE.match(p['package']))
        for p in cfg['products'])


def former(cfg, name):
    """Whether a dependency on `name` names a product's former name (kiln-studio), or a line of one (kiln-studio-0.2,
    which the old package provided as its line): no package here provides either, so only another repository could."""
    name = name.split('(')[0].removesuffix(':any')
    names = frozenset().union(*(p['obsoletes'] for p in cfg['products']))
    line = LINE.match(name)
    return name in names or bool(line and line['base'] in names)


def rpm_alternatives(d):
    """A Requires entry as its alternatives, each (name, op, version): a rich (a or b) has several. The name is whole,
    as dnf matches it: kit(x86-64) is met only by a provide of kit(x86-64)."""
    parts = d[1:-1].split(' or ') if RPM_RICH.fullmatch(d) else [d]
    return [(m['name'], m['op'], m['evr']) for m in map(RPM_DEP.fullmatch, parts) if m]


def deb_alternatives(clause):
    """A Depends clause as its alternatives, each (name, op, version); an :any qualifier stays on the name, which apt
    meets only from a Multi-Arch: allowed package (none here declares it), so it is never met here."""
    return [(m['name'] + (m['any'] or ''), m['op'], m['ver']) for m in map(DEB_ALT.fullmatch, clause.split(' | ')) if m]


def provided(records, kind):
    """What the records provide for `kind` (rpm or deb): {name: [versions]}, each version (X, Y, Z, 0), or (X, Y, Z, -1)
    for a .deb whose revision dpkg sorts below the bare X.Y.Z (0.4.6-~1, 0.4.6-0~1): apt finds no >= X.Y.Z there, though
    rpm, which ignores a release the requirement leaves out, would. None for an unversioned .deb Provides, which apt
    takes for no versioned requirement."""
    have = {}
    for x in records:
        v = tuple(int(n) for n in x['version'].split('.'))
        if kind == 'rpm':
            for n in {x['rpm']['name']} | {RPM_DEP.fullmatch(d)['name'] for d in x['rpm']['provides']}:
                have.setdefault(n, []).append(v + (0,))
        else:
            rev = x['deb']['Version'][len(x['version']) + 1:]
            v += (-1,) if re.match(r'0*~', rev) else (0,)
            have.setdefault(x['deb']['Package'], []).append(v)
            for c in x['deb']['Provides']:
                m = DEB_ALT.fullmatch(c)
                have.setdefault(m['name'], []).append(v if m['ver'] else None)
    return have


def unmet_dependencies(cfg, records):
    """{(package, version): why} for each record whose dependency on this repository's packages no record among
    `records` meets (every alternative that names one must be met), or that is in another form than name or
    name >= X.Y.Z, or that names a product's former name (any alternative)."""
    have = {k: provided(records, k) for k in ('rpm', 'deb')}

    def why(kind, d, alternatives):
        for name, op, ver in alternatives:
            if former(cfg, name):
                return f'it depends on {d!r}, a former name of a product here, which only another repository could provide'
            if not ours(cfg, name):
                continue
            if op not in (None, '>=') or (op and not REQ_VERSION.fullmatch(ver)) or name.endswith(':any'):
                return f'it depends on {d!r}; on this repository\'s packages only "name" or "name >= X.Y.Z"'
            want = op and tuple(int(v) for v in ver.split('.')) + (0,)
            if not any(v and (not want or v >= want) or (v is None and not want) for v in have[kind].get(name, [])):
                return f'it depends on {d!r}, which no release published with it provides'
        return None

    unmet = {}
    for x in records:
        found = ([why('rpm', d, rpm_alternatives(d)) for d in x['rpm']['requires']]
                 + [why('deb', c, deb_alternatives(c)) for k in ('Pre-Depends', 'Depends', 'Recommends')
                    for c in x['deb'][k]])
        reasons = [r for r in found if r]
        if reasons:
            unmet[(x['package'], x['version'])] = reasons[0]
    return unmet


def check_served(cfg, records, source):
    """What the key is about to vouch for, checked with GitHub by the keyed job itself: each record's release is a full
    release of its product, its .deb is that release's asset and its signed .rpm this repository's asset
    <package>-v<version>/<file>, by sha256 and size as GitHub gives them."""
    repo, releases = f'{cfg["owner"]}/{cfg["packages_repo"]}', {}
    for x in records:
        p = next(p for p in cfg['products'] if p['package'] == x['package'])
        tag, d, r = 'v' + x['version'], x['deb'], x['rpm']
        if p['repo'] not in releases:
            releases[p['repo']] = {r['tag']: r for r in source.releases(p['repo'])}
        rel = releases[p['repo']].get(tag)
        deb = rel and rel['assets'].get(p['deb_asset'])
        if not (rel and rel['full'] and asset_is(deb, d['SHA256'], d['Size'])):
            die(f'{p["repo"]} {tag}: not a full release whose {p["deb_asset"]} is the listed one')
        try:
            check_gate(p, source, tag, f'{p["repo"]} {tag}')
        except Check as e:
            die(f'{e}: not signing')
        rtag, name = f'{p["package"]}-{tag}', rpm_file(r)
        if not asset_is(source.signed_asset(repo, rtag, name), r['sha256'], r['size']):
            die(f'{repo} {rtag} {name} is not the listed signed rpm')


def asset_is(asset, digest, size):
    return bool(asset and asset.get('uploaded') and asset.get('digest') == 'sha256:' + digest
                and asset.get('size') == size)


# --- writing the indexes -------------------------------------------------------------------------------------------
#
# From checked records only. Every value is escaped for where it goes, though the policy's charset leaves nothing to
# escape. Descriptions are fixed text from products.toml: no free text from a package reaches an index.

def rpm_file(r):
    return f'{r["name"]}-{r["version"]}-{r["release"]}.{r["arch"]}.rpm'


def deb_path(cfg, x):
    p = next(p for p in cfg['products'] if p['package'] == x['package'])
    return f'pool/{p["repo"].split("/")[1]}/v{x["version"]}/{p["deb_asset"]}'


def rpm_href(cfg, x):
    return f'{cfg["packages_repo"]}/releases/download/{x["package"]}-v{x["version"]}/{rpm_file(x["rpm"])}'


def summary(cfg, x):
    return f'{x["package"]} {x["version"]} from {cfg["name"]} ({cfg["url"]})'


def esc(s):
    return html.escape(str(s), quote=True)


def attrs(pairs):
    return ' '.join(f'{k}="{esc(v)}"' for k, v in pairs)


def rpm_entry(d):
    """One Requires or Provides entry, as createrepo_c writes it: name, and flags, epoch, ver and rel when versioned; a
    rich requirement whole, as its name."""
    m = RPM_DEP.fullmatch(d)
    pairs = [('name', m['name'] if m else d)]
    if m and m['op']:
        pairs += [('flags', RPM_FLAGS[m['op']]), ('epoch', m['epoch'] or '0'), ('ver', m['ver'])]
        pairs += [('rel', m['rel'])] if m['rel'] else []
    return f'<rpm:entry {attrs(pairs)}/>'


def version_element(r):
    return f'<version {attrs([("epoch", r["epoch"]), ("ver", r["version"]), ("rel", r["release"])])}/>'


def primary_xml(cfg, github, records):
    """primary.xml: what dnf needs to resolve and fetch each rpm. No files: nothing here provides a path."""
    def package(x):
        r = x['rpm']
        relations = ''.join(f'<rpm:{k}>{"".join(rpm_entry(d) for d in r[k])}</rpm:{k}>'
                            for k in ('provides', 'requires', 'conflicts', 'obsoletes') if r[k])
        return (f'<package type="rpm"><name>{esc(r["name"])}</name><arch>{esc(r["arch"])}</arch>{version_element(r)}'
                f'<checksum type="sha256" pkgid="YES">{esc(r["sha256"])}</checksum>'
                f'<summary>{esc(summary(cfg, x))}</summary><description>{esc(summary(cfg, x))}</description>'
                f'<packager/><url>{esc(cfg["url"])}</url><time file="0" build="0"/>'
                f'<size {attrs([("package", r["size"]), ("installed", r["installed_size"]), ("archive", 0)])}/>'
                f'<location {attrs([("xml:base", f"{github}/{cfg["owner"]}/"), ("href", rpm_href(cfg, x))])}/>'
                f'<format>{relations}</format></package>\n')
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<metadata xmlns="http://linux.duke.edu/metadata/common" '
            f'xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="{len(records)}">\n'
            + ''.join(package(x) for x in records) + '</metadata>\n').encode()


def extension_xml(kind, root, records):
    """filelists.xml or other.xml: each package by its pkgid, with no files and no changelog."""
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<{root} xmlns="http://linux.duke.edu/metadata/{kind}" '
            f'packages="{len(records)}">\n'
            + ''.join(f'<package {attrs([("pkgid", x["rpm"]["sha256"]), ("name", x["rpm"]["name"]), ("arch", x["rpm"]["arch"])])}>'
                      f'{version_element(x["rpm"])}</package>\n' for x in records)
            + f'</{root}>\n').encode()


def repomd_xml(metadata, now):
    """repomd.xml over the compressed metadata files: {kind: (href, compressed bytes, open bytes)}."""
    def data(kind, href, gz, raw):
        return (f'<data type="{kind}"><checksum type="sha256">{hashlib.sha256(gz).hexdigest()}</checksum>'
                f'<open-checksum type="sha256">{hashlib.sha256(raw).hexdigest()}</open-checksum>'
                f'<location href="{esc(href)}"/><timestamp>{now}</timestamp><size>{len(gz)}</size>'
                f'<open-size>{len(raw)}</open-size></data>\n')
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<repomd xmlns="http://linux.duke.edu/metadata/repo" '
            f'xmlns:rpm="http://linux.duke.edu/metadata/rpm">\n<revision>{now}</revision>\n'
            + ''.join(data(k, *v) for k, v in metadata.items()) + '</repomd>\n').encode()


def packages_text(cfg, records):
    """apt's Packages: one stanza a .deb, the relations as the record has them, Maintainer and Description fixed."""
    def stanza(x):
        d = x['deb']
        fields = [('Package', d['Package']), ('Version', d['Version']), ('Architecture', d['Architecture']),
                  ('Maintainer', cfg['name']), ('Installed-Size', d['Installed-Size'])]
        fields += [(k, ', '.join(d[k])) for k in ('Pre-Depends', 'Depends', 'Recommends', 'Provides', 'Conflicts',
                                                  'Breaks', 'Replaces') if d[k]]
        fields += [('Filename', deb_path(cfg, x)), ('Size', d['Size']), ('SHA256', d['SHA256']),
                   ('Description', summary(cfg, x))]
        return ''.join(f'{k}: {v}\n' for k, v in fields)
    return '\n'.join(stanza(x) for x in records).encode()


def index_files(cfg, github, records, now):
    """Every index file, from checked records: {site path: bytes}, Release (unsigned) among them."""
    files, metadata = {}, {}
    for kind, raw in (('primary', primary_xml(cfg, github, records)),
                      ('filelists', extension_xml('filelists', 'filelists', records)),
                      ('other', extension_xml('other', 'otherdata', records))):
        gz = gzip.compress(raw, mtime=0)
        href = f'repodata/{hashlib.sha256(gz).hexdigest()}-{kind}.xml.gz'
        files['rpm/' + href] = gz
        metadata[kind] = (href, gz, raw)
    files['rpm/repodata/repomd.xml'] = repomd_xml(metadata, now)
    packages = packages_text(cfg, records)
    apt = {'main/binary-amd64/Packages': packages, 'main/binary-amd64/Packages.gz': gzip.compress(packages, mtime=0),
           'main/binary-amd64/Packages.xz': lzma.compress(packages)}
    files.update({'deb/dists/stable/' + k: v for k, v in apt.items()})
    hashes = {k: (len(v), hashlib.sha256(v).hexdigest()) for k, v in apt.items()}
    files['deb/dists/stable/Release'] = release_text(release_fields(cfg), hashes, now).encode()
    return files


def release_fields(cfg):
    return {'Origin': cfg['name'], 'Label': cfg['name'], 'Suite': 'stable', 'Codename': 'stable',
            'Architectures': 'amd64', 'Components': 'main', 'Description': f'{cfg["name"]} packages: {cfg["url"]}'}


def release_text(fields, hashes, now):
    """apt's Release: these fields, the date and the SHA256 list of the files sign-index wrote, nothing else."""
    date = time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(now))
    return (''.join(f'{k}: {v}\n' for k, v in {**fields, 'Date': date}.items()) + 'SHA256:\n'
            + ''.join(f' {d} {n:>16} {p}\n' for p, (n, d) in sorted(hashes.items())))


def listing(cfg, github, records):
    """packages.json's entries: each package's version and its .deb and signed .rpm, by URL and sha256."""
    return [{'package': x['package'], 'version': x['version'], 'repo': x['repo'],
             'deb': f'{github}/{x["repo"]}/releases/download/v{x["version"]}/{deb_path(cfg, x).rsplit("/", 1)[1]}',
             'deb_sha256': x['deb']['SHA256'],
             'rpm': f'{github}/{cfg["owner"]}/{rpm_href(cfg, x)}', 'rpm_sha256': x['rpm']['sha256']}
            for x in records]


def setup_files(cfg, setup, site_url, github, fpr):
    """The files that tell clients where and how to fetch, from this checkout's templates: <slug>.repo, <slug>.sources,
    _headers and _redirects. Nothing signs them for the client: a .repo with gpgcheck=0, or a redirect elsewhere, would
    undo the signatures, so only sign-index writes them."""
    files = {'_redirects': '# apt: each package\'s Filename is pool/<repo>/<tag>/<asset>, a 302 to that release asset.\n'
             + ''.join(f'/deb/pool/{name}/:tag/:file {github}/{cfg["owner"]}/{name}/releases/download/:tag/:file 302\n'
                       for name in dict.fromkeys(p['repo'].split('/')[1] for p in cfg['products']))}
    pretty = ' '.join(fpr[i:i + 4] for i in range(0, 40, 4))
    values = {'SITE_URL': site_url, 'FINGERPRINT': pretty, 'NAME': cfg['name'], 'SLUG': cfg['slug']}
    for template, name in (('repo.in', cfg['slug'] + '.repo'), ('sources.in', cfg['slug'] + '.sources'),
                           ('_headers.in', '_headers')):
        with open(os.path.join(setup, template)) as f:
            files[name] = fill(f.read(), values)
    return files


def front_page(cfg, setup, site_url, fpr, records):
    """index.html, the install instructions people copy, from the checked records. Its commands name only packages
    those records hold, in products.toml's order: a product with no release published yet is no package to install.
    With none published, it gives the repository's setup and no install command. Its apt name=version is the .deb's
    Version, which may carry a -revision the tag's version lacks."""
    pretty = ' '.join(fpr[i:i + 4] for i in range(0, 40, 4))
    values = {'SITE_URL': site_url, 'FINGERPRINT': pretty, 'NAME': cfg['name'], 'SLUG': cfg['slug']}
    rows = ''.join(f'<tr><td><code>{html.escape(x["package"])}</code></td><td>{html.escape(x["version"])}</td></tr>\n'
                   for x in records) or '<tr><td colspan="2">None yet.</td></tr>\n'
    names = [p['package'] for p in cfg['products'] if any(x['package'] == p['package'] for x in records)]
    if names:
        example = html.escape(names[0])
        status, dnf, apt = '', f' &amp;&amp; sudo dnf install {example}', f' &amp;&amp; sudo apt install {example}'
    else:
        status = ('<p>No package is published here yet. Add the repository now if you like: the commands below set it '
                  'up, and <code>dnf</code> or <code>apt</code> will find each package once it is published.</p>\n')
        dnf = apt = ''
    others = (f'<p>For the others, install {", ".join(f"<code>{html.escape(n)}</code>" for n in names[1:])} '
              'instead, or as well.</p>') if len(names) > 1 else ''
    # The rollback example: an earlier version of the example package that the indexes hold, if they hold two.
    older = sorted((x for x in records if names and x['package'] == names[0]),
                   key=lambda x: tuple(int(n) for n in TAG.match('v' + x['version']).groups()), reverse=True)[1:2]
    # A block of its own, with no sentence after it: a period after the version would read as part of it.
    downgrade = (f'<pre><code>sudo dnf downgrade {example}\n'
                 f'sudo apt install {example}={html.escape(older[0]["deb"]["Version"])}</code></pre>\n') if older else ''
    with open(os.path.join(setup, 'index.html.in')) as f:
        return fill(f.read(), {**values, 'NAME': html.escape(cfg['name']), 'SITE_URL_HTML': html.escape(site_url),
                               'PACKAGES': rows, 'STATUS': status, 'DNF_INSTALL': dnf, 'APT_INSTALL': apt,
                               'OTHERS': others, 'DOWNGRADE': downgrade, 'KEEP': str(cfg['keep'])})


def site_files(cfg, records, setup, site_url, github, fpr, public_key, now):
    """The whole site but its signatures, from checked records and this checkout: {path: bytes}."""
    files = {n: t.encode() for n, t in setup_files(cfg, setup, site_url, github, fpr).items()}
    with open(public_key, 'rb') as f:
        files[cfg['slug'] + '.asc'] = f.read()
    entries = listing(cfg, github, records)
    files['packages.json'] = json.dumps({'fingerprint': fpr, 'packages': entries}, indent=1).encode()
    files['index.html'] = front_page(cfg, setup, site_url, fpr, records).encode()
    files.update(index_files(cfg, github, records, now))
    return files


def fill(template, values):
    for k, v in values.items():
        template = template.replace('@' + k + '@', v)
    left = re.findall(r'@[A-Z_]+@', template)
    if left:
        die(f'unfilled placeholders: {left}')
    return template


# --- the four steps --------------------------------------------------------------------------------------------------
#
# check       no key. Reads every release, downloads and checks the packages with dpkg-deb, rpm and cpio (and holds
#             each package's record to sign-index's policy, so a release that would fail it is skipped, not fatal),
#             and writes the plan: which releases to publish, and their digests.
# sign-rpms   the key. Signs each planned .rpm not yet signed, after checking with GitHub that its bytes are the
#             release asset the plan names; attaches it here. Runs no package tool but rpmsign, rpmkeys and rpm -qp
#             (the header digests).
# index       no key. Checks the plan against GitHub again (full releases of listed products, assets' digests),
#             downloads the .deb and signed .rpm files by digest and writes records.json, read with dpkg-deb -f and
#             rpm -qp --qf. It writes no index.
# sign-index  the key. Loads records.json strictly, holds each record to policy and checks it with GitHub
#             (check_served), then writes every index and the rest of the site itself, from those values only, in an
#             empty folder, and signs it. It parses no index.

def check_step(cfg, source, require, work, cache, public_key):
    rpmdb = tempfile.mkdtemp(dir=work, prefix='rpmdb-')
    run(['rpmkeys', '--dbpath', rpmdb, '--import', public_key])
    chosen = [(p, *c) for p in cfg['products'] for c in select_releases(cfg, p, source, cache, require)]
    chosen = served_together(cfg, chosen, require)
    return {'releases': [{'package': p['package'], 'repo': p['repo'], 'tag': tag,
                          'deb_sha256': sha256(deb), 'rpm_sha256': sha256(rpm),
                          'rpm_file': info['file'], 'rpm_identity': info['identity'],
                          'signed': existing_signed(cfg, p, tag, info, source, cache, rpmdb)}
                         for p, tag, deb, rpm, info, _ in chosen]}


def served_together(cfg, chosen, require):
    """The chosen releases less those that depend on a release of this repository's that won't be served
    (unmet_dependencies), dropped until none does: one dropped can leave another's dependency unmet. The release
    --require names fails the run instead."""
    while True:
        unmet = unmet_dependencies(cfg, [c[5] for c in chosen])
        if not unmet:
            return chosen
        for p, tag, *_ in chosen:
            why = unmet.get((p['package'], tag[1:]))
            if why and require and require['package'] == p['package'] and require['tag'] == tag:
                die(f'{p["repo"]} {tag}: {why}')
            if why:
                warn(f'{p["repo"]} {tag}: {why}: not published')
        chosen = [c for c in chosen if (c[0]['package'], c[1][1:]) not in unmet]


def product_of(cfg, release):
    for p in cfg['products']:
        if p['package'] == release.get('package') and p['repo'] == release.get('repo'):
            return p
    die(f'the plan names {release.get("package")!r} from {release.get("repo")!r}, which products.toml does not list')


def planned(cfg, plan, source):
    """The plan's releases, each checked against products.toml and GitHub: a full, not excluded vX.Y.Z release of a
    listed product, at most `keep` per product, whose assets' digests are the plan's. Returns [(product, release,
    release's assets)]. Trusts nothing the check step wrote but which of these releases passed its checks."""
    if not isinstance(plan, dict) or not isinstance(plan.get('releases'), list):
        die('the plan is not a check step\'s output')
    by_repo, result, seen = {}, [], set()
    for r in plan['releases']:
        p = product_of(cfg, r)
        tag = r.get('tag')
        if not (isinstance(tag, str) and in_tags(p, tag)) or tag in p['exclude'] or (p['package'], tag) in seen:
            die(f'the plan\'s {p["package"]} {tag!r} is not a publishable tag')
        seen.add((p['package'], tag))
        if sum(1 for q in result if q[0] is p) >= cfg['keep']:
            die(f'the plan has more than {cfg["keep"]} releases of {p["package"]}')
        if p['repo'] not in by_repo:
            by_repo[p['repo']] = {x['tag']: x for x in source.releases(p['repo'])}
        rel = by_repo[p['repo']].get(tag)
        if not rel or not rel['full']:
            die(f'{p["repo"]} {tag} is not a full release')
        try:
            check_gate(p, source, tag, f'{p["repo"]} {tag}')
        except Check as e:
            die(str(e))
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


def index_step(cfg, plan, signed, source, cache):
    """records.json's content: a record for each planned release, from its .deb and its signed .rpm."""
    by_key = {}
    for s in signed:
        if not isinstance(s, dict):
            die('the signed list is not a sign-rpms step\'s output')
        by_key[(s.get('package'), s.get('tag'))] = s
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    records = []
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
            rpm = download(source, asset, cache, f'{repo} {rtag} {name}')
            deb = download(source, assets[p['deb_asset']], cache, f'{p["repo"]} {tag} {p["deb_asset"]}')
            records.append({'package': p['package'], 'repo': p['repo'], 'version': tag[1:],
                            'rpm': rpm_record(rpm), 'deb': deb_record(deb)})
        except (Check, subprocess.CalledProcessError, UnicodeDecodeError) as e:
            die(f'{p["package"]} {tag}: {e}')
    note('Records: ' + (', '.join(f'{x["package"]} {x["version"]}' for x in records) or 'no packages yet'))
    return {'records': records}


def sign_index_step(cfg, records_path, source, out, github, site_url, setup, public_key, fpr):
    """Checks records.json (load_records, check_records, check_served), writes the whole site from it in the empty
    folder `out`, and signs repomd.xml and Release there."""
    empty_dir(out)
    try:
        records = check_records(cfg, load_records(records_path))
    except Check as e:
        die(f'{e}: not signing')
    unmet = unmet_dependencies(cfg, records)
    if unmet:
        (package, version), why = sorted(unmet.items())[0]
        die(f'{package} {version}: {why}: not signing')
    check_served(cfg, records, source)
    for name, data in site_files(cfg, records, setup, site_url, github, fpr, public_key, int(time.time())).items():
        dest = os.path.join(out, name)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, 'wb') as f:
            f.write(data)
    repomd = os.path.join(out, 'rpm', 'repodata', 'repomd.xml')
    dist = os.path.join(out, 'deb', 'dists', 'stable')
    release = os.path.join(dist, 'Release')
    gpg(fpr, '--armor', '--detach-sign', '--output', repomd + '.asc', repomd)
    gpg(fpr, '--clearsign', '--output', os.path.join(dist, 'InRelease'), release)
    gpg(fpr, '--armor', '--detach-sign', '--output', os.path.join(dist, 'Release.gpg'), release)
    note(f'Signed {repomd} and {release}: ' + (', '.join(f'{x["package"]} {x["version"]}' for x in records)
                                               or 'no packages yet'))


# --- the command line ----------------------------------------------------------------------------------------------

def parse_require(value, cfg, config_path):
    if not value:
        return None
    m = re.fullmatch(r'([a-z0-9.-]+)=([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@(v\d+\.\d+\.\d+)', value)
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
    if step != 'index':
        ap.add_argument('--public-key', required=True)
    if step in ('sign-rpms', 'sign-index', 'all'):
        ap.add_argument('--key-fpr', required=True)
    if step in ('check', 'sign-rpms', 'index'):
        ap.add_argument('--plan', required=True, help='the plan file (check writes it; the others read it)')
    if step in ('sign-rpms', 'index'):
        ap.add_argument('--signed', required=True, help='the signed list (sign-rpms writes it; index reads it)')
    if step in ('index', 'sign-index'):
        ap.add_argument('--records', required=True, help='records.json (index writes it; sign-index reads it)')
    if step in ('sign-index', 'all'):
        ap.add_argument('--out', required=True, help='an empty folder: the signed site')
        ap.add_argument('--site-url', default='')
        ap.add_argument('--setup', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup'))
    a = ap.parse_args(argv)

    cfg = load_config(a.config)
    if not URL.match(a.github):
        die(f'{a.github}: must be https://host[:port], no path')
    if a.source != 'github' and not a.source.startswith('local:'):
        die('--source must be github or local:DIR')
    source = LocalSource(a.source[6:]) if a.source.startswith('local:') else GitHubSource()
    site_url = getattr(a, 'site_url', '') or cfg['url']
    if not URL.match(site_url):
        die(f'{site_url}: must be https://host[:port], no path')
    if step == 'sign-index':
        fpr = checked_key(a.public_key, a.key_fpr, True)
        sign_index_step(cfg, a.records, source, a.out, a.github, site_url, a.setup, a.public_key, fpr)
        return
    os.makedirs(a.work, exist_ok=True)
    work = tempfile.mkdtemp(dir=a.work, prefix=f'{step}-')
    cache = os.path.join(a.work, 'cache')
    os.makedirs(cache, exist_ok=True)
    fpr = checked_key(a.public_key, a.key_fpr, True) if step in ('sign-rpms', 'all') else None

    if step == 'check':
        write_json(a.plan, check_step(cfg, source, parse_require(a.require, cfg, a.config), work, cache, a.public_key))
    elif step == 'sign-rpms':
        write_json(a.signed, sign_rpms_step(cfg, read_json(a.plan), source, work, cache, a.public_key, fpr))
    elif step == 'index':
        write_json(a.records, index_step(cfg, read_json(a.plan), read_json(a.signed), source, cache))
    else:
        empty_dir(a.out)
        plan = check_step(cfg, source, parse_require(a.require, cfg, a.config), work, cache, a.public_key)
        plan = json.loads(json.dumps(plan))
        signed = sign_rpms_step(cfg, plan, source, work, cache, a.public_key, fpr)
        records = os.path.join(work, 'records.json')
        write_json(records, index_step(cfg, plan, signed, source, cache))
        sign_index_step(cfg, records, source, a.out, a.github, site_url, a.setup, a.public_key, fpr)


if __name__ == '__main__':
    main()
