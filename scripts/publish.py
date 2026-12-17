#!/usr/bin/env python3
"""Builds the static site of packages.liberation-data.com: the signed dnf and apt indexes, the public key and the setup
files. The packages themselves stay on GitHub Releases.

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
  _headers, index.html, liberation-data.asc, liberation-data.repo, liberation-data.sources, packages.json

usage: publish.py --config products.toml --out SITE --work DIR --key-fpr FPR --public-key keys/liberation-data.asc
                  [--source github | --source local:DIR] [--require PACKAGE=OWNER/REPO@vX.Y.Z]
                  [--site-url https://packages.liberation-data.com] [--github https://github.com]
GNUPGHOME must hold the secret key FPR. Needs gh (github source), curl, dpkg-deb, rpm, rpm2cpio, cpio, rpmsign,
rpmkeys, createrepo_c, apt-ftparchive and gpg.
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
import tomllib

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
    return {'owner': owner, 'packages_repo': packages_repo, 'keep': keep, 'products': products}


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

    def attach(self, repo, tag, path, title):
        if subprocess.run(['gh', 'release', 'view', tag, '-R', repo], capture_output=True).returncode == 0:
            run(['gh', 'release', 'upload', tag, path, '-R', repo])
        else:
            run(['gh', 'release', 'create', tag, path, '-R', repo, '--title', title, '--latest=false',
                 '--notes', 'The signed .rpm that packages.liberation-data.com serves for this release. '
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

    def attach(self, repo, tag, path, title):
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
    fields = rpm_query(path, '%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n').split('\n')
    if len(fields) != 5 or fields[4]:
        raise Check(f'{label}: a name, version, release or architecture holds a line break')
    name, ver, rel, arch = fields[:4]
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


def signed_rpm(cfg, product, tag, rpm, info, source, cache, work, rpmdb, fpr):
    """The release's signed rpm: the one already attached to this repository's release, else a new one, attached."""
    repo = f'{cfg["owner"]}/{cfg["packages_repo"]}'
    rtag = f'{product["package"]}-{tag}'
    name = info['file']
    existing = source.signed_asset(repo, rtag, name)
    if existing:
        path = download(source, existing, cache, f'{repo} {rtag} {name}')
        if not rpm_signed_by_key(path, rpmdb):
            die(f'{repo} {rtag} {name} is not signed by the key: remove that asset by hand after checking it')
        if rpm_identity(path) != info['identity']:
            die(f'{repo} {rtag} {name} is not the same package as {product["repo"]} {tag}\'s')
        note(f'{product["package"]} {tag}: signed rpm already on {repo} {rtag}')
        return rtag, name, path
    d = tempfile.mkdtemp(dir=work, prefix='sign-')
    path = os.path.join(d, name)
    shutil.copyfile(rpm, path)
    run(['rpmsign', '--define', f'__gpg {shutil.which("gpg")}', '--define', f'_gpg_name {fpr}',
         '--define', '_gpg_digest_algo sha512', '--addsign', path],
        stdout=subprocess.DEVNULL)
    if not rpm_signed_by_key(path, rpmdb) or rpm_identity(path) != info['identity']:
        die(f'{name}: signing didn\'t give a package signed by the key with the same contents')
    source.attach(repo, rtag, path, f'{product["package"]} {tag[1:]} (signed rpm)')
    note(f'{product["package"]} {tag}: signed rpm attached to {repo} {rtag}')
    cached = os.path.join(cache, sha256(path))
    os.replace(path, cached)
    return rtag, name, cached


def build_dnf(cfg, rpms, site, work, github, fpr):
    tree = os.path.join(work, 'rpm-tree')
    os.makedirs(tree)
    for rtag, name, path in rpms:
        link(path, os.path.join(tree, cfg['packages_repo'], 'releases', 'download', rtag, name))
    outdir = os.path.join(site, 'rpm')
    os.makedirs(outdir)
    run(['createrepo_c', '--quiet', '--no-database', '--general-compress-type', 'gz',
         '--baseurl', f'{github}/{cfg["owner"]}/', '--outputdir', outdir, tree])
    repomd = os.path.join(outdir, 'repodata', 'repomd.xml')
    gpg(fpr, '--armor', '--detach-sign', '--output', repomd + '.asc', repomd)


def build_apt(products_debs, site, work, fpr):
    tree = os.path.join(work, 'deb-tree')
    os.makedirs(os.path.join(tree, 'pool'))
    for repo_name, tag, asset, path in products_debs:
        link(path, os.path.join(tree, 'pool', repo_name, tag, asset))
    weak = ['-o', 'APT::FTPArchive::MD5=false', '-o', 'APT::FTPArchive::SHA1=false']
    packages = out(['apt-ftparchive', *weak, 'packages', 'pool'], cwd=tree).encode()
    dist = os.path.join(site, 'deb', 'dists', 'stable')
    bindir = os.path.join(dist, 'main', 'binary-amd64')
    os.makedirs(bindir)
    with open(os.path.join(bindir, 'Packages'), 'wb') as f:
        f.write(packages)
    with open(os.path.join(bindir, 'Packages.gz'), 'wb') as f:
        f.write(gzip.compress(packages, mtime=0))
    with open(os.path.join(bindir, 'Packages.xz'), 'wb') as f:
        f.write(lzma.compress(packages))
    fields = {'Origin': 'Liberation Data', 'Label': 'Liberation Data', 'Suite': 'stable', 'Codename': 'stable',
              'Architectures': 'amd64', 'Components': 'main',
              'Description': 'Liberation Data packages: https://packages.liberation-data.com'}
    opts = [x for k, v in fields.items() for x in ('-o', f'APT::FTPArchive::Release::{k}={v}')]
    release = out(['apt-ftparchive', *weak, *opts, 'release', '.'], cwd=dist)
    with open(os.path.join(dist, 'Release'), 'w') as f:
        f.write(release)
    gpg(fpr, '--clearsign', '--output', os.path.join(dist, 'InRelease'), os.path.join(dist, 'Release'))
    gpg(fpr, '--armor', '--detach-sign', '--output', os.path.join(dist, 'Release.gpg'), os.path.join(dist, 'Release'))
    return packages


def fill(template, values):
    for k, v in values.items():
        template = template.replace('@' + k + '@', v)
    left = re.findall(r'@[A-Z_]+@', template)
    if left:
        die(f'unfilled placeholders: {left}')
    return template


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--work', required=True)
    ap.add_argument('--key-fpr', required=True)
    ap.add_argument('--public-key', required=True)
    ap.add_argument('--source', default='github')
    ap.add_argument('--require', default='')
    ap.add_argument('--site-url', default='https://packages.liberation-data.com')
    ap.add_argument('--github', default='https://github.com')
    ap.add_argument('--setup', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup'))
    a = ap.parse_args()

    cfg = load_config(a.config)
    fpr = a.key_fpr.upper()
    if not FPR.match(fpr):
        die('--key-fpr must be a 40-hex-digit fingerprint')
    for u in (a.site_url, a.github):
        if not URL.match(u):
            die(f'{u}: must be https://host[:port], no path')
    if not os.path.isfile(a.public_key):
        die(f'{a.public_key} is missing: the maintainer makes the key with scripts/new-signing-key.sh')
    if key_fingerprints(a.public_key) != [fpr]:
        die(f'{a.public_key} is not exactly the public key {fpr}')
    if fpr not in subprocess.run(['gpg', '--batch', '--with-colons', '--list-secret-keys', fpr],
                                 capture_output=True, text=True).stdout:
        die(f'GNUPGHOME has no secret key {fpr}')
    require = None
    if a.require:
        m = re.fullmatch(r'([a-z0-9-]+)=([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@(v\d+\.\d+\.\d+)', a.require)
        if not m or not TAG.match(m.group(3)):
            die(f'--require {a.require!r}: expected package=owner/repo@vX.Y.Z')
        require = {'package': m.group(1), 'repo': m.group(2), 'tag': m.group(3)}
        if not any(p['package'] == require['package'] and p['repo'] == require['repo'] for p in cfg['products']):
            die(f'{require["package"]} from {require["repo"]} is not in {a.config}')
    if os.path.exists(a.out) and os.listdir(a.out):
        die(f'{a.out} must be empty')
    os.makedirs(a.out, exist_ok=True)
    work = tempfile.mkdtemp(dir=a.work, prefix='build-')
    cache = os.path.join(a.work, 'cache')
    os.makedirs(cache, exist_ok=True)
    if a.source != 'github' and not a.source.startswith('local:'):
        die('--source must be github or local:DIR')
    source = LocalSource(a.source[6:]) if a.source.startswith('local:') else GitHubSource()

    rpmdb = os.path.join(work, 'rpmdb')
    os.makedirs(rpmdb)
    run(['rpmkeys', '--dbpath', rpmdb, '--import', a.public_key])

    rpms, debs, listing = [], [], []
    for p in cfg['products']:
        for tag, deb, rpm, info in select_releases(cfg, p, source, cache, require):
            rtag, name, signed = signed_rpm(cfg, p, tag, rpm, info, source, cache, work, rpmdb, fpr)
            rpms.append((rtag, name, signed))
            repo_name = p['repo'].split('/')[1]
            debs.append((repo_name, tag, p['deb_asset'], deb))
            listing.append({'package': p['package'], 'version': tag[1:], 'repo': p['repo'],
                            'deb': f'{a.github}/{p["repo"]}/releases/download/{tag}/{p["deb_asset"]}',
                            'deb_sha256': sha256(deb),
                            'rpm': f'{a.github}/{cfg["owner"]}/{cfg["packages_repo"]}/releases/download/{rtag}/{name}',
                            'rpm_sha256': sha256(signed)})

    build_dnf(cfg, rpms, a.out, work, a.github, fpr)
    build_apt(debs, a.out, work, fpr)

    with open(os.path.join(a.out, '_redirects'), 'w') as f:
        f.write('# apt: each package\'s Filename is pool/<repo>/<tag>/<asset>, a 302 to that release asset.\n')
        for p in cfg['products']:
            r = p['repo'].split('/')[1]
            f.write(f'/deb/pool/{r}/:tag/:file {a.github}/{cfg["owner"]}/{r}/releases/download/:tag/:file 302\n')
    pretty = ' '.join(fpr[i:i + 4] for i in range(0, 40, 4))
    values = {'SITE_URL': a.site_url, 'FINGERPRINT': pretty}
    for name in ('liberation-data.repo', 'liberation-data.sources', '_headers'):
        with open(os.path.join(a.setup, name + '.in')) as f:
            text = fill(f.read(), values)
        with open(os.path.join(a.out, name), 'w') as f:
            f.write(text)
    rows = ''.join(f'<tr><td><code>{html.escape(x["package"])}</code></td><td>{html.escape(x["version"])}</td></tr>\n'
                   for x in listing) or '<tr><td colspan="2">None yet.</td></tr>\n'
    with open(os.path.join(a.setup, 'index.html.in')) as f:
        page = fill(f.read(), {**values, 'SITE_URL_HTML': html.escape(a.site_url), 'PACKAGES': rows})
    with open(os.path.join(a.out, 'index.html'), 'w') as f:
        f.write(page)
    shutil.copyfile(a.public_key, os.path.join(a.out, 'liberation-data.asc'))
    with open(os.path.join(a.out, 'packages.json'), 'w') as f:
        json.dump({'fingerprint': fpr, 'packages': listing}, f, indent=1)
    note(f'Built {a.out}: ' + (', '.join(f'{x["package"]} {x["version"]}' for x in listing) or 'no packages yet'))


if __name__ == '__main__':
    main()
