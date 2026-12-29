#!/usr/bin/env python3
"""Checks the live site from outside, as a client would:

- <slug>.asc (the --public-key file's name), the key users install, is the public key byte for byte.
- InRelease and Release.gpg verify against the public key; each index file InRelease lists has the size and SHA256
  it gives; repomd.xml.asc verifies repomd.xml, and every file repomd.xml lists (primary, filelists, other) has the
  checksum it gives: dnf fetches filelists too, so one that doesn't match breaks it as surely as primary.
- With --expect DIR (the site just built), every index the clients read is DIR's, byte for byte: InRelease, Release,
  Release.gpg and each file InRelease lists; repomd.xml, repomd.xml.asc and each file repomd.xml lists. It waits up to
  --wait seconds for all of them at once, as just after a deployment a cache may still serve an old copy of one beside
  the new ones; the checks below then read the copies that matched.
- Every package the indexes list is reachable: for apt, <site>/deb/<Filename> answers with redirects ending in a 200
  of the size Packages gives; for dnf, xml:base + href answers likewise with the size primary.xml gives. HEAD only:
  nothing is downloaded. --min-redirects (default 1) is how many redirects each must follow at least.
- index.html names only published packages: each package its install, downgrade and "For the others" lines name is
  one packages.json, Packages and primary.xml all list, and a version it names (apt install name=version) is one
  Packages lists for it. The page is read as a browser shows it: tags dropped, entities decoded.

usage: verify-site.py --site-url URL --public-key keys/liberation-data.asc [--expect SITE] [--wait 300]
Needs gpg, gpgv and curl. A CA bundle for tests: CURL_CA_BUNDLE. gpg runs in a GNUPGHOME of its own, never the
caller's, and its agent is stopped on the way out, so no gpg-agent outlives the check.
"""
import argparse
import gzip
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

failures = []


def fail(msg):
    print(f'::error::{msg}', flush=True)
    failures.append(msg)


# What --expect waited for, by URL: the copies that matched, so the checks read the same ones (wait_for).
matched = {}


def curl_get(url):
    if url in matched:
        return matched[url]
    r = subprocess.run(['curl', '-fsSL', '--retry', '2', '--proto', '=https', '--proto-redir', '=https', url],
                       capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f'GET {url}: curl exit {r.returncode}: {r.stderr.decode().strip()}')
    return r.stdout


def expected_indexes(expect):
    """The index files the clients read, as paths in the site, from the site just built: apt's InRelease, Release,
    Release.gpg and each file InRelease lists; dnf's repomd.xml, repomd.xml.asc and each file repomd.xml lists."""
    apt = 'deb/dists/stable'
    paths = [f'{apt}/InRelease', f'{apt}/Release', f'{apt}/Release.gpg']
    release = open(os.path.join(expect, apt, 'Release'), 'rb').read().decode()
    paths += [f'{apt}/{n}' for n in re.findall(r'^ [0-9a-f]{64}\s+\d+\s+(\S+)$', release.split('SHA256:', 1)[-1], re.M)]
    paths += ['rpm/repodata/repomd.xml', 'rpm/repodata/repomd.xml.asc']
    root = ET.fromstring(open(os.path.join(expect, 'rpm/repodata/repomd.xml'), 'rb').read())
    ns = {'r': 'http://linux.duke.edu/metadata/repo'}
    paths += ['rpm/' + d.find('r:location', ns).get('href') for d in root.findall('r:data', ns)]
    return [p for p in paths if os.path.isfile(os.path.join(expect, p))]


def wait_for(site, expect):
    """None once the site serves every index of [expect] as it is there, keeping those copies (matched); else the paths
    it doesn't serve so yet."""
    got, missing = {}, []
    for path in expected_indexes(expect):
        url = f'{site}/{path}'
        try:
            body = subprocess.run(['curl', '-fsSL', '--retry', '2', '--proto', '=https', '--proto-redir', '=https',
                                   url], capture_output=True, check=True).stdout
        except subprocess.CalledProcessError:
            body = None
        if body == open(os.path.join(expect, path), 'rb').read():
            got[url] = body
        else:
            missing.append(path)
    if missing:
        print(f'not yet as built: {", ".join(missing)}', flush=True)
        return missing
    matched.update(got)
    return None


def curl_head_chain(url):
    """Follows redirects with HEAD: (number of redirects, final status, final content-length)."""
    r = subprocess.run(['curl', '-sSIL', '--max-redirs', '6', '--proto', '=https', '--proto-redir', '=https', url],
                       capture_output=True, text=True)
    blocks = [b for b in re.split(r'\r?\n\r?\n', r.stdout.strip()) if b.strip()]
    if r.returncode != 0 or not blocks:
        return -1, 0, -1
    status = [int(b.split()[1]) for b in blocks]
    length = -1
    for line in blocks[-1].splitlines():
        if line.lower().startswith('content-length:'):
            length = int(line.split(':', 1)[1])
    return len(blocks) - 1, status[-1], length


def gpg_out(home, *args):
    return subprocess.run(['gpg', '--homedir', home, '--batch', *args], capture_output=True)


def gpgv(keyring, sig, data=None):
    cmd = ['gpgv', '--keyring', keyring, sig] + ([data] if data else [])
    return subprocess.run(cmd, capture_output=True).returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--site-url', required=True)
    ap.add_argument('--public-key', required=True)
    ap.add_argument('--expect')
    ap.add_argument('--wait', type=int, default=300)
    ap.add_argument('--min-redirects', type=int, default=1)
    a = ap.parse_args()
    site = a.site_url.rstrip('/')
    tmp = tempfile.mkdtemp(prefix='verify-site-')
    home = os.path.join(tmp, 'gnupg')
    os.mkdir(home, 0o700)
    try:
        return check_site(a, site, tmp, home)
    finally:
        subprocess.run(['gpgconf', '--homedir', home, '--kill', 'all'], capture_output=True)


def check_site(a, site, tmp, home):
    keyring = os.path.join(tmp, 'key.gpg')
    if gpg_out(home, '--yes', '--dearmor', '--output', keyring, a.public_key).returncode != 0:
        raise RuntimeError(f'gpg could not read {a.public_key}')

    deadline = time.time() + a.wait
    while True:
        missing = wait_for(site, a.expect) if a.expect else None
        if missing is None:
            try:
                inrelease = curl_get(f'{site}/deb/dists/stable/InRelease')
                repomd = curl_get(f'{site}/rpm/repodata/repomd.xml')
                break
            except RuntimeError as e:
                print(e, flush=True)
                missing = ['deb/dists/stable/InRelease or rpm/repodata/repomd.xml']
        if time.time() > deadline:
            fail(f'{site} doesn\'t serve the expected indexes after {a.wait}s: {", ".join(missing)}')
            return finish()
        time.sleep(10)

    # The site serves the key under the name the repository's own file has: keys/<slug>.asc as <slug>.asc.
    key_name = os.path.basename(a.public_key)
    with open(a.public_key, 'rb') as f:
        if curl_get(f'{site}/{key_name}') != f.read():
            fail(f'{key_name} is not the public key')

    # apt
    p = os.path.join(tmp, 'InRelease')
    open(p, 'wb').write(inrelease)
    if not gpgv(keyring, p):
        fail('InRelease does not verify against the key')
    release = curl_get(f'{site}/deb/dists/stable/Release')
    rp, rs = os.path.join(tmp, 'Release'), os.path.join(tmp, 'Release.gpg')
    open(rp, 'wb').write(release)
    open(rs, 'wb').write(curl_get(f'{site}/deb/dists/stable/Release.gpg'))
    if not gpgv(keyring, rs, rp):
        fail('Release.gpg does not verify Release')
    signed = gpg_out(home, '--decrypt', p).stdout.decode()
    if signed.strip() != release.decode().strip():
        fail('InRelease and Release differ')
    entries = re.findall(r'^ ([0-9a-f]{64})\s+(\d+)\s+(\S+)$', signed.split('SHA256:', 1)[-1], re.M)
    if not any(n == 'main/binary-amd64/Packages' for _, _, n in entries):
        fail('InRelease lists no main/binary-amd64/Packages')
    packages = b''
    apt, dnf_names = set(), set()
    for digest, size, name in entries:
        body = curl_get(f'{site}/deb/dists/stable/{name}')
        if len(body) != int(size) or hashlib.sha256(body).hexdigest() != digest:
            fail(f'deb/dists/stable/{name} doesn\'t match InRelease')
        if name == 'main/binary-amd64/Packages':
            packages = body
    for stanza in packages.decode().split('\n\n'):
        f = dict(re.findall(r'^([A-Za-z0-9-]+): (.*)$', stanza, re.M))
        if 'Filename' not in f:
            continue
        apt.add((f['Package'], f['Version']))
        n, status, length = curl_head_chain(f'{site}/deb/{f["Filename"]}')
        ok = status == 200 and length == int(f['Size']) and n >= a.min_redirects
        print(f'apt {f["Package"]} {f["Version"]}: {n} redirect(s), {status}, {length} bytes', flush=True)
        if not ok:
            fail(f'apt {f["Package"]} {f["Version"]}: {f["Filename"]} is not reachable as listed')

    # dnf
    mp, ms = os.path.join(tmp, 'repomd.xml'), os.path.join(tmp, 'repomd.xml.asc')
    open(mp, 'wb').write(repomd)
    open(ms, 'wb').write(curl_get(f'{site}/rpm/repodata/repomd.xml.asc'))
    if not gpgv(keyring, ms, mp):
        fail('repomd.xml.asc does not verify repomd.xml')
    ns = {'r': 'http://linux.duke.edu/metadata/repo', 'c': 'http://linux.duke.edu/metadata/common'}
    root = ET.fromstring(repomd)
    primary = None
    for data in root.findall('r:data', ns):
        kind, href = data.get('type'), data.find('r:location', ns).get('href')
        checksum = data.find('r:checksum', ns)
        body = curl_get(f'{site}/rpm/{href}')
        if hashlib.new(checksum.get('type'), body).hexdigest() != checksum.text:
            fail(f'{kind} doesn\'t match repomd.xml')
        if kind == 'primary':
            primary = ET.fromstring(gzip.decompress(body) if href.endswith('.gz') else body)
    if primary is None:
        fail('repomd.xml lists no primary')
        return finish()
    for pkg in primary.findall('c:package', ns):
        loc = pkg.find('c:location', ns)
        base = loc.get('{http://www.w3.org/XML/1998/namespace}base') or loc.get('xml:base') or f'{site}/rpm/'
        size = int(pkg.find('c:size', ns).get('package'))
        name = pkg.find('c:name', ns).text
        dnf_names.add(name)
        ver = pkg.find('c:version', ns).get('ver')
        n, status, length = curl_head_chain(base.rstrip('/') + '/' + loc.get('href'))
        print(f'dnf {name} {ver}: {n} redirect(s), {status}, {length} bytes', flush=True)
        if not (status == 200 and length == size and n >= a.min_redirects):
            fail(f'dnf {name} {ver}: {loc.get("href")} is not reachable as listed')
    check_front_page(site, apt, dnf_names)
    return finish()


# The commands and the "For the others" line, in index.html's text: (package, version or None) for each package named.
# The apt line's first install, `apt install -y curl`, is curl from the distribution (a fresh Ubuntu has none), not a
# package of this site: exactly `apt install -y curl && ` is passed over; any other command naming curl (dnf's, a
# downgrade, one ending the line or followed by anything but `&& `) is checked as usual.
COMMAND = re.compile(r'\b(?!apt install -y curl && )(?:dnf|apt) (?:install|downgrade) (?:--\S+ )*([^\s&=,]+)'
                     r'(?:=([^\s&,]+))?')
OTHERS = re.compile(r'For the others, install (.*?) instead, or as well\.', re.S)


def named_on_page(page):
    text = html.unescape(re.sub(r'<[^>]*>', '', page))
    named = [(n, v or None) for n, v in COMMAND.findall(text)]
    for line in OTHERS.findall(text):
        named += [(n, None) for n in re.split(r',\s*', line.strip())]
    return named


def check_front_page(site, apt, dnf_names):
    """Every package index.html tells people to install is one the site serves: a command naming a package not
    published fails for everyone who copies it. apt: {(Package, Version)} as Packages lists them."""
    listed = {x['package'] for x in json.loads(curl_get(f'{site}/packages.json'))['packages']}
    served = listed & {n for n, _ in apt} & dnf_names
    for name, version in named_on_page(curl_get(f'{site}/index.html').decode()):
        if name not in served:
            fail(f'index.html names {name}, which packages.json, Packages and primary.xml don\'t all list')
        elif version and (name, version) not in apt:
            fail(f'index.html names {name} {version}, which Packages doesn\'t list')


def finish():
    if failures:
        print(f'{len(failures)} problem(s)', flush=True)
        sys.exit(1)
    print('The site checks out.', flush=True)


if __name__ == '__main__':
    main()
