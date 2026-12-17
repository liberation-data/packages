#!/usr/bin/env python3
"""Checks the live site from outside, as a client would:

- InRelease and Release.gpg verify against the public key; each index file InRelease lists has the size and SHA256
  it gives; repomd.xml.asc verifies repomd.xml, and primary.xml has the checksum repomd.xml gives.
- With --expect DIR (the site just built), the served InRelease and repomd.xml are DIR's: waits up to --wait seconds
  for a deployment to go live.
- Every package the indexes list is reachable: for apt, <site>/deb/<Filename> answers with redirects ending in a 200
  of the size Packages gives; for dnf, xml:base + href answers likewise with the size primary.xml gives. HEAD only:
  nothing is downloaded. --min-redirects (default 1) is how many redirects each must follow at least.

usage: verify-site.py --site-url URL --public-key keys/liberation-data.asc [--expect SITE] [--wait 300]
Needs gpg, gpgv and curl. A CA bundle for tests: CURL_CA_BUNDLE.
"""
import argparse
import gzip
import hashlib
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


def curl_get(url):
    r = subprocess.run(['curl', '-fsSL', '--retry', '2', '--proto', '=https', '--proto-redir', '=https', url],
                       capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f'GET {url}: curl exit {r.returncode}: {r.stderr.decode().strip()}')
    return r.stdout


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
    keyring = os.path.join(tmp, 'key.gpg')
    subprocess.run(['gpg', '--batch', '--yes', '--dearmor', '--output', keyring, a.public_key], check=True)

    want_inrelease = want_repomd = None
    if a.expect:
        want_inrelease = open(os.path.join(a.expect, 'deb/dists/stable/InRelease'), 'rb').read()
        want_repomd = open(os.path.join(a.expect, 'rpm/repodata/repomd.xml'), 'rb').read()
    deadline = time.time() + a.wait
    while True:
        try:
            inrelease = curl_get(f'{site}/deb/dists/stable/InRelease')
            repomd = curl_get(f'{site}/rpm/repodata/repomd.xml')
        except RuntimeError as e:
            inrelease = repomd = None
            print(e, flush=True)
        if inrelease is not None and (not a.expect or (inrelease == want_inrelease and repomd == want_repomd)):
            break
        if time.time() > deadline:
            fail(f'{site} doesn\'t serve the expected indexes after {a.wait}s')
            return finish()
        time.sleep(10)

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
    signed = subprocess.run(['gpg', '--batch', '--decrypt', p], capture_output=True).stdout.decode()
    if signed.strip() != release.decode().strip():
        fail('InRelease and Release differ')
    entries = re.findall(r'^ ([0-9a-f]{64})\s+(\d+)\s+(\S+)$', signed.split('SHA256:', 1)[-1], re.M)
    if not any(n == 'main/binary-amd64/Packages' for _, _, n in entries):
        fail('InRelease lists no main/binary-amd64/Packages')
    packages = b''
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
    prim = root.find("r:data[@type='primary']", ns)
    href = prim.find('r:location', ns).get('href')
    want = prim.find('r:checksum', ns).text
    body = curl_get(f'{site}/rpm/{href}')
    if hashlib.new(prim.find('r:checksum', ns).get('type'), body).hexdigest() != want:
        fail('primary.xml doesn\'t match repomd.xml')
    primary = ET.fromstring(gzip.decompress(body) if href.endswith('.gz') else body)
    for pkg in primary.findall('c:package', ns):
        loc = pkg.find('c:location', ns)
        base = loc.get('{http://www.w3.org/XML/1998/namespace}base') or loc.get('xml:base') or f'{site}/rpm/'
        size = int(pkg.find('c:size', ns).get('package'))
        name = pkg.find('c:name', ns).text
        ver = pkg.find('c:version', ns).get('ver')
        n, status, length = curl_head_chain(base.rstrip('/') + '/' + loc.get('href'))
        print(f'dnf {name} {ver}: {n} redirect(s), {status}, {length} bytes', flush=True)
        if not (status == 200 and length == size and n >= a.min_redirects):
            fail(f'dnf {name} {ver}: {loc.get("href")} is not reachable as listed')
    return finish()


def finish():
    if failures:
        print(f'{len(failures)} problem(s)', flush=True)
        sys.exit(1)
    print('The site checks out.', flush=True)


if __name__ == '__main__':
    main()
