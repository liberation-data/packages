#!/usr/bin/env python3
"""The differential check for test/e2e.sh: what apt and dnf themselves read from the published, signed site is
exactly the records sign-index checked (records.json), no package more or less and no field other.

sign-index writes the indexes and never parses them, so this is where an index is read back, by the clients that
matter: `apt-cache show` on an Ubuntu client and `dnf repoquery` on Fedora (dnf5) and EL9 (dnf4) clients, run by
e2e.sh, whose output this compares with the records:
- apt: one stanza a record, with the record's Package, Version, Architecture, Installed-Size, Size, SHA256 and
  relations, the Filename pool/<repo>/v<version>/<deb asset>, and no field but those, Maintainer and Description;
- dnf: one package a record, its name, epoch, version, release, arch and location (<github>/<owner>/<packages_repo>/
  releases/download/<package>-v<version>/<file>: dnf5 shows it whole, xml:base and all; a dnf that shows only the href
  must show exactly its href), and exactly the record's requires, provides, obsoletes and conflicts.

  differential.py --config test/products.toml --github URL --records RECORDS --apt APT-CACHE-SHOW [--dnf DNF-DUMP ...]
A dnf dump is e2e.sh's: for each package, a line `== <name> <epoch> <version> <release> <arch> <location>`, then
`-- requires`, `-- provides`, `-- obsoletes` and `-- conflicts` each followed by repoquery's lines.
"""
import argparse
import json
import re
import sys
import tomllib

APT_FREE = {'Maintainer', 'Description', 'Description-md5'}  # fixed text, not from the package
DNF_RELATIONS = ('requires', 'provides', 'obsoletes', 'conflicts')
RELATIONS = ('Pre-Depends', 'Depends', 'Recommends', 'Provides', 'Conflicts', 'Breaks', 'Replaces')


def apt_expected(cfg, x):
    """The stanza apt must show for a record: {field: value}."""
    d = x['deb']
    p = next(p for p in cfg['product'] if p['package'] == x['package'])
    want = {'Package': d['Package'], 'Version': d['Version'], 'Architecture': d['Architecture'],
            'Installed-Size': str(d['Installed-Size']), 'Size': str(d['Size']), 'SHA256': d['SHA256'],
            'Filename': f'pool/{p["repo"].split("/")[1]}/v{x["version"]}/{p["deb_asset"]}'}
    want.update({k: ', '.join(d[k]) for k in RELATIONS if d[k]})
    return want


def apt_stanzas(text):
    """apt-cache show's stanzas as {field: value}, continuation lines joined."""
    stanzas = []
    for block in re.split(r'\n\s*\n', text.strip()):
        fields, last = {}, None
        for line in block.splitlines():
            if line[:1] in (' ', '\t') and last:
                fields[last] += '\n' + line
            elif ':' in line:
                last, _, v = line.partition(':')
                fields[last] = v.strip()
        stanzas.append(fields)
    return [s for s in stanzas if s]


def dnf_packages(text):
    """A dnf dump as {nevra line: {relation: set}}."""
    pkgs, cur, part = {}, None, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('== '):
            cur, part = line[3:], None
            pkgs[cur] = {k: set() for k in DNF_RELATIONS}
        elif line[3:] in DNF_RELATIONS and line.startswith('-- '):
            part = line[3:]
        elif line and cur and part:
            pkgs[cur][part].add(line)
    return pkgs


def dnf_expected(cfg, github, x, whole):
    r = x['rpm']
    file = f'{r["name"]}-{r["version"]}-{r["release"]}.{r["arch"]}.rpm'
    href = f'{cfg["packages_repo"]}/releases/download/{x["package"]}-v{x["version"]}/{file}'
    location = f'{github}/{cfg["owner"]}/{href}' if whole else href
    return (f'{r["name"]} {r["epoch"]} {r["version"]} {r["release"]} {r["arch"]} {location}',
            {k: set(r[k]) for k in DNF_RELATIONS})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', required=True)
    ap.add_argument('--github', required=True)
    ap.add_argument('--records', required=True)
    ap.add_argument('--apt', required=True)
    ap.add_argument('--dnf', action='append', default=[])
    a = ap.parse_args()
    with open(a.config, 'rb') as f:
        cfg = tomllib.load(f)
    with open(a.records) as f:
        records = json.load(f)['records']
    problems = []
    with open(a.apt) as f:
        got = apt_stanzas(f.read())
    want = [apt_expected(cfg, x) for x in records]
    for s in got:
        mine = {k: v for k, v in s.items() if k not in APT_FREE}
        if mine not in want:
            problems.append(f'apt shows a stanza no record gives: {mine}')
    for w in want:
        if sum(1 for s in got if {k: v for k, v in s.items() if k not in APT_FREE} == w) != 1:
            problems.append(f'apt does not show {w["Package"]} {w["Version"]} exactly once, as recorded')
    print(f'apt: {len(got)} stanza(s) for {len(want)} record(s)')
    for path in a.dnf:
        with open(path) as f:
            got = dnf_packages(f.read())
        whole = all(' https://' in k for k in got)
        want = dict(dnf_expected(cfg, a.github, x, whole) for x in records)
        if got != want:
            problems.append(f'{path}: dnf reads {got}, not the records\' {want}')
        print(f'{path}: {len(got)} package(s) for {len(want)} record(s), location {"whole" if whole else "href"}')
    for p in problems:
        print(f'FAIL {p}')
    if problems:
        sys.exit(1)
    print('The clients read exactly the records.')


if __name__ == '__main__':
    main()
