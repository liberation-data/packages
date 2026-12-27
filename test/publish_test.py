#!/usr/bin/env python3
"""Unit tests for scripts/publish.py's checks that need no packaging tools: the digest check on every download, the
installed-by-package marker, the rpm header checks, which releases a run picks (and when a dispatched one fails it),
finding an already signed rpm on GitHub (a stub gh), products.toml's checks, sign-index's strict reading of
records.json, its policy and GitHub checks, the indexes it writes (read back, they give exactly the records), and where
publish.yml's jobs put the artifacts they download. (test/e2e.sh drives the rest with real packages and clients.)

  python3 -I test/publish_test.py
"""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location(
    'publish', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts', 'publish.py'))
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)
spec = importlib.util.spec_from_file_location(
    'verify_site', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts', 'verify-site.py'))
verify_site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_site)


class Source:
    """Serves fixed bytes for any asset, counting fetches."""

    def __init__(self, data):
        self.data, self.fetches = data, 0

    def fetch(self, asset, dest):
        self.fetches += 1
        with open(dest, 'wb') as f:
            f.write(self.data)


def assert_dies(test, why, fn, *args):
    """fn(*args) stops the run (publish.die), saying `why`."""
    with test.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            fn(*args)
        finally:
            test.assertIn(why, err.getvalue())


class Download(unittest.TestCase):
    def setUp(self):
        self.cache = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.cache)
        self.data = b'package bytes'
        self.digest = 'sha256:' + hashlib.sha256(self.data).hexdigest()

    def test_matching_digest_is_cached_and_reused(self):
        src = Source(self.data)
        asset = {'digest': self.digest, 'uploaded': True}
        path = publish.download(src, asset, self.cache, 'x')
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), self.data)
        self.assertEqual(publish.download(src, asset, self.cache, 'x'), path)
        self.assertEqual(src.fetches, 1)

    def test_other_bytes_than_the_digest_are_refused_and_not_kept(self):
        with self.assertRaisesRegex(publish.Check, 'is not the release'):
            publish.download(Source(b'tampered'), {'digest': self.digest, 'uploaded': True}, self.cache, 'x')
        self.assertEqual(os.listdir(self.cache), [])

    def test_no_digest_or_not_uploaded_is_refused_unfetched(self):
        for asset in ({'digest': None, 'uploaded': True}, {'digest': 'sha1:' + 'a' * 40, 'uploaded': True},
                      {'digest': self.digest, 'uploaded': False}):
            src = Source(self.data)
            with self.assertRaisesRegex(publish.Check, 'no sha256 digest'):
                publish.download(src, asset, self.cache, 'x')
            self.assertEqual(src.fetches, 0)


class Marker(unittest.TestCase):
    paths = ['/opt/App Name', '/opt/App Name/app', '/usr/share/app', '/usr/share/app/installed-by-package']

    def check(self, text, manager='dnf'):
        publish.check_marker(publish.parse_marker(text, 'x'), manager, 'app', self.paths, 'x')

    def test_good_marker(self):
        self.check('# comment\nmanager=dnf\npackage=app\nprefix=/opt/App Name/\n')

    def test_refusals(self):
        for text, manager, why in (
                ('manager=apt\npackage=app\nprefix=/opt/App Name', 'dnf', 'manager='),
                ('manager=dnf\npackage=other\nprefix=/opt/App Name', 'dnf', 'package='),
                ('manager=dnf\npackage=app\nprefix=/opt/Elsewhere', 'dnf', 'prefix='),
                ('manager=dnf\npackage=app\nprefix=opt/App Name', 'dnf', 'prefix='),
                ('manager=dnf\npackage=app\nprefix=/', 'dnf', 'prefix='),
                ('manager=dnf\npackage=app', 'dnf', 'prefix='),
                ('manager=dnf\njunk', 'dnf', 'not key=value')):
            with self.subTest(text=text), self.assertRaisesRegex(publish.Check, why):
                self.check(text, manager)


class InspectRpm(unittest.TestCase):
    """inspect_rpm's header checks, with rpm's answers stubbed: each must be a Check (the release is skipped), never a
    die or a traceback later, when signing, that would stop every product's publish."""

    def inspect(self, release='1', obsoletes='', identity='a' * 64 + ' ' + 'b' * 64, epoch='(none)'):
        answers = {'%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{EPOCH}\\n': f'app\n1.0.0\n{release}\nx86_64\n{epoch}\n',
                   '[%{OBSOLETENAME}\\n]': obsoletes, '%{SHA256HEADER} %{PAYLOADDIGEST}': identity}
        real = publish.rpm_query
        publish.rpm_query = lambda path, fmt: answers[fmt]
        self.addCleanup(setattr, publish, 'rpm_query', real)
        return publish.inspect_rpm('x.rpm', {'package': 'app', 'obsoletes': frozenset({'old-app'})}, '1.0.0', 'x')

    def test_release_that_makes_an_unusable_asset_name_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'not a usable asset name'):
            self.inspect(release='1+git~x')

    def test_obsoleting_another_package_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'obsoletes other-product'):
            self.inspect(obsoletes='app\nold-app\nother-product\n')

    def test_obsoleting_a_former_name_products_toml_lists_passes_this_check(self):
        with self.assertRaisesRegex(publish.Check, 'no SHA256 header digest'):  # past the obsoletes check, to the next
            self.inspect(obsoletes='app\nold-app\n', identity='(none) (none)')

    def test_no_header_digest_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'no SHA256 header digest'):
            self.inspect(identity='(none) (none)')

    def test_an_epoch_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'has an epoch'):
            self.inspect(epoch='1')

    def test_line_break_in_a_header_field_is_a_check(self):
        # rpm prints header strings as they are, and a crafted header may hold a line break.
        with self.assertRaisesRegex(publish.Check, 'line break'):
            self.inspect(release='1\n\n2')


class SelectReleases(unittest.TestCase):
    """Which releases a run picks, and when the release a dispatch names makes the run fail; downloads and package
    checks stubbed (a release whose rpm asset is named 'bad' fails its check)."""

    def setUp(self):
        stubs = {'download': lambda source, asset, cache, label: asset['url'],
                 'inspect_deb': lambda path, product, version, label: None,
                 'inspect_rpm': self.inspect_rpm, 'inspect_record': lambda *a: None}
        for name, fn in stubs.items():
            self.addCleanup(setattr, publish, name, getattr(publish, name))
            setattr(publish, name, fn)

    @staticmethod
    def inspect_rpm(path, product, version, label):
        if path == 'bad':
            raise publish.Check(f'{label}: bad')
        return {}

    def select(self, releases, require_tag=None, exclude=()):
        product = {'package': 'app', 'repo': 'o/app', 'deb_asset': 'a.deb', 'rpm_asset': 'a.rpm',
                   'exclude': set(exclude), 'tags': (), 'gate': ()}
        source = type('S', (), {'releases': lambda self, repo: releases})()
        require = {'package': 'app', 'repo': 'o/app', 'tag': require_tag} if require_tag else None
        return [c[0] for c in publish.select_releases({'keep': 2}, product, source, 'cache', require)]

    @staticmethod
    def rel(tag, full=True, rpm='ok'):
        return {'tag': tag, 'full': full, 'assets': {'a.deb': {'url': 'deb'}, 'a.rpm': {'url': rpm}}}

    def test_newest_full_passing_releases_by_version_not_string(self):
        releases = [self.rel('v0.9.0'), self.rel('v0.10.0'), self.rel('v0.11.0', rpm='bad'), self.rel('v1.0.0', full=False),
                    self.rel('v0.10.1-rc1'), self.rel('v0.8.0')]
        self.assertEqual(self.select(releases, exclude=['v0.9.0']), ['v0.10.0', 'v0.8.0'])

    def test_package_metadata_that_isnt_utf8_skips_the_release(self):
        # dpkg-deb and rpm print header strings as they are; out() decodes them as UTF-8. A crafted byte must skip
        # the release (a warning), not end the run with a traceback that stops every product's publish.
        latin1 = [sys.executable, '-I', '-c', 'import sys; sys.stdout.buffer.write(b"caf\\xe9")']
        publish.inspect_rpm = lambda path, product, version, label: publish.out(latin1) if path == 'latin1' else {}
        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(self.select([self.rel('v1.0.0'), self.rel('v1.1.0', rpm='latin1')]), ['v1.0.0'])
        self.assertIn('v1.1.0: a package is not readable', log.getvalue())
        assert_dies(self, 'not readable', self.select, [self.rel('v1.1.0', rpm='latin1')], 'v1.1.0')

    def test_required_release_refusals_fail_the_run(self):
        for releases, tag, exclude, why in (
                ([self.rel('v1.0.0', full=False)], 'v1.0.0', (), 'no full release'),
                ([self.rel('v1.0.0')], 'v1.0.0', ['v1.0.0'], 'excluded'),
                ([self.rel('v1.0.0', rpm='bad')], 'v1.0.0', (), 'bad'),
                ([self.rel('v1.0.0'), self.rel('v1.1.0'), self.rel('v1.2.0')], 'v1.0.0', (), 'not among the 2 newest')):
            with self.subTest(why=why):
                assert_dies(self, why, self.select, releases, tag, exclude)


def stub_gh(test, answers):
    """A gh on PATH that answers each call by the first key of `answers` (a path, with --paginate --slurp for a list)
    found in its arguments: (stdout, stderr, exit code). Returns the file its calls are logged in, one a line."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    with open(os.path.join(d, 'answers.json'), 'w') as f:
        json.dump(answers, f)
    with open(os.path.join(d, 'gh'), 'w') as f:
        f.write(f"""#!{sys.executable} -I
import json, sys
args = ' '.join(sys.argv[1:])
open({os.path.join(d, 'calls')!r}, 'a').write(args + '\\n')
answers = json.load(open({os.path.join(d, 'answers.json')!r}))
out, err, rc = next(v for k, v in answers.items() if k in args)
sys.stdout.write(out); sys.stderr.write(err); sys.exit(rc)
""")
    os.chmod(os.path.join(d, 'gh'), 0o755)
    path = os.environ['PATH']
    test.addCleanup(os.environ.__setitem__, 'PATH', path)
    os.environ['PATH'] = d + os.pathsep + path
    return os.path.join(d, 'calls')


def gh_asset(name, state='uploaded', n=0):
    return {'name': name, 'state': state, 'browser_download_url': f'u{n}', 'digest': 'sha256:' + 'a' * 64, 'size': 7}


class SignedAsset(unittest.TestCase):
    """GitHubSource.signed_asset, with a stub gh on PATH: an asset not fully uploaded or a release GitHub says is not
    found means "sign it now"; any other gh failure stops the run, so an API outage never leads to signing again. The
    release's assets are read from its own assets list, every page of it."""

    def asset(self, stdout, stderr='', rc=0, assets=None):
        pages = assets if assets is not None else [[gh_asset('other.rpm'), gh_asset('app.rpm')]]
        stub_gh(self, {'--paginate --slurp repos/o/packages/releases/5/assets?per_page=100': [json.dumps(pages), '', 0],
                       'repos/o/packages/releases/tags/app-v1.0.0': [stdout, stderr, rc]})
        return publish.GitHubSource().signed_asset('o/packages', 'app-v1.0.0', 'app.rpm')

    def test_uploaded_asset(self):
        self.assertEqual(self.asset('{"id": 5}'), {'url': 'u0', 'digest': 'sha256:' + 'a' * 64, 'size': 7,
                                                   'uploaded': True})

    def test_asset_past_the_first_page(self):
        pages = [[gh_asset(f'x{i}.rpm') for i in range(100)], [gh_asset('app.rpm', n=1)]]
        self.assertEqual(self.asset('{"id": 5}', assets=pages)['url'], 'u1')

    def test_no_asset_yet(self):
        self.assertIsNone(self.asset('{"id": 5}', assets=[[gh_asset('app.rpm', 'starter')]]))
        self.assertIsNone(self.asset('', 'gh: Not Found (HTTP 404)', 1))

    def test_other_failure_stops_the_run(self):
        assert_dies(self, 'reading o/packages release app-v1.0.0', self.asset, '', 'HTTP 502: Bad Gateway', 1)


class Releases(unittest.TestCase):
    """GitHubSource.releases reads every page of releases, and a release's assets, every page of them, only when
    first used: so neither a repository with more than 100 releases nor a release with more than 100 assets loses one."""

    def test_every_page(self):
        rel = [[{'id': i, 'tag_name': f'v0.0.{i}', 'draft': False, 'prerelease': i == 1} for i in range(100)],
               [{'id': 100, 'tag_name': 'v1.0.0', 'draft': False, 'prerelease': False}]]
        assets = [[gh_asset(f'x{i}') for i in range(100)], [gh_asset('app.deb', n=1)]]
        calls = stub_gh(self, {'releases/100/assets': [json.dumps(assets), '', 0],
                               '--paginate --slurp repos/o/app/releases?per_page=100': [json.dumps(rel), '', 0]})
        got = publish.GitHubSource().releases('o/app')
        self.assertEqual(len(got), 101)
        self.assertEqual((got[1]['full'], got[100]['tag'], got[100]['full']), (False, 'v1.0.0', True))
        with open(calls) as f:
            self.assertEqual(len(f.read().splitlines()), 1)  # no asset list read yet
        self.assertEqual(got[100]['assets']['app.deb']['url'], 'u1')
        self.assertEqual(len(got[100]['assets']), 101)
        with open(calls) as f:
            self.assertEqual(len(f.read().splitlines()), 2)  # read once


class Planned(unittest.TestCase):
    """The keyed sign-rpms step trusts the plan only for its choice of releases: each must be a full, listed release
    within `keep`, whose assets have the digests GitHub gives, or nothing is signed."""

    cfg = {'keep': 1, 'products': [{'package': 'app', 'repo': 'o/app', 'deb_asset': 'a.deb', 'rpm_asset': 'a.rpm',
                                    'exclude': set(), 'tags': (), 'gate': ()}]}

    @staticmethod
    def source(full=True):
        assets = {'a.deb': {'digest': 'sha256:' + 'd' * 64, 'uploaded': True},
                  'a.rpm': {'digest': 'sha256:' + 'r' * 64, 'uploaded': True}}
        rels = [{'tag': 'v1.0.0', 'full': full, 'assets': assets}, {'tag': 'v0.9.0', 'full': True, 'assets': assets}]
        return type('S', (), {'releases': lambda self, repo: rels})()

    @staticmethod
    def plan(**changes):
        r = {'package': 'app', 'repo': 'o/app', 'tag': 'v1.0.0', 'deb_sha256': 'd' * 64, 'rpm_sha256': 'r' * 64,
             'rpm_file': 'app-1.0.0-1.x86_64.rpm', **changes}
        return {'releases': [r]}

    def test_good(self):
        self.assertEqual([r['tag'] for _, r, _ in publish.planned(self.cfg, self.plan(), self.source())], ['v1.0.0'])

    def test_refusals(self):
        two = self.plan()
        two['releases'].append({**two['releases'][0], 'tag': 'v0.9.0', 'rpm_file': 'app-0.9.0-1.x86_64.rpm'})
        for plan, source, why in (
                (self.plan(rpm_sha256='0' * 64), self.source(), 'a.rpm: its digest is not the plan'),
                (self.plan(), self.source(full=False), 'is not a full release'),
                (two, self.source(), 'more than 1 releases'),
                (self.plan(rpm_file='app-1.0.0-1.x86_64.rpm/../x.rpm'), self.source(), 'rpm file name')):
            with self.subTest(why=why):
                assert_dies(self, why, publish.planned, self.cfg, plan, source)


class LoadConfig(unittest.TestCase):
    """products.toml refusals: above all, a repo outside `owner`, which the apt redirects and xml:base assume."""

    head = ('owner = "o"\npackages_repo = "packages"\nkeep = 3\n'
            '[site]\nname = "Example"\nslug = "example"\nurl = "https://packages.example.com"\n')
    product = '[[product]]\npackage = "app"\nrepo = "o/app"\ndeb_asset = "app.deb"\nrpm_asset = "app.rpm"\n'
    good = head + product

    def load(self, text):
        with tempfile.NamedTemporaryFile('w', suffix='.toml', delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        return publish.load_config(f.name)

    def test_good(self):
        self.assertEqual(self.load(self.good)['products'][0]['repo'], 'o/app')

    def test_refusals(self):
        twice = self.good + self.product.replace('"app"', '"app2"')
        for text, why in (
                (self.good.replace('repo = "o/app"', 'repo = "other/app"'), 'must be o/<name>'),
                (self.good.replace('repo = "o/app"', 'repo = "o/app/x"'), 'must be o/<name>'),
                (self.good.replace('"app.deb"', '"../app.deb"'), 'asset name'),
                (self.good.replace('"app.rpm"', '"app.deb"'), 'must end'),
                (self.good.replace('"app"', '"App"', 1), 'not a valid package name'),
                (self.good.replace('keep = 3', 'keep = 0'), 'keep must be'),
                (self.good + 'exclude = ["1.0.0"]\n', 'exclude must be'),
                (self.good + 'obsoletes = ["app"]\n', 'obsoletes must be'),
                (self.good + 'obsoletes = ["Old App"]\n', 'obsoletes must be'),
                (self.good + 'obsoletes = ["app2"]\n' + self.product.replace('"app"', '"app2"').replace('o/app', 'o/app2'),
                 'a product of this repository'),
                (self.good + 'obsoletes = ["old"]\n' + self.product.replace('"app"', '"app2"').replace('o/app', 'o/app2')
                 + 'obsoletes = ["old"]\n', "another product's too"),
                (twice, 'their tags could match the same release'),
                (self.good + self.product, 'listed once'),
                (self.good.replace('[site]', '[place]'), 'needs a [site] table'),
                (self.good.replace('slug = "example"', 'slug = "../x"'), 'site.slug'),
                (self.good.replace('name = "Example"', 'name = "<b>"'), 'site.name'),
                (self.good.replace('https://packages.example.com', 'http://packages.example.com'), 'site.url'),
                (self.good.replace('https://packages.example.com', 'https://p.example.com/x'), 'site.url')):
            with self.subTest(why=why):
                assert_dies(self, why, self.load, text)


CFG = {'owner': 'o', 'packages_repo': 'packages', 'keep': 2, 'name': 'Example', 'slug': 'example',
       'url': 'https://packages.example.com',
       'products': [{'package': 'app', 'repo': 'o/app', 'deb_asset': 'app.deb', 'rpm_asset': 'app.rpm', 'exclude': set(),
                     'obsoletes': frozenset({'old-app'}), 'tags': (), 'gate': ()},
                    {'package': 'kit', 'repo': 'o/kit', 'deb_asset': 'kit.deb', 'rpm_asset': 'kit.rpm',
                     'exclude': {'v0.9.0'}, 'obsoletes': frozenset(), 'tags': (), 'gate': ()}]}


def record(package='app', version='1.0.0', **change):
    """A record as the index step writes it for a release of CFG's product; change: {'rpm.key' or 'deb.Key': value}."""
    line = f'{package}-{".".join(version.split(".")[:2])}'
    x = {'package': package, 'repo': f'o/{package}', 'version': version,
         'rpm': {'name': package, 'epoch': 0, 'version': version, 'release': '1', 'arch': 'x86_64', 'size': 10,
                 'installed_size': 20, 'sha256': 'b' * 64,
                 'requires': ['/bin/sh', '/usr/bin/env', 'libc.so.6()(64bit)', 'rtld(GNU_HASH)', 'kit-0.4 >= 0.4.6'],
                 'provides': [f'{package} = {version}-1', f'{package}(x86-64) = {version}-1', f'{line} = {version}-1'],
                 'obsoletes': [], 'conflicts': []},
         'deb': {'Package': package, 'Version': version, 'Architecture': 'amd64', 'Installed-Size': 30, 'Size': 11,
                 'SHA256': 'a' * 64, 'Pre-Depends': [], 'Depends': ['libc6 (>= 2.34)', 'kit-0.4 (>= 0.4.6) | kit'],
                 'Recommends': [], 'Provides': [f'{line} (= {version})'], 'Conflicts': [], 'Breaks': [], 'Replaces': []}}
    for k, v in change.items():
        part, _, key = k.partition('.')
        if key:
            x[part][key] = v
        else:
            x[part] = v
    return x


class LoadRecords(unittest.TestCase):
    """records.json is read strictly, so the values sign-index holds to policy are all the file says."""

    def load(self, text):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        return publish.load_records(f.name)

    def test_good(self):
        self.assertEqual(self.load(json.dumps({'records': [record()]})), [record()])

    def test_refusals(self):
        good = json.dumps({'records': [record()]})
        for text, why in (
                # json.load takes a repeated key's last value, another reader its first.
                (good.replace('"epoch": 0', '"epoch": 0, "epoch": 1'), 'repeats a key'),
                (good.replace('{"records"', '{"records": [], "records"'), 'repeats a key'),
                (good.replace('"size": 10', '"size": NaN'), 'which no record holds'),
                (good.replace('"size": 10', '"size": 10.0'), 'which no record holds'),
                ('{"records": [', 'not JSON'),
                ('[]', 'not {"records"'),
                (json.dumps({'records': [], 'extra': 1}), 'not {"records"'),
                ('{"records": []}' + ' ' * publish.RECORDS_MAX, 'more than')):
            with self.subTest(why=why, text=text[:80]):
                with self.assertRaisesRegex(publish.Check, why):
                    self.load(text)


class Policy(unittest.TestCase):
    """Each record held to policy: one case for each way an index read differently by apt, dnf, libsolv or librepo
    was once found to slip past a parser, recast as a record, and the dependency rules."""

    def refused(self, why, *records):
        with self.assertRaisesRegex(publish.Check, why):
            publish.check_records(CFG, list(records))

    def test_good(self):
        self.assertEqual(publish.check_records(CFG, [record(), record('kit', '0.4.6')]), [record(), record('kit', '0.4.6')])

    def test_shape(self):
        x = record()
        del x['deb']['Recommends']
        for why, bad in (
                ('unknown keys', record(**{'rpm.files': ['/usr/bin/x']})),     # what primary/filelists would list
                ('unknown keys', record(**{'deb.MD5sum': 'x'})),
                ('unknown keys', record(extra='x')),
                ('lacks', x),
                ('not a whole number', record(**{'rpm.epoch': True})),
                ('not a whole number', record(**{'deb.Size': '11'})),
                ('not a whole number', record(**{'rpm.size': -1})),
                ('not a list of strings', record(**{'rpm.requires': 'bash'})),
                ('not a list of strings', record(**{'deb.Depends': [['x']]})),
                ('not a string', {**record(), 'version': 1}),
                ('not an object', 'app')):
            with self.subTest(why=why, bad=bad):
                self.refused(why, bad)

    def test_characters(self):
        # Nothing that could be markup, an entity, a quote or a line break, wherever it is.
        for key, value in (('rpm.release', '1\nEpoch: 9'), ('rpm.release', '1"/><x'), ('deb.Version', "1.0.0'"),
                           ('deb.Depends', ['libc6 &amp; x']), ('rpm.requires', ['a\tb']),
                           ('rpm.requires', ['x' * (publish.LONGEST + 1)])):
            with self.subTest(key=key, value=value):
                self.refused('outside the characters', record(**{key: value}))
        self.refused('not package names', record(**{'deb.Depends': ['libc6 <x>']}))
        self.refused('outside the characters', record(**{'deb.Depends': ['libc6 (>= 2.34) [amd64]']}))
        self.refused('not "name \\[op version\\]"', record(**{'rpm.requires': ['<x>']}))
        self.refused('Provides', record(**{'rpm.provides': ['app = 1.0.0-1<']}))

    def test_identity(self):
        for why, bad in (
                ('is not a product', record(**{'package': 'bash', 'repo': 'o/bash'})),
                ('is not a product', record(repo='o/kit')),
                ('not a publishable', record(version='1.0')),
                ('not a publishable', record('kit', '0.9.0')),                                # excluded
                ('not the release', record(**{'rpm.version': '1.0.1'})),
                ('not the release', record(**{'deb.Package': 'kit'})),
                ('not the release', record(**{'deb.Version': '1:1.0.0'})),                    # a deb epoch
                ('has epoch 1', record(**{'rpm.epoch': 1})),
                ('is not one of', record(**{'rpm.arch': 'src'})),
                ('is not one of', record(**{'deb.Architecture': 'i386'})),
                ('usable file name', record(**{'rpm.release': '1+git~x'})),
                ('size or sha256', record(**{'rpm.sha256': 'B' * 64})),
                ('size or SHA256', record(**{'deb.Size': 0}))):
            with self.subTest(why=why):
                self.refused(why, bad)
        self.assertTrue(publish.check_records(CFG, [record(**{'deb.Version': '1.0.0-2', 'deb.Architecture': 'all',
                                                               'deb.Provides': ['app-1.0 (= 1.0.0-2)'],
                                                               'rpm.arch': 'noarch', 'rpm.provides': ['app = 1.0.0']})]))

    def test_relations_that_act_on_other_packages(self):
        # Only a former name products.toml lists for the product, exactly and unversioned: never another package, a
        # versioned one, or another product's former name.
        keys = (('rpm.obsoletes', 'Obsoletes'), ('rpm.conflicts', 'Conflicts'), ('deb.Conflicts', 'Conflicts'),
                ('deb.Breaks', 'Breaks'), ('deb.Replaces', 'Replaces'))
        for key, why in keys:
            for value in (['bash'], ['old-app < 2.0'], ['old-app (<< 2.0)'], ['old-app | bash'], ['old-app:any']):
                with self.subTest(key=key, value=value):
                    self.refused(why, record(**{key: value}))
            with self.subTest(key=key, kit=True):
                self.refused(why, record('kit', **{key: ['old-app']}))
        self.assertTrue(publish.check_records(CFG, [record(**{k: ['old-app'] for k, _ in keys})]))

    def test_provides_only_its_own_names(self):
        for key, value in (('rpm.provides', ['bash']), ('rpm.provides', ['/usr/bin/app']), ('rpm.provides', ['app = 9.0.0-1']),
                           ('rpm.provides', ['app = 1:1.0.0-1']), ('rpm.provides', ['app = 1.0.0-2']),
                           ('rpm.provides', ['app >= 1.0.0']), ('rpm.provides', ['app-0.4 = 1.0.0-1']),
                           ('rpm.provides', ['kit']), ('rpm.provides', ['app']), ('rpm.provides', ['app-1.0']), ('deb.Provides', ['bash']), ('deb.Provides', ['app (= 9.0.0)']),
                           ('deb.Provides', ['app-1.0 (>= 1.0.0)']), ('deb.Provides', ['app:any'])):
            with self.subTest(key=key, value=value):
                self.refused('Provides', record(**{key: value}))

    def test_dependencies(self):
        # rpm: package names, sonames and the shells and env (FILE_REQUIRES); any other path could be one of this
        # repository's products, which nothing here provides. deb: package names only, alternatives allowed.
        for value in (['/opt/App/run'], ['/usr/share/app/x'], ['/usr/lib/kit/libx.so'], ['/usr/bin/../../opt/x'],
                      ['/usr/bin/App-helper'], ['/usr/bin/fornax'], ['/bin/sh/x'], ['/usr/bin/python3']):
            with self.subTest(value=value):
                self.refused('a path not among', record(**{'rpm.requires': value}))
        for value in (['(gtk3 and nss)'], ['(gtk3 if nss)'], ['(gtk3 if nss else gtk2)'], ['(gtk3 unless nss)'],
                      ['(gtk3 with nss)'], ['(gtk3)'], ['(/bin/sh or bash)'], ['((a or b) or c)'],
                      ['(a or b) or c'], ['app >= '], ['app >= 1.0-1-2'], ['app => 1.0'], ['app>=1.0']):
            with self.subTest(value=value):
                self.refused('not "name', record(**{'rpm.requires': value}))
        for key in ('deb.Depends', 'deb.Pre-Depends', 'deb.Recommends'):
            for value in (['/bin/sh'], ['libc6 (> 2.34)'], ['a|b'], ['A'], ['x (>= )']):
                with self.subTest(key=key, value=value):
                    self.refused('not package names', record(**{key: value}))
        publish.check_records(CFG, [record(**{'rpm.requires': ['bash >= 1:5.0-1', 'perl(Foo::Bar)', '/usr/bin/env',
                                                               '(libXtst or libXtst6)', '(a >= 1.0 or b.so()(64bit))'],
                                              'deb.Pre-Depends': ['dpkg (>= 1.15)'],
                                              'deb.Recommends': ['libappindicator3-1:any | ayatana (<< 2~)']})])

    def test_the_listing(self):
        self.refused('listed twice', record(), record())
        self.refused('more than keep = 2', record(), record(version='1.0.1'), record(version='1.0.2'))


class Served(unittest.TestCase):
    """sign-index checks each record with GitHub: a full release, its .deb and the signed .rpm by sha256 and size."""

    def setUp(self):
        self.full, self.deb, self.rpm = True, {'digest': 'sha256:' + 'a' * 64, 'size': 11, 'uploaded': True}, \
            {'digest': 'sha256:' + 'b' * 64, 'size': 10, 'uploaded': True}

    def source(self):
        test = self

        class S:
            def releases(self, repo):
                return [{'tag': 'v1.0.0', 'full': test.full, 'assets': {'app.deb': test.deb}}] if repo == 'o/app' else []

            def signed_asset(self, repo, tag, name):
                ok = (repo, tag, name) == ('o/packages', 'app-v1.0.0', 'app-1.0.0-1.x86_64.rpm')
                return test.rpm if ok else None
        return S()

    def test_good(self):
        publish.check_served(CFG, [record()], self.source())

    def test_refusals(self):
        for why, change in (('not a full release', lambda: setattr(self, 'full', False)),
                            ('is the listed one', lambda: self.deb.update(digest='sha256:' + 'c' * 64)),
                            ('is the listed one', lambda: self.deb.update(size=12)),
                            ('is the listed one', lambda: self.deb.update(uploaded=False)),
                            ('not the listed signed rpm', lambda: self.rpm.update(digest='sha256:' + 'c' * 64)),
                            ('not the listed signed rpm', lambda: self.rpm.update(size=9))):
            with self.subTest(why=why):
                self.setUp()
                change()
                assert_dies(self, why, publish.check_served, CFG, [record()], self.source())
        self.setUp()
        assert_dies(self, 'is the listed one', publish.check_served, CFG, [record(version='1.0.1')], self.source())
        assert_dies(self, 'not the listed signed rpm', publish.check_served, CFG,
                    [record(**{'rpm.release': '2'})], self.source())


class Writers(unittest.TestCase):
    """The indexes sign-index writes, read back with readers of their own here: they give exactly the records, and the
    repomd.xml and Release hashes are the files'."""

    records = [record(**{'rpm.requires': record()['rpm']['requires'] + ['(libXtst or libXtst6)']}),
               record(version='0.9.0', **{'deb.Depends': [], 'rpm.requires': []}), record('kit', '0.4.6')]

    def files(self):
        return publish.index_files(CFG, 'https://github.com', self.records, 1700000000)

    def test_apt_round_trip(self):
        files = self.files()
        text = files['deb/dists/stable/main/binary-amd64/Packages']
        self.assertEqual(gzip.decompress(files['deb/dists/stable/main/binary-amd64/Packages.gz']), text)
        self.assertEqual(lzma.decompress(files['deb/dists/stable/main/binary-amd64/Packages.xz']), text)
        stanzas = [dict(line.split(': ', 1) for line in s.splitlines()) for s in text.decode().split('\n\n')]
        want = []
        for x in self.records:
            d = x['deb']
            w = {'Package': d['Package'], 'Version': d['Version'], 'Architecture': d['Architecture'],
                 'Installed-Size': str(d['Installed-Size']), 'Size': str(d['Size']), 'SHA256': d['SHA256'],
                 'Filename': f'pool/{x["package"]}/v{x["version"]}/{x["package"]}.deb',
                 'Maintainer': 'Example', 'Description': f'{x["package"]} {x["version"]} from Example '
                                                         '(https://packages.example.com)'}
            w.update({k: ', '.join(d[k]) for k in ('Pre-Depends', 'Depends', 'Recommends', 'Provides') if d[k]})
            want.append(w)
        self.assertEqual(stanzas, want)
        release = files['deb/dists/stable/Release'].decode()
        listed = re.findall(r'^ ([0-9a-f]{64}) +(\d+) (\S+)$', release, re.M)
        self.assertEqual(sorted(n for _, _, n in listed), ['main/binary-amd64/Packages', 'main/binary-amd64/Packages.gz',
                                                            'main/binary-amd64/Packages.xz'])
        for digest, size, name in listed:
            body = files['deb/dists/stable/' + name]
            self.assertEqual((hashlib.sha256(body).hexdigest(), len(body)), (digest, int(size)))
        self.assertRegex(release, r'\AOrigin: Example\nLabel: Example\nSuite: stable\nCodename: stable\n'
                                  r'Architectures: amd64\nComponents: main\nDescription: Example packages: '
                                  r'https://packages.example.com\nDate: Tue, 14 Nov 2023 22:13:20 \+0000\nSHA256:\n')

    def metadata(self):
        files = self.files()
        ns = {'r': 'http://linux.duke.edu/metadata/repo', 'c': 'http://linux.duke.edu/metadata/common',
              'rpm': 'http://linux.duke.edu/metadata/rpm'}
        repomd = ET.fromstring(files['rpm/repodata/repomd.xml'])
        docs = {}
        for data in repomd.findall('r:data', ns):
            href = data.find('r:location', ns).get('href')
            body = files['rpm/' + href]
            self.assertEqual(hashlib.sha256(body).hexdigest(), data.find('r:checksum', ns).text)
            self.assertEqual(href, f'repodata/{hashlib.sha256(body).hexdigest()}-{data.get("type")}.xml.gz')
            docs[data.get('type')] = ET.fromstring(gzip.decompress(body))
        self.assertEqual(sorted(docs), ['filelists', 'other', 'primary'])
        self.assertEqual(sorted(files), sorted(['rpm/repodata/repomd.xml', 'deb/dists/stable/Release']
                                               + ['rpm/' + d.find('r:location', ns).get('href')
                                                  for d in repomd.findall('r:data', ns)]
                                               + ['deb/dists/stable/main/binary-amd64/Packages' + e
                                                  for e in ('', '.gz', '.xz')]))
        return docs, ns

    @staticmethod
    def relation(e):
        """An <rpm:entry> back as the record's "name [op version]"."""
        if not e.get('flags'):
            return e.get('name')
        op = {v: k for k, v in publish.RPM_FLAGS.items()}[e.get('flags')]
        evr = ('' if e.get('epoch') == '0' else e.get('epoch') + ':') + e.get('ver') + (
            '-' + e.get('rel') if e.get('rel') else '')
        return f'{e.get("name")} {op} {evr}'

    def test_dnf_round_trip(self):
        docs, ns = self.metadata()
        got = []
        for pkg in docs['primary'].findall('c:package', ns):
            v, loc = pkg.find('c:version', ns), pkg.find('c:location', ns)
            fmt = pkg.find('c:format', ns)
            rel = {k: [self.relation(e) for e in fmt.findall(f'rpm:{k}/rpm:entry', ns)] for k in ('requires', 'provides')}
            got.append({'name': pkg.find('c:name', ns).text, 'arch': pkg.find('c:arch', ns).text,
                        'epoch': int(v.get('epoch')), 'version': v.get('ver'), 'release': v.get('rel'),
                        'sha256': pkg.find('c:checksum', ns).text, 'size': int(pkg.find('c:size', ns).get('package')),
                        'installed_size': int(pkg.find('c:size', ns).get('installed')),
                        'location': loc.get('{http://www.w3.org/XML/1998/namespace}base') + loc.get('href'),
                        'files': [f.text for f in pkg.iter('{http://linux.duke.edu/metadata/common}file')], **rel})
        want = [{**{k: x['rpm'][k] for k in ('name', 'arch', 'epoch', 'version', 'release', 'sha256', 'size',
                                             'installed_size', 'requires', 'provides')},
                 'location': f'https://github.com/o/packages/releases/download/{x["package"]}-v{x["version"]}/'
                             f'{x["package"]}-{x["version"]}-1.x86_64.rpm', 'files': []} for x in self.records]
        self.assertEqual(got, want)
        for kind in ('filelists', 'other'):
            pkgs = list(docs[kind])
            self.assertEqual([p.get('pkgid') for p in pkgs], [x['rpm']['sha256'] for x in self.records])
            self.assertEqual([[c.tag.split('}')[1] for c in p] for p in pkgs], [['version']] * len(self.records))

    def test_everything_is_escaped(self):
        # The charset leaves nothing to escape; the writers escape anyway, so an unchecked value could not make markup.
        x = record(**{'rpm.release': '1"<&\'>', 'rpm.requires': [], 'rpm.provides': []})
        primary = gzip.decompress(next(v for k, v in publish.index_files(CFG, 'https://github.com', [x], 0).items()
                                       if k.endswith('-primary.xml.gz')))
        pkg = ET.fromstring(primary).find('{http://linux.duke.edu/metadata/common}package')
        self.assertEqual(pkg.find('{http://linux.duke.edu/metadata/common}version').get('rel'), '1"<&\'>')
        self.assertEqual(len(list(pkg)), 12)


class SignIndex(unittest.TestCase):
    """sign-index writes the whole site from checked records in an empty folder: the setup files and front page from
    this checkout's templates, packages.json from the records, the indexes, and nothing from the steps before it."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.key = os.path.join(self.dir, 'key.asc')
        with open(self.key, 'wb') as f:
            f.write(b'key')
        self.setup = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup')

    def test_site_files(self):
        files = publish.site_files(CFG, [record()], self.setup, CFG['url'], 'https://github.com', '0' * 40, self.key, 0)
        self.assertEqual(sorted(k for k in files if '/' not in k),
                         ['_headers', '_redirects', 'example.asc', 'example.repo', 'example.sources', 'index.html',
                          'packages.json'])
        self.assertEqual(json.loads(files['packages.json']), {'fingerprint': '0' * 40, 'packages': [
            {'package': 'app', 'version': '1.0.0', 'repo': 'o/app',
             'deb': 'https://github.com/o/app/releases/download/v1.0.0/app.deb', 'deb_sha256': 'a' * 64,
             'rpm': 'https://github.com/o/packages/releases/download/app-v1.0.0/app-1.0.0-1.x86_64.rpm',
             'rpm_sha256': 'b' * 64}]})
        self.assertIn(b'gpgcheck=1', files['example.repo'])
        self.assertEqual(files['example.asc'], b'key')

    def test_first_publish_with_nothing_released(self):
        # No product has a release yet: still a whole site, with empty indexes that Release and repomd.xml list.
        files = publish.site_files(CFG, publish.check_records(CFG, []), self.setup, CFG['url'], 'https://github.com',
                                   '0' * 40, self.key, 0)
        self.assertEqual(files['deb/dists/stable/main/binary-amd64/Packages'], b'')
        self.assertIn(b' 0 main/binary-amd64/Packages\n', files['deb/dists/stable/Release'])
        primary = next(k for k in files if k.endswith('-primary.xml.gz'))
        self.assertIn(b'packages="0"', gzip.decompress(files[primary]))
        self.assertIn(f'<location href="{primary[len("rpm/"):]}"/>'.encode(), files['rpm/repodata/repomd.xml'])
        self.assertEqual(json.loads(files['packages.json'])['packages'], [])
        self.assertIn(b'None yet.', files['index.html'])

    def test_refuses_before_writing(self):
        records = os.path.join(self.dir, 'records.json')
        with open(records, 'w') as f:
            json.dump({'records': [record(**{'rpm.obsoletes': ['bash']})]}, f)
        out = os.path.join(self.dir, 'out')
        assert_dies(self, 'Obsoletes', publish.sign_index_step, CFG, records, None, out, 'https://github.com',
                    CFG['url'], self.setup, self.key, '0' * 40)
        self.assertEqual(os.listdir(out), [])
        with open(os.path.join(out, 'x'), 'w') as f:
            f.write('x')
        assert_dies(self, 'must be empty', publish.sign_index_step, CFG, records, None, out, 'https://github.com',
                    CFG['url'], self.setup, self.key, '0' * 40)


THREE = {**CFG, 'products': CFG['products'] + [{**CFG['products'][1], 'package': 'tool', 'repo': 'o/tool'}]}


class FrontPage(unittest.TestCase):
    """index.html names only what packages.json lists, in products.toml's order; verify-site fails a page that names
    anything else."""

    setup = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup')

    def page(self, cfg, *records):
        return publish.front_page(cfg, self.setup, cfg['url'], '0' * 40, list(records))

    def test_nothing_published(self):
        page = self.page(THREE)
        self.assertIn('No package is published here yet', page)
        self.assertNotRegex(page, r'(dnf|apt) (install|downgrade) (?!-y curl &)')
        self.assertNotIn('For the others', page)
        self.assertIn('example.repo</code></pre>', page)
        self.assertIn('&amp;&amp; sudo apt update</code></pre>', page)
        self.assertIn('<pre><code>sudo apt update &amp;&amp; sudo apt install -y curl &amp;&amp; sudo curl -fsSLo '
                      '/etc/apt/keyrings/', page)
        self.assertIn('None yet.', page)
        self.assertEqual(verify_site.named_on_page(page), [])

    def test_one_published_that_isnt_first(self):
        page = self.page(THREE, record('kit'))
        self.assertIn('sudo dnf install kit</code>', page)
        self.assertIn('sudo apt install kit</code>', page)
        self.assertNotIn('For the others', page)
        self.assertNotIn('No package is published', page)
        self.assertEqual({n for n, _ in verify_site.named_on_page(page)}, {'kit'})

    def test_several_in_products_toml_order(self):
        page = self.page(THREE, record('tool'), record('app'))
        self.assertIn('sudo dnf install app</code>', page)
        self.assertIn('<p>For the others, install <code>tool</code> instead, or as well.</p>', page)
        self.assertNotIn('kit', page)
        self.assertEqual({n for n, _ in verify_site.named_on_page(page)}, {'app', 'tool'})

    def test_earlier_versions_example(self):
        one = self.page(THREE, record('app'), record('kit'), record('kit', '1.0.1'))
        self.assertIn('stay in the repositories.</p>', one)
        self.assertNotRegex(one, r'downgrade|app=')
        several = self.page(THREE, record('app', '1.2.0'), record('app', '1.10.0'))
        self.assertIn('stay in the repositories.</p>\n<pre><code>sudo dnf downgrade app\nsudo apt install app=1.2.0</code></pre>',
                      several)
        self.assertIn(('app', '1.2.0'), verify_site.named_on_page(several))
        # apt takes name=version as the .deb's Version, with its revision
        revised = self.page(THREE, record('app', '1.0.0', **{'deb.Version': '1.0.0-1'}), record('app', '1.0.1'))
        self.assertIn('sudo apt install app=1.0.0-1</code>', revised)

    def check(self, page, listed, apt=None, dnf=None):
        files = {'https://p/index.html': page.encode(), 'https://p/packages.json': json.dumps(
            {'packages': [{'package': n, 'version': v} for n, v in listed]}).encode()}
        names = {n for n, _ in listed}
        apt = set(listed) if apt is None else apt
        old_get, verify_site.failures[:] = verify_site.curl_get, []
        verify_site.curl_get = files.__getitem__
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                verify_site.check_front_page('https://p', apt, names if dnf is None else dnf)
        finally:
            verify_site.curl_get = old_get
        return list(verify_site.failures)

    def test_verify_site_fails_a_page_naming_an_unpublished_package(self):
        page = self.page(THREE, record('app'), record('app', '1.0.1'), record('kit'))
        listed = [('app', '1.0.1'), ('app', '1.0.0'), ('kit', '1.0.0')]
        self.assertEqual(self.check(page, listed), [])
        self.assertEqual(self.check(self.page(THREE), []), [])
        # the apt line's curl comes from the distribution, and is no package of the site's; any other curl is checked
        self.assertIn('apt install -y curl &amp;&amp;', page)
        self.assertNotIn('curl', {n for n, _ in verify_site.named_on_page(page)})
        for spoiled, why in ((page.replace('dnf install app', 'dnf install tool'), 'names tool'),
                             (page.replace('apt install -y curl', 'apt install -y curlx'), 'names -y'),
                             (page.replace('apt install -y curl', 'apt install curl'), 'names curl'),
                             (page.replace('sudo apt install app', 'sudo apt install -y curl tool'), 'names -y'),
                             (page.replace('apt install -y curl &amp;&amp;', 'apt install -y curl &amp;'), 'names -y'),
                             (page.replace('apt install -y curl &amp;&amp;', 'apt install -y curl\n&amp;&amp;'),
                              'names -y'),
                             (page.replace('apt install -y curl', 'apt downgrade -y curl'), 'names -y'),
                             (page.replace('sudo apt install app', 'sudo apt install -y curl'), 'names -y'),
                             (page.replace('dnf install app', 'dnf install -y curl &amp;&amp; sudo dnf install app'),
                              'names -y'),
                             (page.replace('<code>kit</code>', '<code>kit</code>, <code>tool</code>'), 'names tool'),
                             (page.replace('app=1.0.0', 'app=0.4.2'), 'names app 0.4.2'),
                             (page.replace('dnf install app', 'dnf install <b>tool</b>'), 'names tool'),
                             (page.replace('dnf install app', 'dnf install &#116;ool'), 'names tool')):
            with self.subTest(why=why):
                self.assertTrue(any(why in f for f in self.check(spoiled, listed)))
        # listed in packages.json but not in a signed index: not served
        self.assertTrue(any('names kit' in f for f in self.check(page, listed, dnf={'app'})))
        # a version packages.json lists, but not Packages (whose Version carries a revision): apt finds no such version
        self.assertTrue(any('names app 1.0.0' in f for f in self.check(
            page, listed, apt={('app', '1.0.1'), ('app', '1.0.0-1'), ('kit', '1.0.0')})))
        # a revision ending in a dot, which the check step accepts: the page's period doesn't make it fail
        dotted = self.page(THREE, record('app', '1.0.0', **{'deb.Version': '1.0.0-1.'}), record('app', '1.0.1'))
        self.assertEqual(self.check(dotted, listed[:2], apt={('app', '1.0.1'), ('app', '1.0.0-1.')}), [])
        # a page that leaves the trailing dot off names a version apt doesn't have
        self.assertTrue(any('names app 1.0.0-1,' in f for f in self.check(
            dotted.replace('app=1.0.0-1.', 'app=1.0.0-1'), listed[:2], apt={('app', '1.0.1'), ('app', '1.0.0-1.')})))


class WaitForIndexes(unittest.TestCase):
    """verify-site --expect waits until every index file under deb/dists/stable/ and rpm/repodata/ is the built site's:
    a CDN serving the new InRelease and repomd.xml beside an old Release or Packages is still propagating, not broken
    (publish run 52163646221)."""
    FRESH = {'deb/dists/stable/InRelease': b'in2', 'deb/dists/stable/Release': b'rel2',
             'deb/dists/stable/Release.gpg': b'sig2', 'deb/dists/stable/main/binary-amd64/Packages': b'pk2',
             'rpm/repodata/repomd.xml': b'md2', 'rpm/repodata/repomd.xml.asc': b'mdsig2',
             'rpm/repodata/abc-primary.xml.gz': b'pr2'}

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for name, body in self.FRESH.items():
            os.makedirs(os.path.dirname(os.path.join(self.dir, name)), exist_ok=True)
            with open(os.path.join(self.dir, name), 'wb') as f:
                f.write(body)

    def wait(self, served, expect, wait=30, fresh_after=None):
        """Runs wait_for_indexes on a site serving `served` (a 404 for what it lacks), FRESH from the `fresh_after`th
        sleep on: (result, sleeps, output, failures)."""
        clock, sleeps = [0], []

        def get(url):
            path = url.removeprefix('https://p/')
            if path not in served:
                raise RuntimeError(f'GET {url}: curl exit 22')
            return served[path]

        def sleep(s):
            sleeps.append(s)
            clock[0] += s
            if len(sleeps) == fresh_after:
                served.update(self.FRESH)
        old, verify_site.failures[:] = (verify_site.curl_get, verify_site.time), []
        verify_site.curl_get = get
        verify_site.time = type('Clock', (), {'time': staticmethod(lambda: clock[0]), 'sleep': staticmethod(sleep)})
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                got = verify_site.wait_for_indexes('https://p', expect, wait)
        finally:
            verify_site.curl_get, verify_site.time = old
        return got, sleeps, out.getvalue(), list(verify_site.failures)

    def test_waits_for_every_index_file_not_just_inrelease_and_repomd(self):
        # The failed run: new InRelease and repomd.xml, old Release, Release.gpg and Packages
        stale = {**self.FRESH, 'deb/dists/stable/Release': b'rel1', 'deb/dists/stable/Release.gpg': b'sig1',
                 'deb/dists/stable/main/binary-amd64/Packages': b'pk1'}
        got, sleeps, out, failures = self.wait(stale, self.dir, fresh_after=2)
        self.assertEqual((got, sleeps, failures), (self.FRESH, [10, 10], []))
        self.assertEqual(out.count(f'3 of 7 index files not yet as {self.dir} has them'), 2)
        # repomd.xml.asc and the files repomd.xml lists count too; a file not served yet is stale
        for name in ('rpm/repodata/repomd.xml.asc', 'rpm/repodata/abc-primary.xml.gz'):
            got, sleeps, out, failures = self.wait({**self.FRESH, name: b'old'}, self.dir, fresh_after=1)
            self.assertEqual((got, sleeps, failures), (self.FRESH, [10], []))
            self.assertIn('1 of 7 index files', out)
        missing = {k: v for k, v in self.FRESH.items() if k != 'rpm/repodata/abc-primary.xml.gz'}
        got, sleeps, out, failures = self.wait(missing, self.dir, fresh_after=1)
        self.assertEqual((got, sleeps, failures), (self.FRESH, [10], []))
        self.assertIn('abc-primary.xml.gz: curl exit 22', out)

    def test_a_folder_that_is_not_a_built_site_fails_at_once(self):
        os.remove(os.path.join(self.dir, 'rpm/repodata/repomd.xml'))
        with self.assertRaisesRegex(RuntimeError, 'no rpm/repodata/repomd.xml'):
            self.wait(dict(self.FRESH), self.dir)

    def test_gives_up_after_wait(self):
        got, sleeps, out, failures = self.wait({**self.FRESH, 'deb/dists/stable/Release': b'rel1'}, self.dir, wait=25)
        self.assertIsNone(got)
        self.assertEqual(sleeps, [10, 10, 10])
        self.assertEqual(failures, ["https://p doesn't serve the expected indexes after 25s"])

    def test_without_expect_reads_inrelease_and_repomd_whatever_they_are(self):
        old = {'deb/dists/stable/InRelease': b'in1', 'rpm/repodata/repomd.xml': b'md1'}
        got, sleeps, out, failures = self.wait(dict(old), None)
        self.assertEqual((got, sleeps, out, failures), (old, [], '', []))
        # one not served yet is waited for
        got, sleeps, out, failures = self.wait({'deb/dists/stable/InRelease': b'in1'}, None, fresh_after=1)
        self.assertEqual((got['rpm/repodata/repomd.xml'], sleeps, failures), (b'md2', [10], []))


class Extract(unittest.TestCase):
    """What the index step reads from a package, with rpm and dpkg-deb stubbed."""

    def test_rpm_requires_leave_out_what_the_package_satisfies_itself(self):
        answers = {'%{NAME}\\n%{EPOCH}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{LONGSIZE}\\n': 'app\n(none)\n1.0.0\n1\nx86_64\n7\n',
                   '[%{REQUIRENEVRS}\\n]': 'rpmlib(PayloadIsZstd) <= 5.4.18-1\n/bin/sh\nlibbundled.so()(64bit)\n'
                                           '/opt/App/run\nkit-0.4 >= 0.4.6\n/bin/sh\n',
                   '[%{PROVIDENEVRS}\\n]': 'app = 1.0.0-1\nlibbundled.so()(64bit)\n',
                   '[%{OBSOLETENEVRS}\\n]': '', '[%{CONFLICTNEVRS}\\n]': 'x\n'}
        for name, fn in (('rpm_query', lambda path, fmt: answers[fmt]), ('out', lambda cmd: '/opt/App/run\n'),
                         ('sha256', lambda path: 'b' * 64)):
            self.addCleanup(setattr, publish, name, getattr(publish, name))
            setattr(publish, name, fn)
        with tempfile.NamedTemporaryFile() as f:
            r = publish.rpm_record(f.name)
        self.assertEqual(r, {'name': 'app', 'epoch': 0, 'version': '1.0.0', 'release': '1', 'arch': 'x86_64', 'size': 0,
                             'installed_size': 7, 'sha256': 'b' * 64, 'requires': ['/bin/sh', 'kit-0.4 >= 0.4.6'],
                             'provides': ['app = 1.0.0-1', 'libbundled.so()(64bit)'], 'obsoletes': [],
                             'conflicts': ['x']})

    def test_deb_relations(self):
        self.assertEqual(publish.deb_relations('libc6 (>=2.34),  a|b (<< 2) ,, c:any'),
                         ['libc6 (>= 2.34)', 'a | b (<< 2)', 'c:any'])
        self.assertEqual(publish.deb_relations(''), [])

class SiteHash(unittest.TestCase):
    """scripts/site-hash.sh: deploy publishes only the site whose hash sign-index recorded, so any change to a path,
    a file or a folder changes it, and a link or a name with a newline is refused."""

    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts', 'site-hash.sh')

    def hash(self, d):
        r = subprocess.run(['bash', self.script, d], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None

    @staticmethod
    def append(path):
        with open(path, 'a') as f:
            f.write('!')

    def test_changes(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, 'deb', 'x'))
        with open(os.path.join(d, 'index.html'), 'w') as f:
            f.write('front')
        first = self.hash(d)
        self.assertRegex(first, r'^[0-9a-f]{64}$')
        self.assertEqual(self.hash(d), first)
        seen = {first}
        for change in (lambda: os.mkdir(os.path.join(d, 'empty')),
                       lambda: open(os.path.join(d, 'odd name'), 'w').close(),
                       lambda: self.append(os.path.join(d, 'index.html')),
                       lambda: os.rename(os.path.join(d, 'index.html'), os.path.join(d, 'index.htm'))):
            change()
            h = self.hash(d)
            self.assertNotIn(h, seen)
            seen.add(h)
        os.mkdir(os.path.join(d, 'odd\nfolder'))
        self.assertIsNone(self.hash(d))  # a newline in a name could forge a line of the listing
        os.rmdir(os.path.join(d, 'odd\nfolder'))
        self.assertIsNotNone(self.hash(d))
        os.symlink('index.htm', os.path.join(d, 'link'))
        self.assertIsNone(self.hash(d))


class Workflow(unittest.TestCase):
    """publish.yml: an artifact a job downloads lands in a folder of its own, never over the checkout, so an artifact
    from a job that reads packages can't replace the scripts a keyed job runs."""

    def test_downloads_have_their_own_folder(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.github', 'workflows', 'publish.yml')
        with open(path) as f:
            steps = f.read().split('\n      - ')
        downloads = [s for s in steps if s.startswith('uses: actions/download-artifact@')]
        self.assertEqual(len(downloads), 5)
        for s in downloads:
            with self.subTest(step=s.split('name: ', 1)[1].split('\n', 1)[0]):
                self.assertRegex(s, r'\n          path: (site|\$\{\{ runner\.temp \}\}/[a-z-]+)\n')

    def test_sign_index_uploads_the_site_it_built(self):
        # The fresh --out folder, never the index step's (--site): only what sign-index checked reaches deploy.
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.github', 'workflows', 'publish.yml')
        with open(path) as f:
            job = f.read().split('\n  sign-index:\n', 1)[1].split('\n  deploy:\n', 1)[0]
        self.assertIn('--records "$RUNNER_TEMP/records/records.json" --out site ', job)
        self.assertIn('path: ${{ runner.temp }}/records\n', job.split('name: The signing key')[0])
        self.assertTrue(job.rstrip().endswith('name: site\n          path: site\n          retention-days: 14\n'
                                              '          if-no-files-found: error'))


class Lines(unittest.TestCase):
    """A product per line (fornax4j-0.4, fornax4j-0.5), each with its own tags: one repository's releases split between
    them, never a release claimed by two, and a former name never a line's."""

    head = LoadConfig.head

    @staticmethod
    def entry(package, tags=None, repo='o/fx', extra=''):
        t = f'tags = "{tags}"\n' if tags else ''
        return (f'[[product]]\npackage = "{package}"\nrepo = "{repo}"\ndeb_asset = "fx.deb"\nrpm_asset = "fx.rpm"\n'
                f'{t}{extra}')

    def load(self, text):
        return LoadConfig.load(self, text)

    def test_good(self):
        cfg = self.load(self.head + self.entry('fx-0.4', 'v0.4.*', extra='gate = ["downstream/a", "downstream/b"]\n')
                        + self.entry('fx-0.5', 'v0.5.*') + self.entry('app', repo='o/app', extra='obsoletes = ["fx-old"]\n'))
        fx4, fx5, app = cfg['products']
        self.assertEqual((fx4['tags'], fx4['gate'], fx5['tags'], fx5['gate'], app['tags']),
                         ((0, 4), ('downstream/a', 'downstream/b'), (0, 5), (), ()))
        self.assertEqual([publish.in_tags(fx4, t) for t in ('v0.4.0', 'v0.4.12', 'v0.5.0', 'v0.40.0', 'v1.4.0', 'v0.4')],
                         [True, True, False, False, False, False])
        self.assertTrue(publish.in_tags(app, 'v9.9.9'))
        self.assertEqual(self.load(self.head + self.entry('kit', 'v1.*', repo='o/kit') + self.entry('kit2', 'v2.*',
                                                                                                  repo='o/kit'))
                         ['products'][1]['tags'], (2,))

    def test_refusals(self):
        h, e = self.head, self.entry
        for text, why in (
                (h + e('fx-0.4'), 'tags must be'),                                 # a line needs its tags
                (h + e('fx-0.4', 'v0.5.*'), 'tags must be "v0.4.*"'),
                (h + e('fx-0.4', 'v0.*'), 'tags must be "v0.4.*"'),
                (h + e('fx', 'v0.4.1'), 'tags must be'),
                (h + e('fx', '0.4.*'), 'tags must be'),
                (h + e('fx', 'v0.4.*.*'), 'tags must be'),
                (h + e('fx', 'v00.4.*'), 'tags must be'),
                (h + e('fx-0.4', 'v0.4.*') + e('fx-0.04', 'v0.4.*'), 'not a valid package name'),
                (h + e('fx', 'v0.*') + e('fx2', 'v0.4.*'), 'their tags could match the same release'),
                (h + e('fx-0.4', 'v0.4.*') + e('fx2', 'v0.4.*'), 'their tags could match the same release'),
                (h + e('fx', None) + e('fx2', 'v1.*'), 'their tags could match the same release'),
                # GitHub's repository names are case-insensitive: o/FX is o/fx.
                (h + e('fx', 'v0.*') + e('fx2', 'v0.4.*', repo='o/FX'), 'their tags could match the same release'),
                (h + e('fx-0.4', 'v0.4.*') + e('fx', 'v1.*', repo='o/other'), 'a line of it'),
                (h + e('fx-0.4', 'v0.4.*') + e('app', repo='o/app', extra='obsoletes = ["fx"]\n'), 'a product of this'),
                (h + e('fx-0.4', 'v0.4.*') + e('app', repo='o/app', extra='obsoletes = ["fx-0.3"]\n'), 'obsoletes must be'),
                (h + e('a.b'), 'not a valid package name'),
                (h + e('fx-0.4.1', 'v0.4.*'), 'not a valid package name'),
                (h.replace('slug = "example"', 'slug = "ex-1.0"') + e('fx'), 'site.slug'),
                (h + e('fx', extra='gate = "downstream/a"\n'), 'gate must be'),
                (h + e('fx', extra='gate = ["downstream/a", "downstream/a"]\n'), 'gate must be'),
                (h + e('fx', extra='gate = ["has space"]\n'), 'gate must be'),
                (h + e('fx', extra='gate = [""]\n'), 'gate must be')):
            with self.subTest(why=why, text=text[len(h):][:90]):
                assert_dies(self, why, self.load, text)

    def test_a_line_package_provides_only_its_own_name(self):
        cfg = {**CFG, 'products': [{**CFG['products'][1], 'package': 'kit-0.4', 'repo': 'o/kit', 'tags': (0, 4)}]}

        def rec(version='0.4.6', **change):
            x = record('kit', version, **{'rpm.requires': [], 'deb.Depends': [], **change})
            x['package'] = x['rpm']['name'] = x['deb']['Package'] = 'kit-0.4'
            x['rpm']['provides'] = [f'kit-0.4 = {version}-1']
            x['deb']['Provides'] = []
            return x

        publish.check_records(cfg, [rec()])
        for key, value in (('rpm.provides', ['kit-0.4-0.4 = 0.4.6-1']), ('rpm.provides', ['kit-0.4 = 0.4.6-1', 'kit = 0.4.6-1']),
                           ('deb.Provides', ['kit-0.4-0.4 (= 0.4.6)'])):
            with self.subTest(value=value):
                x = rec()
                x[key.split('.')[0]][key.split('.')[1]] = value
                with self.assertRaisesRegex(publish.Check, 'Provides'):
                    publish.check_records(cfg, [x])
        with self.assertRaisesRegex(publish.Check, 'not a publishable'):
            publish.check_records(cfg, [rec('0.5.0')])     # another line's release, though named for this one


class GateSource:
    """A source whose releases' commits carry the statuses given, per tag (None: no such tag)."""

    def __init__(self, statuses):
        self._statuses = statuses

    def statuses(self, repo, tag):
        return self._statuses.get(tag)


class Gate(unittest.TestCase):
    """A product's gate: each status it names is success on the release's commit, or the release is skipped; the
    release a dispatch names fails the run; and the keyed jobs read the statuses again themselves."""

    product = {**CFG['products'][0], 'gate': ('downstream/a', 'downstream/b')}

    def test_check_gate(self):
        ok = {'downstream/a': 'success', 'downstream/b': 'success', 'other': 'failure'}
        publish.check_gate(self.product, GateSource({'v1.0.0': ok}), 'v1.0.0', 'o/app v1.0.0')
        publish.check_gate({**self.product, 'gate': ()}, GateSource({}), 'v1.0.0', 'x')   # no gate: not even read
        for states, why in (({**ok, 'downstream/b': 'failure'}, r'downstream/b is failure'),
                            ({**ok, 'downstream/a': 'pending'}, r'downstream/a is pending'),
                            ({'downstream/a': 'success'}, r'downstream/b is missing'),
                            ({}, r'downstream/a is missing, downstream/b is missing'),
                            (None, "no tag v1.0.0")):
            with self.subTest(why=why):
                with self.assertRaisesRegex(publish.Check, why):
                    publish.check_gate(self.product, GateSource({'v1.0.0': states}), 'v1.0.0', 'o/app v1.0.0')

    def test_a_release_that_fails_its_gate_is_skipped_and_a_required_one_fails_the_run(self):
        sel = SelectReleases()
        sel.setUp()
        self.addCleanup(sel.doCleanups)
        ok = {'downstream/a': 'success', 'downstream/b': 'success'}
        statuses = {'v1.0.0': ok, 'v1.1.0': {**ok, 'downstream/a': 'failure'}, 'v1.2.0': {'downstream/b': 'success'}}
        releases = [SelectReleases.rel(t) for t in statuses]
        source = type('S', (GateSource,), {'releases': lambda self, repo: releases})(statuses)
        product = {**self.product, 'deb_asset': 'a.deb', 'rpm_asset': 'a.rpm'}

        def select(tag=None):
            require = {'package': 'app', 'repo': 'o/app', 'tag': tag} if tag else None
            return [c[0] for c in publish.select_releases({'keep': 2}, product, source, 'cache', require)]

        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(select(), ['v1.0.0'])
        self.assertIn('v1.2.0: its gate has not passed (downstream/a is missing): not published', log.getvalue())
        self.assertIn('v1.1.0: its gate has not passed (downstream/a is failure): not published', log.getvalue())
        assert_dies(self, 'its gate has not passed', select, 'v1.1.0')

    def test_the_keyed_jobs_read_the_gate_again(self):
        cfg = {**CFG, 'products': [self.product, CFG['products'][1]]}
        served = Served()
        served.setUp()

        class S(type(served.source())):
            def statuses(self, repo, tag):
                return {'downstream/a': 'success', 'downstream/b': 'failure'}
        assert_dies(self, 'downstream/b is failure', publish.check_served, cfg, [record()], S())
        planned = Planned()
        src = type('P', (type(planned.source()),), {'statuses': lambda self, repo, tag: {}})()
        assert_dies(self, 'downstream/a is missing', publish.planned, {**Planned.cfg, 'products': [
            {**Planned.cfg['products'][0], 'gate': ('downstream/a',)}]}, planned.plan(), src)

    def test_statuses_from_github(self):
        # A lightweight tag names its commit; an annotated one names a tag object, followed to its commit. The combined
        # status lists each context's latest first, on every page.
        commit, tagobj = 'c' * 40, 't' * 40
        pages = [{'statuses': [{'context': 'downstream/a', 'state': 'success'}, {'context': 'x', 'state': 'failure'}]},
                 {'statuses': [{'context': 'downstream/a', 'state': 'failure'}, {'context': 'downstream/b', 'state': 'success'}]}]
        for ref in ({'object': {'type': 'commit', 'sha': commit}}, {'object': {'type': 'tag', 'sha': tagobj}}):
            with self.subTest(kind=ref['object']['type']):
                stub_gh(self, {'repos/o/fx/git/ref/tags/v1.0.0': [json.dumps(ref), '', 0],
                               f'repos/o/fx/git/tags/{tagobj}': [json.dumps({'object': {'type': 'commit', 'sha': commit}}), '', 0],
                               f'--paginate --slurp repos/o/fx/commits/{commit}/status?per_page=100': [json.dumps(pages), '', 0]})
                self.assertEqual(publish.GitHubSource().statuses('o/fx', 'v1.0.0'),
                                 {'downstream/a': 'success', 'x': 'failure', 'downstream/b': 'success'})
        stub_gh(self, {'repos/o/fx/git/ref/tags/v1.0.0': ['', 'gh: Not Found (HTTP 404)', 1]})
        self.assertIsNone(publish.GitHubSource().statuses('o/fx', 'v1.0.0'))
        stub_gh(self, {'repos/o/fx/git/ref/tags/v1.0.0': ['', 'HTTP 502: Bad Gateway', 1]})
        assert_dies(self, 'reading o/fx tag v1.0.0', publish.GitHubSource().statuses, 'o/fx', 'v1.0.0')
        stub_gh(self, {'repos/o/fx/git/ref/tags/v1.0.0': [json.dumps({'object': {'type': 'tree', 'sha': commit}}), '', 0]})
        assert_dies(self, 'does not name a commit', publish.GitHubSource().statuses, 'o/fx', 'v1.0.0')

    def test_local_statuses(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, 'o/fx/v1.0.0'))
        os.makedirs(os.path.join(d, 'o/fx/v1.1.0'))
        with open(os.path.join(d, 'o/fx/v1.0.0/STATUSES'), 'w') as f:
            json.dump({'downstream/a': 'success'}, f)
        src = publish.LocalSource(d)
        self.assertEqual([src.statuses('o/fx', t) for t in ('v1.0.0', 'v1.1.0', 'v2.0.0')],
                         [{'downstream/a': 'success'}, {}, None])
        self.assertEqual(src.releases('o/fx')[0]['assets'], {})   # STATUSES is not an asset


class Dependencies(unittest.TestCase):
    """A dependency on this repository's packages is met by a record served with it, at a satisfying version, in one
    of the two forms apt and dnf read alike: name, or name >= X.Y.Z."""

    kit = record('kit', '0.4.6', **{'rpm.requires': [], 'deb.Depends': []})

    def unmet(self, *records, cfg=CFG):
        return publish.unmet_dependencies(cfg, list(records))

    def test_met(self):
        self.assertEqual(self.unmet(record(), self.kit), {})          # kit-0.4 >= 0.4.6, the kit line's provide
        for key, value in (('rpm.requires', ['kit', 'kit-0.4', 'kit(x86-64) >= 0.4.0', '(kit-0.4 >= 0.4.6 or other)']),
                           ('deb.Depends', ['kit', 'kit-0.4 (>= 0.4.6)', 'libc6 (<< 9)']),
                           ('deb.Recommends', ['kit-0.4 (>= 0.4.6)'])):
            with self.subTest(value=value):
                self.assertEqual(self.unmet(record(**{key: value}), self.kit), {})

    def test_unmet(self):
        old_kit = record('kit', '0.4.5', **{'rpm.requires': [], 'deb.Depends': []})
        for records, key, why in (
                ((record(),), 'rpm', 'no release published with it provides'),            # kit not served at all
                ((record(), old_kit), 'rpm', "'kit-0.4 >= 0.4.6', which no release"),       # served, too old
                ((record(**{'rpm.requires': ['kit-0.5']}), self.kit), 'rpm', "'kit-0.5'"),   # another line
                ((record(**{'rpm.requires': ['(kit-0.4 >= 0.4.9 or other)']}), self.kit), 'rpm', 'kit-0.4 >= 0.4.9'),
                ((record(**{'rpm.requires': ['kit = 0.4.6']}), self.kit), 'rpm', 'only "name" or "name >= X.Y.Z"'),
                ((record(**{'rpm.requires': ['kit-0.4 >= 0.4']}), self.kit), 'rpm', 'only "name" or'),
                ((record(**{'rpm.requires': ['kit-0.4 >= 0:0.4.6']}), self.kit), 'rpm', 'only "name" or'),
                ((record(**{'rpm.requires': ['kit-0.4 >= 0.4.6-1']}), self.kit), 'rpm', 'only "name" or'),
                ((record(**{'rpm.requires': [], 'deb.Depends': ['kit-0.4 (<< 0.5.0)']}), self.kit), 'deb', 'only "name"'),
                ((record(**{'rpm.requires': [], 'deb.Pre-Depends': ['kit (>= 0.4.7)']}), self.kit), 'deb', r'kit \(>= 0.4.7\)'),
                # apt installs Recommends by default, from wherever it finds them.
                ((record(**{'rpm.requires': [], 'deb.Recommends': ['kit (>= 0.4.7)']}), self.kit), 'deb', r'kit \(>= 0.4.7\)'),
                # kit:any needs a Multi-Arch: allowed kit, which apt otherwise refuses.
                ((record(**{'rpm.requires': [], 'deb.Depends': ['kit:any (>= 0.4.0)']}), self.kit), 'deb', 'only "name"'),
                # dnf looks for a provider of kit-0.4(other) exactly; no record here provides it, only kit-0.4.
                ((record(**{'rpm.requires': ['kit-0.4(other) >= 0.4.6']}), self.kit), 'rpm', r'kit-0.4\(other\)'),
                ((record(**{'rpm.requires': ['kit-0.4(x86-64)']}), {**self.kit, 'rpm': {**self.kit['rpm'], 'arch': 'noarch',
                  'provides': ['kit = 0.4.6-1', 'kit-0.4 = 0.4.6-1']}}), 'rpm', r'kit-0.4\(x86-64\)'),
                # dpkg sorts 0.4.6-~1 (and 0.4.6-0~1) below 0.4.6, so apt finds no kit-0.4 >= 0.4.6 there.
                ((record(**{'rpm.requires': []}), {**self.kit, 'deb': {**self.kit['deb'], 'Version': '0.4.6-~1',
                  'Provides': ['kit-0.4 (= 0.4.6-~1)']}}), 'deb', r'kit-0.4 \(>= 0.4.6\)'),
                ((record(**{'rpm.requires': [], 'deb.Depends': ['kit (>= 0.4.6)']}),
                  {**self.kit, 'deb': {**self.kit['deb'], 'Version': '0.4.6-0~1'}}), 'deb', r'kit \(>= 0.4.6\)'),
                # An unversioned .deb Provides meets only an unversioned dependency, as apt has it.
                ((record(**{'rpm.requires': []}), {**self.kit, 'deb': {**self.kit['deb'], 'Provides': ['kit-0.4']}}),
                 'deb', 'kit-0.4 \\(>= 0.4.6\\)')):
            with self.subTest(why=why):
                got = self.unmet(*records)
                self.assertEqual(list(got), [('app', '1.0.0')])
                self.assertRegex(got[('app', '1.0.0')], why)

    def test_a_former_name_is_refused(self):
        # old-app, app's former name, is no package here: only another repository could provide it, in any field and
        # any alternative; so is old-app-1.0, the line the old package provided.
        for key, value in (('rpm.requires', ['old-app']), ('rpm.requires', ['old-app(x86-64) >= 1.0.0']),
                           ('rpm.requires', ['(libfoo or old-app)']), ('rpm.requires', ['old-app-1.0']),
                           ('deb.Depends', ['libfoo | old-app']), ('deb.Pre-Depends', ['old-app (>= 1.0.0)']),
                           ('deb.Recommends', ['old-app:any'])):
            with self.subTest(value=value):
                x = record('kit', '0.4.6', **{'rpm.requires': [], 'deb.Depends': [], key: value})
                got = self.unmet(x)
                self.assertEqual(list(got), [('kit', '0.4.6')])
                self.assertRegex(got[('kit', '0.4.6')], 'a former name of a product here')

    def test_line_packages(self):
        cfg = {**CFG, 'products': [CFG['products'][0], {**CFG['products'][1], 'package': 'kit-0.4', 'tags': (0, 4)}]}
        kit = {**self.kit, 'package': 'kit-0.4', 'rpm': {**self.kit['rpm'], 'name': 'kit-0.4', 'provides': ['kit-0.4 = 0.4.6-1']},
               'deb': {**self.kit['deb'], 'Package': 'kit-0.4', 'Provides': []}}
        app = record(**{'rpm.requires': ['kit-0.4 >= 0.4.6'], 'deb.Depends': ['kit-0.4 (>= 0.4.6)']})
        self.assertEqual(self.unmet(app, kit, cfg=cfg), {})
        self.assertEqual(list(self.unmet(record(**{'rpm.requires': ['kit-0.4 >= 0.4.7']}), kit, cfg=cfg)), [('app', '1.0.0')])
        # kit, a line's base, and kit-0.5, another line of it, are this repository's names: load_config keeps them
        # from any other product, so only another repository could provide them.
        for dep in ('kit >= 0.4.0', 'kit-0.5'):
            with self.subTest(dep=dep):
                self.assertEqual(list(self.unmet(record(**{'rpm.requires': [dep], 'deb.Depends': []}), kit, cfg=cfg)),
                                 [('app', '1.0.0')])
        # A deb revision that dpkg sorts above the bare version meets >= it.
        rev = {**kit, 'deb': {**kit['deb'], 'Version': '0.4.6-0.1'}}
        self.assertEqual(self.unmet(app, rev, cfg=cfg), {})

    def test_the_check_step_drops_until_every_dependency_is_met(self):
        # app needs kit-0.4 >= 0.4.6; kit 0.4.6 needs lib, which isn't served: kit goes, then app with it.
        cfg = {**CFG, 'products': CFG['products'] + [{**CFG['products'][1], 'package': 'lib', 'repo': 'o/lib'}]}
        kit = record('kit', '0.4.6', **{'rpm.requires': ['lib'], 'deb.Depends': []})
        chosen = [(cfg['products'][0], 'v1.0.0', 'd', 'r', {}, record()), (cfg['products'][1], 'v0.4.6', 'd', 'r', {}, kit)]
        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(publish.served_together(cfg, chosen, None), [])
        self.assertIn("o/kit v0.4.6: it depends on 'lib'", log.getvalue())
        self.assertIn("o/app v1.0.0: it depends on 'kit-0.4 >= 0.4.6'", log.getvalue())
        assert_dies(self, "it depends on 'kit-0.4 >= 0.4.6'", publish.served_together, cfg, chosen,
                    {'package': 'app', 'repo': 'o/app', 'tag': 'v1.0.0'})

    def test_sign_index_refuses_an_unmet_dependency(self):
        si = SignIndex()
        si.setUp()
        self.addCleanup(shutil.rmtree, si.dir)
        records = os.path.join(si.dir, 'records.json')
        with open(records, 'w') as f:
            json.dump({'records': [record()]}, f)
        assert_dies(self, 'app 1.0.0: it depends on', publish.sign_index_step, CFG, records, None,
                    os.path.join(si.dir, 'out'), 'https://github.com', CFG['url'], si.setup, si.key, '0' * 40)


class Redirects(unittest.TestCase):
    def test_one_line_a_repository(self):
        cfg = {**CFG, 'products': CFG['products'] + [{**CFG['products'][1], 'package': 'kit2', 'tags': (2,)}]}
        setup = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup')
        lines = publish.setup_files(cfg, setup, CFG['url'], 'https://github.com', '0' * 40)['_redirects'].splitlines()[1:]
        self.assertEqual(lines, ['/deb/pool/app/:tag/:file https://github.com/o/app/releases/download/:tag/:file 302',
                                 '/deb/pool/kit/:tag/:file https://github.com/o/kit/releases/download/:tag/:file 302'])


if __name__ == '__main__':
    unittest.main()
