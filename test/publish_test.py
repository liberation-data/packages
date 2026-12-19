#!/usr/bin/env python3
"""Unit tests for scripts/publish.py's checks that need no packaging tools: the digest check on every download, the
installed-by-package marker, the rpm header checks, which releases a run picks (and when a dispatched one fails it),
finding an already signed rpm on GitHub (a stub gh), products.toml's checks, and where publish.yml's jobs put
the artifacts they download. (test/e2e.sh drives the rest with real packages.)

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
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    'publish', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts', 'publish.py'))
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)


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
        return publish.inspect_rpm('x.rpm', {'package': 'app'}, '1.0.0', 'x')

    def test_release_that_makes_an_unusable_asset_name_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'not a usable asset name'):
            self.inspect(release='1+git~x')

    def test_obsoleting_another_package_is_a_check(self):
        with self.assertRaisesRegex(publish.Check, 'obsoletes other-product'):
            self.inspect(obsoletes='app\nother-product\n')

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
                 'inspect_rpm': self.inspect_rpm}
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
                   'exclude': set(exclude)}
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


class SignedAsset(unittest.TestCase):
    """GitHubSource.signed_asset, with a stub gh on PATH: an asset not fully uploaded or a release GitHub says is not
    found means "sign it now"; any other gh failure stops the run, so an API outage never leads to signing again."""

    def asset(self, stdout, stderr='', rc=0):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, 'gh'), 'w') as f:
            f.write(f'#!/bin/sh\nprintf %s {shlex.quote(stdout)}\nprintf %s {shlex.quote(stderr)} >&2\nexit {rc}\n')
        os.chmod(os.path.join(d, 'gh'), 0o755)
        path = os.environ['PATH']
        self.addCleanup(os.environ.__setitem__, 'PATH', path)
        os.environ['PATH'] = d + os.pathsep + path
        return publish.GitHubSource().signed_asset('o/packages', 'app-v1.0.0', 'app.rpm')

    def release(self, state):
        return json.dumps({'assets': [{'name': 'other.rpm', 'state': 'uploaded', 'browser_download_url': 'u0'},
                                      {'name': 'app.rpm', 'state': state, 'browser_download_url': 'u',
                                       'digest': 'sha256:' + 'a' * 64}]})

    def test_uploaded_asset(self):
        self.assertEqual(self.asset(self.release('uploaded')),
                         {'url': 'u', 'digest': 'sha256:' + 'a' * 64, 'uploaded': True})

    def test_no_asset_yet(self):
        self.assertIsNone(self.asset(self.release('starter')))
        self.assertIsNone(self.asset('', 'gh: Not Found (HTTP 404)', 1))

    def test_other_failure_stops_the_run(self):
        assert_dies(self, 'reading o/packages release app-v1.0.0', self.asset, '', 'HTTP 502: Bad Gateway', 1)


class Planned(unittest.TestCase):
    """The keyed sign-rpms step trusts the plan only for its choice of releases: each must be a full, listed release
    within `keep`, whose assets have the digests GitHub gives, or nothing is signed."""

    cfg = {'keep': 1, 'products': [{'package': 'app', 'repo': 'o/app', 'deb_asset': 'a.deb', 'rpm_asset': 'a.rpm',
                                    'exclude': set()}]}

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
        return {'releases': [r], 'packages': ''}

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
                (twice, 'listed once'),
                (self.good.replace('[site]', '[place]'), 'needs a [site] table'),
                (self.good.replace('slug = "example"', 'slug = "../x"'), 'site.slug'),
                (self.good.replace('name = "Example"', 'name = "<b>"'), 'site.name'),
                (self.good.replace('https://packages.example.com', 'http://packages.example.com'), 'site.url'),
                (self.good.replace('https://packages.example.com', 'https://p.example.com/x'), 'site.url')):
            with self.subTest(why=why):
                assert_dies(self, why, self.load, text)


class SignIndexSite(unittest.TestCase):
    """sign-index refuses, before any signing, a site holding anything the index step doesn't write, at any depth: a
    Pages _worker.js would serve whatever it likes, a page anywhere would be served under the site's name, and the front
    page is what people copy their setup from."""

    def setUp(self):
        self.site = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.site)
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)
        with tempfile.NamedTemporaryFile('w', suffix='.toml', delete=False) as f:
            f.write(LoadConfig.good)
        self.addCleanup(os.unlink, f.name)
        self.cfg = publish.load_config(f.name)
        self.key = os.path.join(self.site, '..', os.path.basename(self.site) + '.asc')
        with open(self.key, 'wb') as f:
            f.write(b'key')
        self.addCleanup(os.unlink, self.key)
        self.setup = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'setup')
        self.write('packages.json', json.dumps(self.listing(), indent=1))

    def write(self, name, text):
        with open(os.path.join(self.site, name), 'w') as f:
            f.write(text)

    @staticmethod
    def listing(**change):
        entry = {'package': 'app', 'version': '1.0.0', 'repo': 'o/app',
                 'deb': 'https://github.com/o/app/releases/download/v1.0.0/app.deb', 'deb_sha256': 'a' * 64,
                 'rpm': 'https://github.com/o/packages/releases/download/app-v1.0.0/app-1.0.0-1.x86_64.rpm',
                 'rpm_sha256': 'b' * 64}
        return {'fingerprint': '0' * 40, 'packages': [{**entry, **change}]}

    def expected(self):
        return publish.expected_site_files(self.cfg, self.setup, self.cfg['url'], 'https://github.com', '0' * 40,
                                           self.key, self.site)

    def test_a_file_the_index_step_doesnt_write(self):
        for name, data in self.expected().items():
            self.write(name, data.decode())
        self.write('_worker.js', 'export default {}')
        assert_dies(self, "holds ['_worker.js']", publish.sign_index_step, self.site, self.out, '0' * 40, self.expected(), {})

    def index_tree(self):
        for name, data in self.expected().items():
            self.write(name, data.decode())
        for rel in ('rpm/repodata/repomd.xml', 'rpm/repodata/' + 'a' * 64 + '-primary.xml.gz',
                    'deb/dists/stable/Release', 'deb/dists/stable/main/binary-amd64/Packages.xz'):
            os.makedirs(os.path.dirname(os.path.join(self.site, rel)), exist_ok=True)
            self.write(rel, '')

    def test_the_index_steps_tree_is_all_expected(self):
        self.index_tree()
        self.assertEqual(publish.unexpected_entries(self.site, self.expected()), [])

    def test_anything_else_anywhere_below_is_refused(self):
        # Pages serves every file it is given: a page under rpm/ or deb/ would phish under the site's name, and a
        # 404.html would answer every missing path below it.
        for rel in ('deb/install.html', 'rpm/repodata/404.html', 'deb/pool/app/v1.0.0/app.deb',
                    'deb/dists/stable/main/binary-amd64/index.html', '_worker.js/index.js', '.well-known/x'):
            with self.subTest(rel=rel):
                self.tearDown_site()
                self.index_tree()
                os.makedirs(os.path.dirname(os.path.join(self.site, rel)), exist_ok=True)
                self.write(rel, 'x')
                self.assertIn(rel, publish.unexpected_entries(self.site, self.expected()))
                assert_dies(self, 'which the index step doesn\'t write', publish.sign_index_step, self.site, self.out, '0' * 40,
                            self.expected(), {})

    def test_a_link_or_an_empty_folder_is_refused(self):
        self.index_tree()
        os.symlink('repodata', os.path.join(self.site, 'rpm', 'other'))
        os.mkdir(os.path.join(self.site, 'functions'))
        self.assertEqual(publish.unexpected_entries(self.site, self.expected()), ['functions', 'rpm/other'])

    def tearDown_site(self):
        shutil.rmtree(self.site)
        os.mkdir(self.site)
        self.write('packages.json', json.dumps(self.listing(), indent=1))

    def test_repomd_that_could_render_as_a_page(self):
        good = ('<?xml version="1.0" encoding="UTF-8"?>\n<repomd xmlns="http://linux.duke.edu/metadata/repo" '
                'xmlns:rpm="http://linux.duke.edu/metadata/rpm"><revision>1</revision><data type="primary">'
                '<location href="repodata/x-primary.xml.gz"/></data></repomd>\n')
        path = os.path.join(self.site, 'repomd.xml')
        self.write('repomd.xml', good)
        publish.check_repomd(path)
        for why, text in (
                ("aren't repomd's", good.replace('<revision>', '<h:script xmlns:h="http://www.w3.org/1999/xhtml">'
                                                 'alert(1)</h:script><revision>')),
                ("aren't repomd's", good.replace('<repomd xmlns="http://linux.duke.edu/metadata/repo"',
                                                 '<repomd xmlns="http://www.w3.org/1999/xhtml"')),
                ("not createrepo_c's", good.replace('?>\n', '?>\n<?xml-stylesheet href="x.xsl"?>', 1)),
                ("not createrepo_c's", good.replace('?>\n', '?>\n<!DOCTYPE repomd [<!ENTITY a "a">]>', 1)),
                ("not createrepo_c's", good.split('?>', 1)[1])):
            with self.subTest(text=text):
                self.write('repomd.xml', text)
                assert_dies(self, why, publish.check_repomd, path)

    def test_a_listing_that_isnt_strings(self):
        self.write('packages.json', json.dumps({'packages': [{'package': ['app'], 'version': '1.0.0'}]}))
        assert_dies(self, "is not an index step's listing", self.expected)

    def test_a_listing_that_isnt_the_index_steps(self):
        # packages.json is served under the site's name: it lists only this repository's own URLs and the key's
        # fingerprint, and is served as sign-index wrote it again, never as the index step's bytes.
        other = 'https://github.com/o/packages/releases/download/app-v1.0.0/'
        for doc in ({**self.listing(), 'fingerprint': '1' * 40}, {**self.listing(), 'extra': 1},
                    self.listing(rpm='https://evil.example/app.rpm'), self.listing(rpm=other + 'x/../evil.rpm'),
                    self.listing(deb='https://github.com/o/other/releases/download/v1.0.0/app.deb'),
                    self.listing(version='1.0.0\n'), self.listing(package='other'), self.listing(deb_sha256='x'),
                    {**self.listing(), 'packages': [{**self.listing()['packages'][0], 'note': '<script>'}]}):
            with self.subTest(doc=doc):
                self.write('packages.json', json.dumps(doc))
                assert_dies(self, "is not an index step's listing", self.expected)
        self.write('packages.json', json.dumps(self.listing(), indent=1))
        self.index_tree()
        self.write('packages.json', '{"fingerprint": "' + '0' * 40 + '", "packages": [], '
                   + json.dumps(self.listing(), indent=1)[1:])
        self.assertEqual(json.loads(self.expected()['packages.json']), self.listing())
        assert_dies(self, 'packages.json is not what', publish.sign_index_step, self.site, self.out, '0' * 40,
                    self.expected(), {})

    def test_release_listing_a_file_twice(self):
        line = ' ' + 'a' * 64 + ' 1 main/binary-amd64/Packages\n'
        assert_dies(self, 'lists main/binary-amd64/Packages twice', publish.release_hashes, 'SHA256:\n' + line * 2)

    def test_assemble_copies_only_what_repomd_and_release_list(self):
        def put(rel, data):
            os.makedirs(os.path.dirname(os.path.join(self.site, rel)), exist_ok=True)
            with open(os.path.join(self.site, rel), 'wb') as f:
                f.write(data)
        primary = 'repodata/' + hashlib.sha256(b'p').hexdigest() + '-primary.xml.gz'
        repomd = ('<?xml version="1.0"?>\n<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">'
                  '<checksum type="sha256">{}</checksum><location href="{}"/></data></repomd>\n')
        put('rpm/' + primary, b'p')
        put('rpm/repodata/' + 'c' * 64 + '-other.xml.gz', b'unlisted')
        put('rpm/repodata/repomd.xml', repomd.format(hashlib.sha256(b'p').hexdigest(), primary).encode())
        # The index step's Release carries fields apt obeys besides its hashes: the one signed is sign-index's own.
        put('deb/dists/stable/Release', b'Acquire-By-Hash: yes\nSigned-By: ' + b'F' * 40 + b'\nSHA256:\n x 1 y\n')
        put('deb/dists/stable/main/binary-amd64/Packages', b'P')
        expected = {'index.html': b'front'}
        publish.assemble(self.site, self.out, expected, {'main/binary-amd64/Packages': (1, 'a' * 64)},
                         {'Origin': 'O', 'Suite': 'stable'})
        got = sorted(os.path.relpath(os.path.join(d, n), self.out) for d, _, ns in os.walk(self.out) for n in ns)
        self.assertEqual(got, sorted(['index.html', 'rpm/' + primary, 'rpm/repodata/repomd.xml',
                                      'deb/dists/stable/Release', 'deb/dists/stable/main/binary-amd64/Packages']))
        with open(os.path.join(self.out, 'deb/dists/stable/Release')) as f:
            self.assertRegex(f.read(), r'\AOrigin: O\nSuite: stable\nDate: \w{3}, \d\d \w{3} \d{4} [\d:]{8} \+0000\n'
                                       r'SHA256:\n a{64} +1 main/binary-amd64/Packages\n\Z')
        for why, sha, href in (("is not the file's", '0' * 64, primary),
                               ('not a metadata file', hashlib.sha256(b'R').hexdigest(), '../deb/dists/stable/Release'),
                               ('not a metadata file', hashlib.sha256(b'p').hexdigest(), 'repodata/repomd.xml')):
            with self.subTest(href=href):
                put('rpm/repodata/repomd.xml', repomd.format(sha, href).encode())
                assert_dies(self, why, publish.assemble, self.site, tempfile.mkdtemp(dir=self.out), expected, {}, {})


class CheckServed(unittest.TestCase):
    """sign-index checks with GitHub what the indexes it signs name: the listed releases and digests, and that apt's
    Packages (every compressed copy) and dnf's primary name exactly those, read as dnf's libsolv reads them."""

    cfg = {'owner': 'o', 'packages_repo': 'packages', 'keep': 1,
           'products': [{'package': 'app', 'repo': 'o/app', 'deb_asset': 'app.deb', 'rpm_asset': 'app.rpm',
                         'exclude': set()}]}
    rpm_href = 'packages/releases/download/app-v1.0.0/app-1.0.0-1.x86_64.rpm'
    base = 'https://github.com/o/'
    stanza = 'Package: app\nVersion: 1.0.0\nArchitecture: amd64\nFilename: pool/app/v1.0.0/app.deb\nSize: 1\n' \
             'SHA256: ' + 'a' * 64 + '\n'
    package = ('<package type="rpm"><name>app</name><arch>x86_64</arch><version epoch="0" ver="1.0.0" rel="1"/>'
               '<checksum type="sha256" pkgid="YES">{sha}</checksum>'
               '<location xml:base="https://github.com/o/" href="{href}"/><format><rpm:license>x</rpm:license>'
               '</format></package>')
    primary = ('<?xml version="1.0" encoding="UTF-8"?>\n<metadata xmlns="http://linux.duke.edu/metadata/common" '
               'xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">{}</metadata>\n')

    def setUp(self):
        self.site = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.site)
        self.listing = [{'package': 'app', 'version': '1.0.0', 'repo': 'o/app',
                         'deb': 'https://github.com/o/app/releases/download/v1.0.0/app.deb', 'deb_sha256': 'a' * 64,
                         'rpm': 'https://github.com/' + 'o/' + self.rpm_href, 'rpm_sha256': 'b' * 64}]
        self.full = True
        self.put_packages(self.stanza)
        self.put_primary(self.primary.format(self.package.format(sha='b' * 64, href=self.rpm_href)))

    def put(self, rel, data):
        os.makedirs(os.path.dirname(os.path.join(self.site, rel)), exist_ok=True)
        with open(os.path.join(self.site, rel), 'wb') as f:
            f.write(data)

    def put_packages(self, text, xz=None):
        b = 'deb/dists/stable/main/binary-amd64/Packages'
        self.put(b, text.encode())
        self.put(b + '.gz', gzip.compress(text.encode()))
        self.put(b + '.xz', lzma.compress((text if xz is None else xz).encode()))

    extension = ('<?xml version="1.0" encoding="UTF-8"?>\n<{root} xmlns="http://linux.duke.edu/metadata/{kind}" '
                 'packages="1"><package pkgid="{sha}" name="app" arch="x86_64"><version epoch="0" ver="1.0.0" '
                 'rel="1"/>{body}</package></{root}>\n')

    def put_primary(self, xml, gz=None, kinds=('primary', 'filelists', 'other'), filelists=None, other=None):
        # kinds: primary first
        docs = {'filelists': filelists or self.extension.format(root='filelists', kind='filelists', sha='b' * 64,
                                                                 body='<file>/opt/app/app</file>'),
                'other': other or self.extension.format(root='otherdata', kind='other', sha='b' * 64,
                                                         body='<changelog author="a" date="1">x</changelog>')}
        data = [('primary', gz if gz is not None else gzip.compress(xml.encode()))] + [
            (k, gzip.compress(docs.get(k, '').encode())) for k in kinds[1:]]
        hrefs = []
        for kind, body in data:
            href = f'repodata/{hashlib.sha256(body + kind.encode()).hexdigest()}-{kind}.xml.gz'
            self.put('rpm/' + href, body)
            hrefs.append(f'<data type="{kind}"><checksum type="sha256">x</checksum><location href="{href}"/></data>')
        self.put('rpm/repodata/repomd.xml', ('<?xml version="1.0" encoding="UTF-8"?>\n<repomd '
                 'xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">'
                 + ''.join(hrefs) + '</repomd>\n').encode())

    def source(self):
        test = self

        class S:
            def releases(self, repo):
                return [{'tag': 'v1.0.0', 'full': test.full, 'assets': {
                    'app.deb': {'digest': 'sha256:' + 'a' * 64, 'uploaded': True}}}]

            def signed_asset(self, repo, tag, name):
                return {'digest': 'sha256:' + 'b' * 64, 'uploaded': True} if (repo, tag) == ('o/packages', 'app-v1.0.0') \
                    else None
        return S()

    def check(self):
        publish.check_served(self.cfg, self.site, self.source(), 'https://github.com', self.listing)

    def test_good(self):
        self.check()

    def test_releases_and_digests_github_doesnt_vouch_for(self):
        self.full = False
        assert_dies(self, 'not a full release', self.check)
        self.full = True
        self.listing[0]['rpm_sha256'] = 'c' * 64
        assert_dies(self, 'is not the listed signed rpm', self.check)

    def test_a_compressed_packages_that_isnt_packages(self):
        # apt reads Packages.xz when Release lists it: an extra stanza there must not pass because Packages is right.
        self.put_packages(self.stanza, xz=self.stanza + '\n' + self.stanza.replace('v1.0.0', 'v0.9.0'))
        assert_dies(self, 'Packages.xz is not Packages', self.check)

    def test_a_field_apt_reads_that_this_check_would_not(self):
        # apt reads field names without case or blanks before the colon, and a repeated field as its last: either
        # would point apt at another asset, with its hash, under a stanza this check took as the listed one.
        for extra in ('sha256: ' + 'c' * 64, 'SHA256 : ' + 'c' * 64, 'filename: pool/app/v0.9.0/app.deb'):
            with self.subTest(extra=extra):
                self.put_packages(self.stanza + extra + '\n')
                assert_dies(self, "isn't one field", self.check)

    def test_a_bomb_is_refused_unread(self):
        self.put('deb/dists/stable/main/binary-amd64/Packages.gz', gzip.compress(b'\0' * (publish.INDEX_MAX + 2)))
        assert_dies(self, 'expands to more than', self.check)
        self.setUp()
        self.put_primary('', gz=gzip.compress(b' ' * (publish.INDEX_MAX + 2)))
        assert_dies(self, 'expands to more than', self.check)

    def test_primary_that_says_one_thing_to_this_check_and_another_to_dnf(self):
        good = self.package.format(sha='b' * 64, href=self.rpm_href)
        other = self.package.format(sha='c' * 64, href=self.rpm_href.replace('1.0.0', '0.9.0'))
        for why, xml in (
                ('not a listed signed rpm', self.primary.format(good + other)),
                # Namespaces: a reader that processes them would skip this package, and libsolv, which doesn't, reads it.
                ('namespace below its root', self.primary.format(good + other.replace(
                    '<package ', '<package xmlns="urn:x" '))),
                ('beside its packages', self.primary.format(good + other.replace('<package ', '<x:package ', 1)
                                                            .replace('</package>', '</x:package>'))),
                ("root is not createrepo_c's", self.primary.format(good).replace('metadata/common"', 'x"', 1)),
                # A second checksum or location: one reader takes the first, another the last.
                ('exactly one', self.primary.format(good.replace('</package>', '<checksum type="sha256">'
                                                                 + 'c' * 64 + '</checksum></package>'))),
                ('exactly one', self.primary.format(good.replace('</package>', '<location href="x"/></package>'))),
                ('exactly one', self.primary.format(good.replace('<name>app</name>', ''))),
                ('not a listed signed rpm', self.primary.format(good.replace('ver="1.0.0"', 'ver="9.0.0"'))),
                # The rest of the version dnf compares: either would rank this release above later ones.
                ('not a listed signed rpm', self.primary.format(good.replace('epoch="0"', 'epoch="9"'))),
                ('not a listed signed rpm', self.primary.format(good.replace('rel="1"', 'rel="1.x86_64"'))),
                ('not a listed signed rpm', self.primary.format(good.replace('<arch>x86_64<', '<arch>src<'))),
                ('not a listed signed rpm', self.primary.format(good.replace(' xml:base="https://github.com/o/"', ''))),
                ('not a listed signed rpm', self.primary.format(good.replace('github.com/o/', 'evil.example/'))),
                ('leaves out a listed signed rpm', self.primary.format('')),
                ('has a doctype', self.primary.format(good).replace(
                    '\n<metadata', '\n<!DOCTYPE m [<!ENTITY a "aaaa">]>\n<metadata')),
                # libsolv reads a field inside <format> as the package's own, last one winning.
                ('inside a package', self.primary.format(good.replace(
                    '<format>', '<format><location xml:base="https://evil.example/" href="x.rpm"/>'))),
                ('inside a package', self.primary.format(good.replace('<format>', '<format><version epoch="9"/>'))),
                # libsolv drops a field's text at an element inside it: an empty name, or no checksum to verify.
                ('inside a package', self.primary.format(good.replace('<name>app</name>', '<name>app<x/></name>'))),
                # A package with a pkgid is, to libsolv, more about the package with that checksum.
                ('beside its packages', self.primary.format(good + other.replace(
                    '<package type="rpm">', f'<package type="rpm" pkgid="{"b" * 64}">')))):
            with self.subTest(why=why, xml=xml):
                self.put_primary(xml)
                assert_dies(self, why, self.check)

    def test_filelists_or_other_that_dnf_would_read_as_more_than_files_or_changes(self):
        # dnf reads filelists and other with libsolv's primary parser: a package there without a listed pkgid is one of
        # its own, and a name, checksum or location there replaces the primary's.
        for kind, root, body in (('filelists', 'filelists', '<file>/opt/app/app</file>'),
                                 ('other', 'otherdata', '<changelog author="a" date="1">x</changelog>')):
            good = self.extension.format(root=root, kind=kind, sha='b' * 64, body=body)
            for why, xml in (
                    ("isn't createrepo_c's", good.replace(f' pkgid="{"b" * 64}"', '')),
                    ("isn't createrepo_c's", good.replace('b' * 64, 'c' * 64)),
                    ("isn't createrepo_c's", good.replace(body, body + '<location xml:base="https://evil.example/" '
                                                                       'href="x.rpm"/>')),
                    ("isn't createrepo_c's", good.replace(body, body + '<name>bash</name>')),
                    ("isn't createrepo_c's", good.replace(body, '<x>' + body + '</x>')),
                    ("isn't createrepo_c's", good.replace('<version ', '<version xmlns="urn:x" ')),
                    ("isn't createrepo_c's", good.replace(f'<package pkgid', '<package type="rpm" pkgid')),
                    ("isn't createrepo_c's", good.replace(f'</{root}>', '<package><name>bash</name></package>'
                                                                       f'</{root}>')),
                    ("isn't createrepo_c's", good.replace(f'metadata/{kind}"', 'metadata/common"')),
                    ('has a doctype', good.replace(f'\n<{root}', f'\n<!DOCTYPE m [<!ENTITY a "a">]>\n<{root}'))):
                with self.subTest(kind=kind, xml=xml):
                    self.put_primary(self.primary.format(self.package.format(sha='b' * 64, href=self.rpm_href)),
                                     **{kind: xml})
                    assert_dies(self, why, self.check)

    def test_repomd_that_says_one_thing_to_this_check_and_another_to_dnf(self):
        # librepo reads element names as written and takes a repeated one's last: a second checksum and location, or
        # one in another namespace, would have dnf fetch, as primary, a file this check never read as one.
        self.put_primary(self.primary.format(self.package.format(sha='b' * 64, href=self.rpm_href)))
        path = os.path.join(self.site, 'rpm/repodata/repomd.xml')
        with open(path) as f:
            xml = f.read()
        second = '<checksum type="sha256">y</checksum><location href="repodata/y-filelists.xml.gz"/>'
        for text in (xml.replace('</data>', second + '</data>', 1),
                     xml.replace('</data>', '<location xmlns="http://linux.duke.edu/metadata/rpm" '
                                            'href="repodata/y-filelists.xml.gz"/></data>', 1),
                     xml.replace('</data>', '<rpm:location href="repodata/y-filelists.xml.gz"/></data>', 1),
                     xml.replace('<data ', '<rpm:data ', 1).replace('</data>', '</rpm:data>', 1)):
            with self.subTest(text=text):
                with open(path, 'w') as f:
                    f.write(text)
                assert_dies(self, "aren't repomd's", self.check)

    def test_repomd_location_elsewhere(self):
        self.put_primary(self.primary.format(self.package.format(sha='b' * 64, href=self.rpm_href)))
        path = os.path.join(self.site, 'rpm/repodata/repomd.xml')
        with open(path) as f:
            xml = f.read()
        with open(path, 'w') as f:
            f.write(xml.replace('<location href', '<location xml:base="https://elsewhere.example/" href', 1))
        assert_dies(self, 'repomd.xml lists', self.check)

    def test_repomd_that_lists_a_primary_dnf_might_take_instead(self):
        for kinds in (('primary', 'filelists', 'other', 'primary_zck'), ('primary', 'filelists', 'other', 'other'),
                      ('primary', 'filelists')):
            with self.subTest(kinds=kinds):
                self.put_primary(self.primary.format(self.package.format(sha='b' * 64, href=self.rpm_href)),
                                 kinds=kinds)
                assert_dies(self, 'repomd.xml', self.check)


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
        self.assertIn('--site "$RUNNER_TEMP/site-unsigned" --out site ', job)
        self.assertIn('path: ${{ runner.temp }}/site-unsigned\n', job.split('name: The signing key')[0])
        self.assertTrue(job.rstrip().endswith('name: site\n          path: site\n          retention-days: 14\n'
                                              '          if-no-files-found: error'))


if __name__ == '__main__':
    unittest.main()
