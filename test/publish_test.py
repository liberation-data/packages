#!/usr/bin/env python3
"""Unit tests for scripts/publish.py's checks that need no packaging tools: the digest check on every download, the
installed-by-package marker and the rpm header checks. (test/e2e.sh drives the rest with real packages.)

  python3 -I test/publish_test.py
"""
import hashlib
import importlib.util
import os
import shutil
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

    def inspect(self, release='1', obsoletes='', identity='a' * 64 + ' ' + 'b' * 64):
        answers = {'%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n': f'app\n1.0.0\n{release}\nx86_64\n',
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


if __name__ == '__main__':
    unittest.main()
