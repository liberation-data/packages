#!/usr/bin/env python3
"""Unit tests for scripts/publish.py's checks that need no packaging tools: the digest check on every download and the
installed-by-package marker. (test/e2e.sh drives the rest with real packages.)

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


if __name__ == '__main__':
    unittest.main()
