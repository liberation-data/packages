#!/usr/bin/env python3
"""Stand-ins for the three hosts a client talks to, over HTTPS with a test CA, for test/e2e.sh:

  index  (packages.test)  Cloudflare Pages: serves the site folder (resolved on every request, so re-pointing a symlink
                          is an atomic deployment) and applies its _redirects file, :placeholders and * as Pages does.
                          Last-Modified, and 304 for If-Modified-Since. No Range support (a 200 every time).
  github (github.test)    github.com/<owner>/<repo>/releases/download/<tag>/<name>: 302 to the asset host with a
                          signed-looking query, cache-control: no-cache, no Last-Modified; dot-segments resolved;
                          404 text/plain for a missing asset or tag. (As measured on github.com, 2026-12-17.)
  assets (assets.test)    release-assets.githubusercontent.com: 200 with Last-Modified, ETag, Accept-Ranges; 206 for
                          a Range, ignoring If-Range as the real one does; 416 past the end; 304 for If-Modified-Since.

Every request is logged, one line each: <host> <METHOD> <path> <status> [<detail>].

usage: mock_hosts.py --site DIR --releases DIR --cert CRT --key KEY --log FILE --index-port N --github-port N --assets-port N
"""
import argparse
import email.utils
import hashlib
import mimetypes
import os
import posixpath
import re
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

a = argparse.ArgumentParser()
for opt in ('--site', '--releases', '--cert', '--key', '--log'):
    a.add_argument(opt, required=True)
for opt in ('--index-port', '--github-port', '--assets-port'):
    a.add_argument(opt, type=int, required=True)
args = a.parse_args()

lock = threading.Lock()
blobs = {}
logf = open(args.log, 'a', buffering=1)


def log(host, method, path, status, detail=''):
    with lock:
        logf.write(f'{time.strftime("%H:%M:%S")} {host} {method} {path} {status} {detail}\n'.rstrip() + '\n')


class Base(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    host = '?'

    def log_message(self, *_):
        pass

    def reply(self, status, headers=(), body=b'', head=False):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body and not head:
            self.wfile.write(body)

    def not_modified(self, path):
        ims = self.headers.get('If-Modified-Since')
        if not ims:
            return False
        try:
            return int(os.stat(path).st_mtime) <= email.utils.parsedate_to_datetime(ims).timestamp()
        except (TypeError, ValueError):
            return False

    def do_GET(self):
        self.handle_request(False)

    def do_HEAD(self):
        self.handle_request(True)


def load_redirects(site):
    rules = []
    try:
        lines = open(os.path.join(site, '_redirects')).read().splitlines()
    except FileNotFoundError:
        return rules
    for line in lines:
        parts = line.split()
        if not parts or parts[0].startswith('#'):
            continue
        rules.append((parts[0], parts[1], int(parts[2]) if len(parts) > 2 else 302))
    return rules


def match_rule(pattern, path):
    """Pages' matching: :name is one path segment, * the rest; returns the values, or None."""
    rx, names = '', []
    for tok in re.split(r'(:[A-Za-z]\w*|\*)', pattern):
        if tok == '*':
            rx += '(.*)'
            names.append('splat')
        elif tok.startswith(':'):
            rx += '([^/]+)'
            names.append(tok[1:])
        else:
            rx += re.escape(tok)
    m = re.fullmatch(rx, path)
    return dict(zip(names, m.groups())) if m else None


class Index(Base):
    host = 'index'

    def handle_request(self, head):
        site = os.path.realpath(args.site)
        path = urllib.parse.urlsplit(self.path).path
        for frm, to, status in load_redirects(site):
            vals = match_rule(frm, path)
            if vals is not None:
                for k, v in vals.items():
                    to = to.replace(':' + k, v)
                self.reply(status, [('Location', to), ('Content-Type', 'text/plain')], head=head)
                log(self.host, self.command, path, status, '-> ' + to)
                return
        rel = posixpath.normpath(urllib.parse.unquote(path)).lstrip('/')
        f = os.path.join(site, rel)
        if os.path.isdir(f):
            f = os.path.join(f, 'index.html')
        if rel.startswith('..') or not os.path.isfile(f) or os.path.basename(f).startswith('_'):
            self.reply(404, [('Content-Type', 'text/plain')], b'Not found', head)
            log(self.host, self.command, path, 404)
            return
        lm = email.utils.formatdate(os.stat(f).st_mtime, usegmt=True)
        if self.not_modified(f):
            self.reply(304, [('Last-Modified', lm)], head=head)
            log(self.host, self.command, path, 304)
            return
        body = open(f, 'rb').read()
        ctype = mimetypes.guess_type(f)[0] or 'application/octet-stream'
        self.reply(200, [('Content-Type', ctype), ('Last-Modified', lm), ('Cache-Control', 'no-cache')], body, head)
        log(self.host, self.command, path, 200)


class GitHub(Base):
    host = 'github'

    def handle_request(self, head):
        raw = urllib.parse.urlsplit(self.path).path
        norm = posixpath.normpath(urllib.parse.unquote(raw))
        parts = norm.strip('/').split('/')
        if len(parts) == 6 and parts[2:4] == ['releases', 'download']:
            f = os.path.join(args.releases, parts[0], parts[1], parts[4], parts[5])
            if os.path.isfile(f):
                st = os.stat(f)
                blob = hashlib.sha256(f'{f}:{st.st_mtime_ns}:{st.st_size}'.encode()).hexdigest()[:32]
                with lock:
                    blobs[blob] = f
                se = urllib.parse.quote(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 2100)))
                loc = (f'https://assets.test:{args.assets_port}/github-production-release-asset/1/{blob}'
                       f'?sp=r&sv=2018-11-09&sr=b&spr=https&se={se}&sig=e2e%3D&jwt=e2e.e2e.e2e'
                       f'&response-content-disposition=attachment%3B%20filename%3D{urllib.parse.quote(parts[5])}')
                self.reply(302, [('Location', loc), ('Content-Type', 'text/html; charset=utf-8'),
                                 ('Cache-Control', 'no-cache')], head=head)
                log(self.host, self.command, norm, 302, f'-> blob {blob}')
                return
        self.reply(404, [('Content-Type', 'text/plain; charset=utf-8')], b'Not Found', head)
        log(self.host, self.command, norm, 404)


class Assets(Base):
    host = 'assets'

    def handle_request(self, head):
        u = urllib.parse.urlsplit(self.path)
        blob = u.path.rsplit('/', 1)[-1]
        with lock:
            f = blobs.get(blob)
        if not f or not os.path.isfile(f) or 'sig' not in urllib.parse.parse_qs(u.query):
            self.reply(404, head=head)
            log(self.host, self.command, u.path, 404)
            return
        name = os.path.relpath(f, args.releases)
        st = os.stat(f)
        lm = email.utils.formatdate(st.st_mtime, usegmt=True)
        etag = '"0x' + blob[:15].upper() + '"'
        hdrs = [('Last-Modified', lm), ('ETag', etag), ('Accept-Ranges', 'bytes')]
        if self.headers.get('If-None-Match') == etag or self.not_modified(f):
            self.reply(304, hdrs, head=head)
            log(self.host, self.command, u.path, 304, name)
            return
        data = open(f, 'rb').read()
        rng = re.fullmatch(r'bytes=(\d*)-(\d*)', self.headers.get('Range', ''))
        if rng:
            start = int(rng.group(1) or 0)
            end = min(int(rng.group(2)) if rng.group(2) else len(data) - 1, len(data) - 1)
            if start >= len(data):
                self.reply(416, [('Content-Range', f'bytes */{len(data)}')], head=head)
                log(self.host, self.command, u.path, 416, name)
                return
            self.reply(206, hdrs + [('Content-Type', 'application/octet-stream'),
                                    ('Content-Range', f'bytes {start}-{end}/{len(data)}')], data[start:end + 1], head)
            log(self.host, self.command, u.path, 206, name)
            return
        self.reply(200, hdrs + [('Content-Type', 'application/octet-stream')], data, head)
        log(self.host, self.command, u.path, 200, name)


def serve(handler, port):
    s = ThreadingHTTPServer(('127.0.0.1', port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    s.serve_forever()


threading.Thread(target=serve, args=(Assets, args.assets_port), daemon=True).start()
threading.Thread(target=serve, args=(GitHub, args.github_port), daemon=True).start()
serve(Index, args.index_port)
