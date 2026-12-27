#!/usr/bin/env python3
"""Bandingkan jawaban Rust dengan NMS Python memakai database uji sementara.

Pakai: tools/compat.py <folder nms-ztec320> <biner salfanet-nms>
"""
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PY, WS, RS = 5611, 8611, 5612
SAME_HEADERS = ('content-type', 'x-frame-options', 'x-content-type-options', 'referrer-policy',
                'permissions-policy', 'content-security-policy', 'cache-control', 'cdn-cache-control')


def request(port, method, path, cookie=None, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
    head = dict(headers or {})
    if cookie:
        head['Cookie'] = cookie
    if body is not None:
        head['Content-Type'] = 'application/json'
        body = json.dumps(body)
    conn.request(method, path, body=body, headers=head)
    res = conn.getresponse()
    data = res.read()
    out = {k.lower(): v for k, v in res.getheaders()}
    conn.close()
    return res.status, out, data


def wait(port):
    for _ in range(120):
        try:
            request(port, 'GET', '/api/auth/me')
            return
        except OSError:
            time.sleep(0.5)
    sys.exit(f'server di port {port} tidak hidup')


def same_me(cookie, label):
    ps, ph, pb = request(PY, 'GET', '/api/auth/me', cookie)
    rs, rh, rb = request(RS, 'GET', '/api/auth/me', cookie)
    assert ps == rs == 200, (label, ps, rs, pb, rb)
    assert rh.get('x-nms-engine') == 'rust', (label, 'tidak dilayani Rust')
    assert json.loads(pb) == json.loads(rb), (label, pb, rb)
    for name in SAME_HEADERS:
        assert ph.get(name) == rh.get(name), (label, name, ph.get(name), rh.get(name))
    print('OK', label)
    return rh['set-cookie'].split(';')[0]


def main():
    source = Path(sys.argv[1]).resolve() / 'backend'
    binary = Path(sys.argv[2]).resolve()
    data = Path(tempfile.mkdtemp(prefix='nms-compat-'))
    (data / 'instance').mkdir()
    env = dict(os.environ, NMS_DATA_DIR=str(data), SESSION_COOKIE_SECURE='0',
               FLASK_ENV='development', NMS_RUST_LISTEN=f'127.0.0.1:{RS}',
               NMS_PYTHON_BACKEND=f'127.0.0.1:{PY}')
    env.pop('DATABASE_URL', None)
    env.pop('SECRET_KEY', None)
    procs = []
    log = open(data / 'python.log', 'w')
    try:
        procs.append(subprocess.Popen(
            [sys.executable, 'run_server.py', '--port', str(PY), '--ws-port', str(WS),
             '--host', '127.0.0.1', '--ws-host', '127.0.0.1'],
            cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT))
        wait(PY)
        procs.append(subprocess.Popen([str(binary)], env=env))
        wait(RS)

        # login lewat Rust (diteruskan ke Python)
        status, head, body = request(RS, 'POST', '/api/auth/login',
                                     body={'username': 'admin', 'password': 'admin123'})
        assert status == 200, (status, body)
        cookie = head['set-cookie'].split(';')[0]
        renewed = same_me(cookie, 'admin baru login')
        status, _, body = request(PY, 'GET', '/api/auth/me', renewed)
        assert status == 200, ('cookie perpanjangan Rust ditolak Python', status, body)
        print('OK cookie Rust diterima Python')

        db = sqlite3.connect(data / 'instance' / 'nms.db')
        for label, sql in (
            ('tanpa role, tema kosong', "UPDATE users SET role_id=NULL, theme=NULL, language='', phone=NULL"),
            ('nama NMS dan logo', "INSERT OR REPLACE INTO system_config(key,value) VALUES "
                                  "('nms_name','Uji NMS'),('nms_logo_url','/static/logo.png')"),
        ):
            db.executescript(sql) if 'INSERT' not in sql else db.execute(sql)
            db.commit()
            same_me(cookie, label)

        for label, bad in (('tanpa cookie', None), ('cookie palsu', cookie[:-4] + 'AAAA')):
            ps, _, pb = request(PY, 'GET', '/api/auth/me', bad)
            rs, _, rb = request(RS, 'GET', '/api/auth/me', bad)
            assert ps == rs == 401 and json.loads(pb) == json.loads(rb), (label, ps, rs)
            print('OK', label)

        db.execute('DELETE FROM users')
        db.commit()
        status, _, _ = request(RS, 'GET', '/api/auth/me', cookie)
        assert status == 401, ('pengguna dihapus', status)
        print('OK pengguna dihapus')
        db.close()

        for method, path in (('GET', '/'), ('GET', '/api/tidak-ada'), ('POST', '/api/tidak-ada')):
            ps, _, pb = request(PY, method, path)
            rs, _, rb = request(RS, method, path)
            assert (ps, pb) == (rs, rb), (method, path, ps, rs)
            print('OK diteruskan', method, path, rs)
    except Exception:
        print((data / 'python.log').read_text()[-3000:])
        raise
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=20)
        log.close()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == '__main__':
    main()
