#!/usr/bin/env python3
"""Bandingkan jawaban Rust dengan NMS Python memakai database uji sementara.

Pakai: tools/compat.py <folder nms-ztec320> <biner salfanet-nms>
"""
import base64
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zlib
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


def session_data(set_cookie):
    value = set_cookie.split(';')[0].split('=', 1)[1]
    packed = value.startswith('.')
    part = value.lstrip('.').split('.')[0]
    raw = base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
    return json.loads(zlib.decompress(raw) if packed else raw)


def log_rows(db, after):
    return db.execute('SELECT action, category, target, detail, username, user_id, ip_address, '
                      'ip_country, user_agent FROM action_logs WHERE id > ? ORDER BY id', (after,)).fetchall()


def last_log(db):
    return db.execute('SELECT COALESCE(MAX(id), 0) FROM action_logs').fetchone()[0]


def login_tests(db, source, env):
    """Skenario yang sama dijalankan di Python dan Rust; jawaban dan log harus sama."""
    weak = 'admin' + '123'
    good = '-'.join(['uji', 'sandi', 'lama'])
    from werkzeug.security import generate_password_hash
    for name, method in (('scryptuser', 'scrypt'), ('pbkuser', 'pbkdf2:sha256:1000')):
        db.execute('INSERT OR REPLACE INTO users(full_name, username, password_hash, is_super_admin, '
                   'must_change_password) VALUES (?, ?, ?, 0, 0)',
                   (name, name, generate_password_hash(good, method=method)))
    db.execute("UPDATE users SET must_change_password = 0 WHERE username = 'admin'")
    db.commit()

    def run(port):
        head = {'X-Forwarded-For': '127.0.0.1', 'CF-Connecting-IP': '198.51.100.7',
                'CF-IPCountry': 'ID', 'User-Agent': "uji 'agen'"}
        mark = last_log(db)
        out = []

        def call(method, path, cookie=None, body=None, extra=None):
            status, headers, data = request(port, method, path, cookie, body, dict(head, **(extra or {})))
            try:
                data = json.loads(data)
            except ValueError:
                pass
            return status, headers, data

        def login(user, password, path='/api/auth/login'):
            return call('POST', path, body={'username': user, 'password': password})

        for user, password in (('scryptuser', good), ('pbkuser', good)):
            status, headers, data = login(user, password)
            assert status == 200, (port, user, status, data)
            out.append((status, data, session_data(headers['set-cookie'])))
        cookie = headers['set-cookie'].split(';')[0]
        assert request(PY, 'GET', '/api/auth/me', cookie, headers=head)[0] == 200, 'Python menolak cookie'

        status, headers, data = call('POST', '/api/auth/logout', cookie)
        out.append((status, data))  # tanpa X-Requested-With
        status, headers, data = call('POST', '/api/auth/logout', cookie,
                                     extra={'X-Requested-With': 'uji'})
        # Python menyisakan sesi kosong, Rust menghapus cookie: keduanya tanpa pengguna
        assert (headers['set-cookie'].startswith('session=;')
                or '_user_id' not in session_data(headers['set-cookie'])), headers
        out.append((status, data))
        out.append(call('POST', '/api/auth/logout', extra={'X-Requested-With': 'uji'})[0])

        status, _, data = login('admin', weak)
        assert status == 200 and data['user']['must_change_password'], data
        out.append(data['user']['must_change_password'])
        db.execute("UPDATE users SET must_change_password = 0 WHERE username = 'admin'")
        db.commit()

        # lima gagal lalu diblokir, termasuk lewat jalur ter-encode dan sandi yang benar
        for user in ('admin', 'tidakada', 'admin', 'tidakada', 'admin'):
            status, _, data = login(user, 'salah')
            out.append((status, data))
        for path in ('/api/auth/login', '/api/auth/%6Cogin'):
            status, _, data = login('scryptuser', good, path)
            assert status == 429 and 880 < data['retry_after'] <= 900, (port, path, status, data)
            out.append((status, data['error_code']))
        rows = [tuple('(diblokir)' if isinstance(v, str) and v.startswith('Login diblokir') else v
                      for v in row) for row in log_rows(db, mark)]
        return out, rows

    python, rust = run(PY), run(RS)
    for i, (a, b) in enumerate(zip(python[0], rust[0])):
        assert a == b, ('jawaban beda', i, a, b)
    assert len(python[0]) == len(rust[0])
    assert python[1] == rust[1], ('log beda', python[1], rust[1])
    print(f'OK login/logout sama ({len(rust[0])} jawaban, {len(rust[1])} baris log)')

    check = ('from app import app\nfrom audit_chain import verify_chain\n'
             'with app.app_context():\n    r = verify_chain()\n    print("CHAIN", r["verified"], r["detail"])')
    done = subprocess.run([sys.executable, '-c', check], cwd=source, env=env,
                          capture_output=True, text=True, timeout=120)
    assert 'CHAIN True' in done.stdout, (done.stdout, done.stderr[-2000:])
    print('OK rantai hash log aktivitas diverifikasi Python')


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

        login_tests(db, source, env)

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
