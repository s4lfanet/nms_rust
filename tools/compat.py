#!/usr/bin/env python3
"""Bandingkan jawaban Rust dengan NMS Python memakai database uji sementara.

Pakai: tools/compat.py <folder nms-ztec320> <biner salfanet-nms>
"""
import base64
import http.client
import http.server
import hashlib
import json
import re
import threading
import urllib.parse
import socket
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zlib
from datetime import datetime, timedelta, timezone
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
            status, _, data = login(user, 'sa' + 'lah')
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


def snapshot(db):
    copy = sqlite3.connect(':memory:')
    db.backup(copy)
    return copy


def state(db):
    return [
        db.execute('SELECT id, full_name, username, role_id, is_super_admin, phone, profile_image, '
                   'sidebar_name, must_change_password, theme, language FROM users ORDER BY id').fetchall(),
        db.execute('SELECT id, name, description, is_system, permissions FROM roles ORDER BY id').fetchall(),
        db.execute("SELECT value FROM system_config WHERE key = 'nms_name'").fetchall(),
        db.execute('SELECT user_id, node_type, node_id FROM technician_areas ORDER BY id').fetchall(),
    ]


def action_tests(db):
    """Aksi notifikasi & pemeliharaan: isi tabel sesudahnya harus sama."""
    tables = ('notifications', 'maintenance_windows')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    admin = headers['set-cookie'].split(';')[0]

    def snapshot():
        return {t: db.execute(f'SELECT * FROM {t} ORDER BY id').fetchall() for t in tables}

    def restore(state):
        for t, saved in state.items():
            db.execute(f'DELETE FROM {t}')
            for row in saved:
                db.execute(f"INSERT INTO {t} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def insert(table, **v):
        for _, name, _, required, default, key in db.execute(f'PRAGMA table_info({table})').fetchall():
            if required and not key and default is None and name not in v:
                v[name] = 0
        return db.execute(f"INSERT INTO {table} ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                          list(v.values())).lastrowid

    ids = [insert('notifications', title=f'n{i}', category=c, is_read=0, acknowledged=0)
           for i, c in enumerate(('offline', 'unconfig', 'status', 'los', 'status', 'signal'))]
    window = insert('maintenance_windows', reason='uji', created_by='admin', created_at='2026-12-01 00:00:00.000000',
                    start_time='2026-12-01 00:00:00.000000', end_time='2026-12-02 00:00:00.000000')
    db.commit()
    calls = [('POST', f'/api/notifications/{ids[0]}/read'), ('POST', '/api/notifications/999999/read'),
             ('POST', f'/api/notifications/{ids[1]}/acknowledge'), ('POST', '/api/notifications/999999/acknowledge'),
             ('POST', '/api/notifications/read-all?type=alarm'), ('POST', '/api/notifications/acknowledge-all?type=general'),
             ('DELETE', f'/api/notifications/{ids[2]}'), ('DELETE', '/api/notifications/999999'),
             ('POST', '/api/notifications/read-all?type=unregister'), ('POST', '/api/notifications/read-all'),
             ('POST', '/api/notifications/acknowledge-all'), ('POST', '/api/notifications/clear'),
             ('DELETE', f'/api/maintenance/{window}'), ('DELETE', f'/api/maintenance/{window}')]
    start = snapshot()

    def run(port):
        restore(start)
        mark = last_log(db)
        out = []
        for method, path in calls:
            status, headers, data = request(port, method, path, admin, None, {'X-Requested-With': 'uji'})
            if port == RS:
                assert headers.get('x-nms-engine') == 'rust', (method, path, status, data)
            out.append((method, path, status, json.loads(data)))
            state = snapshot()
            # acknowledged_at berbeda menurut jam; cukup terisi atau tidak
            columns = [r[1] for r in db.execute('PRAGMA table_info(notifications)')]
            at = columns.index('acknowledged_at')
            out.append([tuple(v if i != at else v is not None for i, v in enumerate(r))
                        for r in state['notifications']])
            out.append(len(state['maintenance_windows']))
        out.append(log_rows(db, mark))
        return out

    python, rust = run(PY), run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('aksi beda', a, b)
    print(f'OK sama aksi notifikasi & pemeliharaan ({len(calls)} permintaan)')


def ftth_write_tests(db, env):
    """Simpan FTTH: rangkaian yang sama di Python dan Rust; jawaban, tabel, log harus sama."""
    tables = ('ftth_otb', 'ftth_odc', 'ftth_odp', 'ftth_jc', 'ftth_jc_splice', 'ftth_odp_port', 'ftth_otb_port',
              'ftth_pon_port', 'ftth_fiber_core', 'ftth_core_assignment_history', 'system_config', 'onus')
    stamps = ('created_at', 'updated_at')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    onu = db.execute('SELECT id FROM onus WHERE id NOT IN (SELECT onu_id FROM ftth_odp_port WHERE onu_id IS NOT NULL) '
                     'ORDER BY id LIMIT 1').fetchone()[0]

    def snapshot():
        return {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def scrub(value):
        """Waktu simpan berbeda antar jalan; isi lain harus persis."""
        if isinstance(value, dict):
            return {k: (v is not None if k in stamps else scrub(v)) for k, v in value.items()}
        if isinstance(value, list):
            return [scrub(v) for v in value]
        return value

    def comparable():
        out = {}
        for n in tables:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info({n})')]
            out[n] = [scrub(dict(zip(columns, row))) for row in db.execute(f'SELECT * FROM {n} ORDER BY id')]
        out['system_config'] = [{k: v for k, v in r.items() if not k.startswith('gmaps') and k != 'value'}
                                if str(r['key']).startswith('gmaps') else r for r in out['system_config']]
        # Poller Python menulis denyutnya sendiri kapan saja; bukan hasil permintaan yang diuji.
        out['system_config'] = [r for r in out['system_config'] if not str(r.get('key')).startswith('job_beat_')]
        return out

    state = snapshot()
    nxt = {n: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {n}').fetchone()[0] + 1 for n in tables}
    jc, otb, odc, odp, pon, splice = (nxt[n] for n in (
        'ftth_jc', 'ftth_otb', 'ftth_odc', 'ftth_odp', 'ftth_pon_port', 'ftth_jc_splice'))
    jc2, otb2, odc2, odp2 = jc + 1, otb + 1, odc + 1, odp + 1
    port = nxt['ftth_odp_port']
    n, x = True, False  # dilayani Rust / diserahkan ke Python
    field = {'cable_label': '  FO-1  ', 'cable_type': 'ADSS', 'cable_cores': 24, 'cable_route': 'T1-T2',
             'node_status': '', 'installed_at': '2026-03-04T00:00:00'}
    calls = [
        (n, 'POST', '/api/ftth/otb', {'name': 'OTB uji', 'olt_id': olt, 'pon_port': 'gpon-olt_1/1/1',
                                      'total_cores': 4, 'latitude': -6, 'longitude': 106.5, **field}),
        (x, 'POST', '/api/ftth/otb', {'name': 'x', 'cable_type': 'aneh'}),
        (n, 'POST', '/api/ftth/jc', {'name': 'JC uji', 'parent_type': 'otb', 'parent_id': otb, 'total_cores': 4,
                                     'cable_length_meters': 120.5, 'cable_attenuation_per_km': None}),
        (n, 'POST', f'/api/ftth/jc/{jc}/splice', {'core_in': 1, 'core_out': 2, 'label': 'a'}),
        (x, 'POST', f'/api/ftth/jc/{jc}/splice', {'core_in': 2, 'core_out': 2}),
        (x, 'POST', f'/api/ftth/jc/{jc}/splice', {'core_in': 2, 'core_out': 99}),
        (n, 'PUT', f'/api/ftth/jc/{jc}/splice/{splice}', {'core_in': 2, 'core_out': 3, 'tube_in_label': 't'}),
        (n, 'POST', '/api/ftth/odc', {'name': 'ODC uji', 'feed_source': 'jc', 'jc_id': jc, 'jc_core_number': 3}),
        (x, 'POST', '/api/ftth/odc', {'name': 'bentrok', 'feed_source': 'jc', 'jc_id': jc, 'jc_core_number': 3}),
        (n, 'PUT', f'/api/ftth/odc/{odc}', {'feed_source': 'otb', 'otb_id': otb, 'otb_core_number': 3,
                                             'splitter_model': '1:8'}),
        (x, 'POST', '/api/ftth/odc', {'name': 'bentrok', 'otb_id': otb, 'otb_core_number': 3}),
        (n, 'POST', '/api/ftth/odp', {'name': 'ODP uji', 'odc_id': odc, 'odc_core_number': 1, 'total_ports': 2}),
        (x, 'POST', '/api/ftth/odp', {'name': 'bentrok', 'odc_id': odc, 'odc_core_number': 1}),
        (n, 'POST', '/api/ftth/odp', {'name': 'ODP anak', 'feed_source': 'odp', 'parent_odp_port_id': port,
                                      'total_ports': 1}),
        (x, 'POST', '/api/ftth/odp', {'name': 'x', 'feed_source': 'odp', 'parent_odp_port_id': port}),
        (x, 'PUT', f'/api/ftth/odp/{odp}', {'feed_source': 'odp', 'parent_odp_port_id': port + 2}),
        (n, 'PUT', f'/api/ftth/odp/{odp}', {'total_ports': 4, 'description': 'tambah'}),
        (x, 'PUT', f'/api/ftth/odp-port/{port}', {'onu_id': onu}),
        (n, 'PUT', f'/api/ftth/odp-port/{port + 1}', {'customer_name': 'Budi', 'feed_source': 'jc', 'jc_id': jc,
                                                       'jc_core_number': 1, 'status': 'used'}),
        (n, 'PUT', f'/api/ftth/odp-port/{port + 1}', {'feed_source': 'direct', 'status': 'available'}),
        (n, 'PUT', f'/api/ftth/otb/{otb}', {'total_cores': 6, 'name': 'OTB ubah', 'node_status': 'maintenance'}),
        (n, 'PUT', f'/api/ftth/jc/{jc}', {'name': 'JC ubah', 'parent_type': 'otb', 'parent_id': otb}),
        (n, 'POST', '/api/ftth/jc', {'name': 'JC 2', 'parent_type': 'jc', 'parent_id': jc}),
        (x, 'PUT', f'/api/ftth/jc/{jc}', {'parent_type': 'jc', 'parent_id': jc2}),
        (n, 'POST', '/api/ftth/otb', {'name': 'OTB jc', 'feed_source': 'jc', 'jc_id': jc, 'jc_core_number': 4}),
        (n, 'PUT', f'/api/ftth/otb/{otb2}', {'feed_source': 'pon', 'olt_id': olt}),
        (n, 'POST', '/api/ftth/pon', {'olt_id': olt, 'olt_name': 'O', 'otb_id': otb, 'otb_core_number': 1,
                                      'pon_name': 'gpon-olt_1/1/1'}),
        (x, 'POST', '/api/ftth/pon', {'otb_id': otb, 'otb_core_number': 1}),
        (n, 'PUT', f'/api/ftth/pon/{pon}', {'otb_core_number': 2, 'description': 'geser', 'frame': 1}),
        (n, 'PUT', f'/api/ftth/cores/otb/{otb}/5', {'status': 'damaged', 'attenuation_db': 1.5, 'notes': ' putus '}),
        (n, 'PUT', f'/api/ftth/cores/otb/{otb}/5', {'status': 'available', 'attenuation_db': ''}),
        (n, 'PUT', f'/api/ftth/cores/otb/{otb}/3', {'status': 'damaged'}),
        (x, 'PUT', f'/api/ftth/cores/otb/{otb}/3', {'status': 'available'}),
        (x, 'PUT', f'/api/ftth/cores/otb/{otb}/999', {'status': 'reserved'}),
        (n, 'PUT', f'/api/ftth/odc/{odc}', {'otb_core_number': 4}),
        (n, 'DELETE', f'/api/ftth/jc/{jc}/splice/{splice}', None),
        (n, 'PUT', '/api/ftth/budget-settings', {'ftth_connector_loss_db': 1, 'ftth_olt_tx_dbm': 4.5}),
        (x, 'PUT', '/api/ftth/budget-settings', {'ftth_splice_loss_db': 9}),
        (n, 'PUT', '/api/ftth/map-config', {'google_key': ' ' + 'A' * 40 + ' '}),
        (x, 'PUT', '/api/ftth/map-config', {'google_key': 'pendek'}),
        (n, 'PUT', '/api/ftth/map-config', {'clear': True}),
        # Hapus node
        (n, 'POST', f'/api/ftth/jc/{jc}/splice', {'core_in': 1, 'core_out': 2}),
        (n, 'POST', '/api/ftth/odc', {'name': 'ODC jc', 'feed_source': 'jc', 'jc_id': jc, 'jc_core_number': 2}),
        (n, 'PUT', f'/api/ftth/odp-port/{port + 1}', {'feed_source': 'jc', 'jc_id': jc, 'jc_core_number': 1}),
        (n, 'DELETE', f'/api/ftth/jc/{jc}', None),
        (n, 'DELETE', f'/api/ftth/odp-port/{port}', None),
        (n, 'DELETE', f'/api/ftth/odp/{odp}', None),
        (n, 'DELETE', f'/api/ftth/odc/{odc}', None),
        (n, 'DELETE', f'/api/ftth/odc/{odc2}', None),
        (n, 'DELETE', f'/api/ftth/otb/{otb}', None),
        (n, 'DELETE', f'/api/ftth/otb/{otb2}', None),
        (n, 'DELETE', f'/api/ftth/odp/{odp2}', None),
        (n, 'DELETE', f'/api/ftth/jc/{jc2}', None),
        (x, 'DELETE', '/api/ftth/otb/99999', None),
        (x, 'DELETE', '/api/ftth/odp-port/99999', None),
        # Masih punya anak: kaskade ORM dikerjakan Python
        (n, 'POST', '/api/ftth/otb', {'name': 'OTB induk'}),
        (n, 'POST', '/api/ftth/odc', {'name': 'ODC induk', 'otb_id': otb, 'otb_core_number': 1}),
        (n, 'POST', '/api/ftth/odp', {'name': 'ODP anak', 'odc_id': odc, 'odc_core_number': 1, 'total_ports': 1}),
        (x, 'DELETE', f'/api/ftth/otb/{otb}', None),
    ]
    photos = [Path(env['NMS_INSTANCE_DIR']) / 'ftth_photos' / kind / str(number)
              for kind, number in (('otb', otb), ('odc', odc), ('odp', odp), ('jc', jc))]

    def run(port_no):
        restore(state)
        for folder in photos:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / '0123456789abcdef.jpg').write_bytes(b'uji')
        mark = last_log(db)
        out = []
        for native, method, path, body in calls:
            status, headers, data = request(port_no, method, path, cookie, body, {'X-Requested-With': 'XMLHttpRequest'})
            if port_no == RS:
                engine = headers.get('x-nms-engine')
                assert (engine == 'rust') == native, (method, path, body, status, engine, data[:500])
            out.append((method, path, status, scrub(json.loads(data)), comparable()))
        assert not any(folder.exists() for folder in photos), [str(f) for f in photos if f.exists()]
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a[:4] == b[:4], ('jawaban', a[:4], b[:4])
        for name in tables:
            assert a[4][name] == b[4][name], ('tabel', a[0], a[1], name, a[4][name][-4:], b[4][name][-4:])
    assert python_log == rust_log, ('log', python_log, rust_log)
    restore(state)
    print(f'OK sama simpan FTTH ({len(calls)} permintaan)')


def incident_status_tests(db):
    """Ubah status insiden: jawaban, tabel, dan log harus sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    columns = [r[1] for r in db.execute('PRAGMA table_info(incidents)')]
    log_columns = [r[1] for r in db.execute('PRAGMA table_info(incident_logs)')]
    stamps = ('acknowledged_at', 'en_route_at', 'on_site_at', 'resolved_at', 'created_at')
    ids = (9001, 9002, 9003)

    def reset():
        for table, column in (('incident_logs', 'incident_id'), ('incidents', 'id')):
            db.execute(f'DELETE FROM {table} WHERE {column} IN (?, ?, ?)', ids)
        for number, state in zip(ids, ('open', 'en_route', 'resolved')):
            db.execute("INSERT INTO incidents (id, title, status, cause, category, node_type, node_id, node_name, "
                       "affected_count, peak_affected, affected_onu_ids, assigned_user_ids, acknowledged_by, "
                       "resolved_by, resolution_note, escalation_level, opened_at) VALUES (?, 'uji', ?, 'x', 'x', "
                       "'odp', 1, 'ODP', 1, 1, '[]', '', '', '', '', 0, '2026-01-02 03:04:05.000000')",
                       (number, state))
        db.commit()

    def scrub(value):
        if isinstance(value, dict):
            return {k: (v is not None if k in stamps else scrub(v)) for k, v in value.items()}
        if isinstance(value, list):
            return [scrub(v) for v in value]
        return value

    def comparable():
        rows = [scrub(dict(zip(columns, r))) for r in
                db.execute('SELECT * FROM incidents WHERE id >= 9001 ORDER BY id')]
        logs = [scrub(dict(zip(log_columns, r))) for r in
                db.execute('SELECT * FROM incident_logs WHERE incident_id >= 9001 ORDER BY id')]
        for row in logs:
            row.pop('id')
        return rows, logs

    n, x = True, False
    calls = [
        (x, 9001, {'status': 'open'}),
        (x, 9001, {'status': 'aneh'}),
        (n, 9001, {'status': 'acknowledged', 'note': '  diterima  '}),
        (x, 9001, {'status': 'acknowledged'}),
        (x, 9001, {'status': 'resolved', 'note': 'ab'}),
        (n, 9001, {'status': 'on_site'}),
        (n, 9001, {'status': 'resolved', 'note': 'kabel disambung ' * 30}),
        (x, 9001, {'status': 'resolved', 'note': 'lagi'}),
        (n, 9002, {'status': 'resolved', 'note': 'selesai', }),
        (x, 9002, {'status': 'en_route'}),
        (x, 9003, {'status': 'resolved', 'note': 'sudah'}),
        (x, 999999, {'status': 'resolved', 'note': 'tidak ada'}),
    ]

    def run(port):
        reset()
        mark = last_log(db)
        out = []
        for native, number, body in calls:
            status, headers, data = request(port, 'POST', f'/api/incidents/{number}/status', cookie, body,
                                            {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (number, body, status, data[:500])
            out.append((number, str(body), status, scrub(json.loads(data)), comparable()))
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('status insiden', a, b)
    assert python_log == rust_log, ('log', python_log, rust_log)
    for table, column in (('incident_logs', 'incident_id'), ('incidents', 'id')):
        db.execute(f'DELETE FROM {table} WHERE {column} IN (?, ?, ?)', ids)
    db.commit()
    print(f'OK sama status insiden ({len(calls)} permintaan)')


def collector_settings_tests(db):
    """Pengaturan trap/flow/syslog: jawaban, system_config, dan log sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    saved = db.execute('SELECT * FROM system_config ORDER BY id').fetchall()

    def restore():
        db.execute('DELETE FROM system_config')
        for row in saved:
            db.execute(f"INSERT INTO system_config VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    columns = [r[1] for r in db.execute('PRAGMA table_info(system_config)')]

    def comparable():
        out = {}
        for row in db.execute("SELECT * FROM system_config WHERE key LIKE 'trap%' OR key LIKE 'flow%' "
                              "OR key LIKE 'logd%' ORDER BY key"):
            item = dict(zip(columns, row))
            value = item['value']
            # Fernet memakai IV acak: cukup bandingkan "terisi & terenkripsi"
            if item['key'] == 'trap_community' and value:
                value = value.startswith('gAAAA')
            out[item['key']] = value
        return out

    n, x = True, False
    trap, flow, syslog = ('PUT', '/api/traps/settings'), ('PUT', '/api/flow/settings'), ('POST', '/api/syslog/settings')
    calls = [
        (n, *trap, {'trap_enabled': 1, 'trap_port': 1162, 'trap_keep_days': 30}),
        (n, *trap, {'trap_allowed_sources': ' 10.0.0.1; 10.1.2.3/24 ,192.168.0.0/16', 'trap_community': 'rahasia-uji'}),
        (n, *trap, {'trap_community': '', 'trap_allowed_sources': ''}),
        (x, *trap, {'trap_port': 70000}),
        (x, *trap, {'trap_allowed_sources': '10.0.0.300'}),
        (x, *trap, {'trap_rate_limit': '5'}),
        (n, *flow, {'flow_enabled': 1, 'flow_port': 80, 'flow_local_nets': '10.9.8.7/8; 172.16.5.4'}),
        (n, *flow, {'flow_port': 1024}),
        (n, *flow, {}),
        (n, *flow, {'flow_hour_days': 9999, 'flow_rust_enabled': 1, 'lain': 1}),
        (x, *flow, {'flow_local_nets': 'fd00::/8'}),
        (x, *flow, {'flow_bucket_days': '4'}),
        (n, *syslog, {'logd_enabled': 1, 'logd_port': 5515, 'logd_allow': '10.0.0.5 10.2.0.9/16,\n192.168.1.1'}),
        (n, *syslog, {'logd_max_mb': 200, 'logd_keep_days': 1}),
        (n, *syslog, {'logd_allow': ''}),
        (n, *syslog, {}),
        (x, *syslog, {'logd_port': 80}),
        (x, *syslog, {'logd_allow': 'bukan-alamat'}),
    ]

    def run(port):
        restore()
        mark = last_log(db)
        out = []
        for native, method, path, body in calls:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (path, body, status, data[:500])
            out.append((path, str(body), status, json.loads(data), comparable()))
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('pengaturan kolektor', a, b)
    assert python_log == rust_log, ('log', python_log, rust_log)
    restore()
    print(f'OK sama pengaturan trap/flow/syslog ({len(calls)} permintaan)')


def flow_tests(db):
    """Halaman Trafik Aplikasi: data tiruan yang sama dibaca Python dan Rust."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('flow_buckets', 'flow_service_hours', 'flow_client_hours', 'snmp_devices', 'snmp_ports',
              'pppoe_session_events')
    before = {n: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {n}').fetchone()[0] for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        cursor = db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                            tuple(values.values()))
        return cursor.lastrowid

    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

    def at(minutes):
        return (now - timedelta(minutes=minutes)).strftime('%Y-%m-%d %H:%M:%S.000000')

    device = add('snmp_devices', name='Router flow', host='10.77.0.1', flow_ip='10.77.0.2')
    add('snmp_ports', device_id=device, if_index=3, name='ether3')
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    add('pppoe_session_events', onu_id=onu, pppoe_user='lama', event='up', ip='10.5.0.1', at=at(900))
    add('pppoe_session_events', onu_id=onu, pppoe_user='budi', event='up', ip='10.5.0.1', at=at(30))
    services = ['YouTube', 'Google', 'TikTok', 'Lainnya', 'Zoom', 'Steam', 'Vidio', 'Canva', 'Apple', 'Shopee', 'GitHub']
    for i, service in enumerate(services):
        for minutes, index in ((20, 3), (80, 0), (2000, 3)):
            volume = (i % 4 + 1) * 1000 + index
            for table in ('flow_buckets', 'flow_service_hours'):
                add(table, ts=at(minutes), exporter='10.77.0.2', if_index=index, service=service,
                    down_bytes=volume, up_bytes=volume // 7)
            for client in ('10.5.0.1', '10.5.0.2'):
                add('flow_client_hours', ts=at(minutes), exporter='10.77.0.2', client_ip=client, service=service,
                    down_bytes=volume + (client[-1] == '2') * 5, up_bytes=volume // 3)
    add('flow_buckets', ts=at(10), exporter='10.99.9.9', if_index=7, service='Google', down_bytes=1, up_bytes=1)
    db.commit()

    paths = ['overview', 'overview?range=1h', 'overview?range=7d&if_index=3', f'overview?device_id={device}&range=30d',
             'overview?range=aneh&exporter=10.99.9.9', 'clients', 'clients?service=Zoom&q=0.2',
             f'clients?range=1h&device_id={device}', 'client/10.5.0.1', 'client/10.5.0.2?range=7d&exporter=10.77.0.2',
             'client/10.5.9.9', 'interfaces', f'interfaces?device_id={device}', 'overview?device_id=99999',
             'clients?if_index=x']
    proxied = {'overview?device_id=99999', 'clients?if_index=x'}

    def loose(value):
        """`since` memakai jam saat diminta."""
        if isinstance(value, dict):
            return {k: (bool(v) if k == 'since' else loose(v)) for k, v in value.items()}
        if isinstance(value, list):
            return [loose(v) for v in value]
        return value

    for path in paths:
        a = request(PY, 'GET', f'/api/flow/{path}', cookie)
        b = request(RS, 'GET', f'/api/flow/{path}', cookie)
        assert (b[1].get('x-nms-engine') == 'rust') == (path not in proxied), (path, b[0], b[2][:500])
        assert a[0] == b[0] and loose(json.loads(a[2])) == loose(json.loads(b[2])), (path, a[2][:900], b[2][:900])
    for table in tables:
        db.execute(f'DELETE FROM {table} WHERE id > ?', (before[table],))
    db.commit()
    print(f'OK sama Trafik Aplikasi ({len(paths)} permintaan)')


def snmp_write_tests(db):
    """Simpan data SNMP: jawaban, tabel, dan log harus sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('snmp_devices', 'snmp_ports', 'snmp_sensors', 'snmp_sensor_rules', 'snmp_maintenance',
              'snmp_olt_links', 'snmp_arp', 'snmp_neighbors', 'notifications')
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def restore():
        for n, rows_ in before.items():
            db.execute(f'DELETE FROM {n}')
            for row in rows_:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    add('snmp_devices', id=9100, name='Uji tulis', host='10.88.0.1', port=161, enabled=1)
    add('snmp_ports', id=9200, device_id=9100, if_index=4, name='sfp4', speed_mbps=1000, in_bps=250000000,
        out_bps=1000, ignored=0, watched=0, deleted=0)
    add('snmp_sensors', id=9300, device_id=9100, kind='cpu', key='cpu', name='CPU', value=5)
    add('snmp_devices', id=9101, name='Anak', host='10.88.0.2', port=161, enabled=1, parent_id=9100)
    add('snmp_arp', id=9400, device_id=9100, ip='10.88.0.9', mac='aa:bb:cc:dd:ee:ff')
    add('snmp_neighbors', id=9500, device_id=9101, remote_device_id=9100, remote_port_id=9200)
    add('notifications', id=9600, target_type='snmp', target_id=9100, resolved=0, is_read=0)
    db.commit()
    seeded = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]

    def next_id(table):
        return db.execute(f'SELECT COALESCE(MAX(id), 0) + 1 FROM {table}').fetchone()[0]

    window, link, rule = (next_id(n) for n in ('snmp_maintenance', 'snmp_olt_links', 'snmp_sensor_rules'))
    soon = (datetime.now(timezone.utc) + timedelta(days=1)).strftime('%Y-%m-%dT%H:%M')
    n, x = True, False
    calls = [
        (n, 'POST', '/api/snmp/maintenance', {'device_id': 9100, 'end': soon, 'reason': '  ganti SFP  '}),
        (n, 'POST', '/api/snmp/maintenance', {'start': '2026-01-01T07:00:00+07:00', 'end': '2026-01-02T00:00:00.000Z'}),
        (x, 'POST', '/api/snmp/maintenance', {'start': '2026-01-02T00:00', 'end': '2026-01-01T00:00'}),
        (x, 'POST', '/api/snmp/maintenance', {'end': soon, 'device_id': 5555}),
        (x, 'POST', '/api/snmp/maintenance', {'end': 'besok'}),
        (n, 'DELETE', f'/api/snmp/maintenance/{window}', None),
        (x, 'DELETE', '/api/snmp/maintenance/99999', None),
        (n, 'POST', '/api/snmp/olt-links', {'olt_id': olt, 'device_id': '9100', 'port_id': 9200}),
        (x, 'POST', '/api/snmp/olt-links', {'olt_id': olt, 'device_id': 9100, 'port_id': 9200}),
        (n, 'POST', '/api/snmp/olt-links', {'olt_id': olt, 'device_id': 9100}),
        (x, 'POST', '/api/snmp/olt-links', {'olt_id': olt, 'device_id': 9100, 'port_id': ''}),
        (n, 'DELETE', f'/api/snmp/olt-links/{link}', None),
        (x, 'DELETE', '/api/snmp/olt-links/99999', None),
        (n, 'POST', '/api/snmp/devices/9100/rules', {'metric': 'in', 'port_id': 9200, 'warn': 100, 'crit': 200}),
        (n, 'POST', '/api/snmp/devices/9100/rules', {'metric': 'cpu:cpu', 'op': 'lt', 'warn': 2.5, 'crit': '',
                                                      'minutes': 30, 'name': ' CPU rendah ', 'enabled': False}),
        (x, 'POST', '/api/snmp/devices/9100/rules', {'metric': 'mem:mem', 'warn': 1}),
        (x, 'POST', '/api/snmp/devices/9100/rules', {'metric': 'cpu:cpu'}),
        (x, 'POST', '/api/snmp/devices/9100/rules', {'metric': 'cpu:cpu', 'warn': 9, 'crit': 1}),
        (n, 'PUT', f'/api/snmp/rules/{rule}', {'crit': 500, 'minutes': 5}),
        (n, 'PUT', f'/api/snmp/rules/{rule + 1}', {'enabled': True, 'name': ''}),
        (x, 'PUT', f'/api/snmp/rules/{rule}', {'op': 'eq'}),
        (n, 'DELETE', f'/api/snmp/rules/{rule}', None),
        (x, 'DELETE', '/api/snmp/rules/99999', None),
        (n, 'PUT', '/api/snmp/ports/9200', {'watched': True, 'customer': '  PT Uji  ', 'commit_mbps': 100,
                                             'overage_rate': -5}),
        (n, 'PUT', '/api/snmp/ports/9200', {'ignored': True, 'commit_mbps': '', 'customer': None}),
        (x, 'PUT', '/api/snmp/ports/9200', {'commit_mbps': 'banyak'}),
        (x, 'PUT', '/api/snmp/ports/99999', {'ignored': True}),
        (n, 'DELETE', '/api/snmp/devices/9100', None),
        (x, 'DELETE', '/api/snmp/devices/9100', None),
    ]
    stamps = ('created_at',)

    def comparable():
        out = {}
        for name in tables:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info({name})')]
            out[name] = [{k: (v is not None if k in stamps else v) for k, v in zip(columns, row)}
                         for row in db.execute(f'SELECT * FROM {name} ORDER BY id')]
        # start kosong = jam saat diminta
        if out['snmp_maintenance']:
            for row in out['snmp_maintenance']:
                if row['end_time'].startswith(soon[:10]):
                    row['start_time'] = bool(row['start_time'])
        return out

    def scrub(body):
        item = body.get('item')
        if item and item['end'].startswith(soon[:10]):
            item['start'] = bool(item['start'])
        return body

    def run(port):
        for name, rows_ in seeded.items():
            db.execute(f'DELETE FROM {name}')
            for row in rows_:
                db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()
        mark = last_log(db)
        out = []
        for native, method, path, body in calls:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:500])
            out.append((method, path, str(body), status, scrub(json.loads(data)), comparable()))
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a[:5] == b[:5], ('jawaban', a[:5], b[:5])
        for name in tables:
            assert a[5][name] == b[5][name], ('tabel', a[:3], name, a[5][name][-3:], b[5][name][-3:])
    assert python_log == rust_log, ('log', python_log, rust_log)
    restore()
    print(f'OK sama simpan SNMP ({len(calls)} permintaan)')


def snmp_table_tests(db):
    """Ringkasan, penautan OLT, tabel ARP/MAC, dan rincian port: sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('snmp_devices', 'snmp_ports', 'snmp_arp', 'snmp_fdb', 'snmp_neighbors', 'snmp_olt_links',
              'notifications', 'olts')
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    t1, t0 = '2026-02-02 10:00:00.000000', '2026-02-01 10:00:00.000000'
    olt = db.execute('SELECT id, name FROM olts ORDER BY id LIMIT 1').fetchone()
    db.execute('UPDATE olts SET ip_address = ? WHERE id = ?', ('10.66.0.9', olt[0]))
    db.execute('DELETE FROM snmp_olt_links')
    add('snmp_devices', id=9400, name='Sw uji', host='10.66.0.1', enabled=1, status='up', tables_at=t1,
        tables_note='ok')
    add('snmp_devices', id=9401, name='Rt uji', host='10.66.0.2', enabled=1, status='down', status_reason='timeout',
        status_changed_at=t0)
    add('snmp_devices', id=9402, name='Mati', host='10.66.0.3', enabled=0, status='down')
    add('snmp_ports', id=9500, device_id=9400, if_index=2, name='sfp2', alias='uplink', speed_mbps=10000,
        in_bps=1234567, out_bps=7654321, watched=1, ignored=0, deleted=0, in_err_rate=0.12345, mtu=1500,
        duplex='full', ip_addrs='["10.66.0.1/24"]', sfp_info='{"type": "SFP+"}', ext_stats='{"fcs": 2}',
        ext_at=t0, dom_at=t1, dom_rx_dbm=-7.5, dom_rx_loss=0, oper_status='up', admin_status='up')
    add('snmp_ports', id=9501, device_id=9400, if_index=1, name='ether1', in_bps=10, out_bps=0, watched=1,
        ignored=0, deleted=0, sfp_info='{}', ip_addrs='[]')
    add('snmp_ports', id=9502, device_id=9400, if_index=3, name='hilang', deleted=1, ignored=0)
    for i, (mac, ip, seen, port) in enumerate((('aa:bb:cc:00:00:01', '10.66.0.9', t1, 9500),
                                               ('aa:bb:cc:00:00:02', '10.66.0.20', t0, 9500),
                                               ('aa:bb:cc:00:00:03', '10.66.0.30', t1, None))):
        add('snmp_arp', id=9600 + i, device_id=9400, port_id=port, ip=ip, mac=mac, first_seen=t0, last_seen=seen)
    add('snmp_arp', id=9610, device_id=9401, ip='10.66.0.44', mac='aa:bb:cc:00:00:04', last_seen=t1)
    for i, (mac, port, index) in enumerate((('aa:bb:cc:00:00:01', 9501, 1), ('aa:bb:cc:00:00:04', 9500, 2),
                                            ('aa:bb:cc:00:00:05', None, 7), ('aa:bb:cc:00:00:06', None, None))):
        add('snmp_fdb', id=9700 + i, device_id=9400, port_id=port, if_index=index, vlan=100 + i, mac=mac,
            first_seen=t0, last_seen=t1 if i % 2 == 0 else t0)
    for i, (kind, target, category, severity, resolved) in enumerate((
            ('snmp', 9401, 'snmp_cpu', 'warning', 0), ('snmp_port', 9500, 'snmp_port_down', 'critical', 0),
            ('snmp', 9402, 'snmp_down', 'critical', 0), ('olt', 1, 'snmp_cpu', 'warning', 0),
            ('snmp', 9400, 'snmp_temp', 'info', 0), ('snmp', 9400, 'snmp_temp', 'warning', 1))):
        add('notifications', id=9800 + i, target_type=kind, target_id=target, category=category,
            severity=severity, resolved=resolved, title=f'uji {i}', created_at=f'2026-02-0{i + 1} 00:00:00.000000')
    db.commit()

    def compare(path, native=True):
        a = request(PY, 'GET', f'/api/snmp/{path}', cookie)
        b = request(RS, 'GET', f'/api/snmp/{path}', cookie)
        assert (b[1].get('x-nms-engine') == 'rust') == native, (path, b[0], b[2][:500])
        assert a[0] == b[0] and json.loads(a[2]) == json.loads(b[2]), (path, a[2][:1500], b[2][:1500])

    paths = ['summary', 'olt-links', 'devices/9400/tables', 'devices/9401/tables', 'ports/9500', 'ports/9501']
    for path in paths:
        compare(path)
    compare('devices/99999/tables', False)
    compare('ports/9502', False)
    # Temuan lewat LLDP, lalu penautan manual
    add('snmp_neighbors', id=9900, device_id=9401, port_id=None, remote_name=olt[1].upper(), remote_ip='',
        protocol='lldp')
    db.commit()
    compare('olt-links')
    add('snmp_olt_links', id=9950, olt_id=olt[0], device_id=9400, port_id=9500, created_by='admin')
    db.commit()
    compare('olt-links')
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama baca SNMP ({len(paths) + 4} permintaan)')


def snmp_search_tests(db, env):
    """Cari MAC / IP: hasil sama dengan Python, termasuk pelanggan yang cocok."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('snmp_devices', 'snmp_ports', 'snmp_arp', 'snmp_fdb', 'onu_link_states')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    for name in tables:
        db.execute(f'DELETE FROM {name}')
    now = '2026-03-04 05:06:07.000000'
    add('snmp_devices', id=9001, name='SW A', tables_at=now, host='10.9.0.1')
    add('snmp_devices', id=9002, name='RTR B', tables_at=None, host='10.9.0.2')
    add('snmp_ports', id=9101, device_id=9001, if_index=1, name='ge1', alias='uplink')
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    add('snmp_fdb', id=1, device_id=9001, port_id=9101, if_index=1, vlan=100, mac='aa:bb:cc:00:00:01',
        first_seen=now, last_seen=now)
    add('snmp_fdb', id=2, device_id=9001, port_id=None, if_index=7, mac='aa:bb:cc:00:00:02',
        first_seen=now, last_seen='2026-03-01 00:00:00.000000')
    add('snmp_arp', id=1, device_id=9002, ip='192.168.5.10', mac='aa:bb:cc:00:00:01', last_seen=now)
    add('snmp_arp', id=2, device_id=9001, ip='192.168.5.11', mac='aa:bb:cc:00:00:02',
        last_seen='2026-03-02 00:00:00.000000')
    add('snmp_arp', id=3, device_id=9002, ip='192.168.5.12', mac='aa:bb:cc:00:00:03',
        last_seen='2026-02-01 00:00:00.000000')
    add('onu_link_states', onu_id=onu, caller_id='AA:BB:CC:00:00:01', pppoe_ip='192.168.5.12', pppoe_user='budi')
    db.commit()
    queries = ['', 'ab', 'halo', 'aa:bb:cc', 'AABBCC000002', 'aa-bb-cc-00-00-03', '192.168.5', '192.168.5.11',
               '10.1', 'ffff']
    found = 0
    for q in queries:
        path = '/api/snmp/search?q=' + q
        a = request(PY, 'GET', path, cookie)
        b = request(RS, 'GET', path, cookie)
        assert b[1].get('x-nms-engine') == 'rust', (path, b[0], b[2][:500])
        assert a[0] == b[0] == 200 and json.loads(a[2]) == json.loads(b[2]), (path, a[2], b[2])
        found += len(json.loads(a[2])['results'])
    assert found >= 8, found
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama cari SNMP ({len(queries)} permintaan, {found} hasil)')


def misc_write_tests(db, env):
    """Isi koordinat dari ODP, hapus foto, jadwal backup: jawaban, data, dan log sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('ftth_odp', 'ftth_odp_port', 'onus', 'olts', 'system_config')
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def put(name, rows_):
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    onus = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 3')]
    add('ftth_odp', id=8701, name='ODP Uji', latitude=-6.2345678, longitude=106.8765432, total_ports=8)
    for i, onu in enumerate(onus):
        add('ftth_odp_port', id=8801 + i, odp_id=8701, port_number=i + 1, status='used', onu_id=onu)
        db.execute('UPDATE onus SET latitude = ?, longitude = ? WHERE id = ?',
                   (-6.1 if i == 2 else None, 106.1 if i == 2 else None, onu))
    db.commit()
    seeded = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    folder = Path(env['NMS_INSTANCE_DIR']) / 'ftth_photos' / 'odp' / '8701'
    photos = ('0123456789abcdef.jpg', 'fedcba9876543210.png')
    n, x = True, False
    calls = [
        (n, 'POST', '/api/ftth/odp/8701/seed-onu-coords', {}),
        (x, 'POST', '/api/ftth/odp/99999/seed-onu-coords', {}),
        (n, 'DELETE', f'/api/ftth/photos/odp/8701/{photos[0]}', None),
        (x, 'DELETE', f'/api/ftth/photos/odp/8701/{photos[0]}', None),
        (n, 'PUT', f'/api/olt/{olt}/auto-backup', {'enabled': True, 'interval': 0, 'unit': 'days', 'time': '7:05'}),
        (n, 'PUT', f'/api/olt/{olt}/auto-backup', {'unit': 'minggu', 'time': '25:00', 'interval': 6}),
        (n, 'PUT', f'/api/olt/{olt}/auto-backup', {'enabled': False, 'time': 'pagi'}),
        (x, 'PUT', '/api/olt/99999/auto-backup', {'enabled': True}),
        (n, 'PUT', '/api/system/backup-auto', {'enabled': False}),
        (n, 'PUT', '/api/system/backup-auto', {'enabled': True}),
        (x, 'PUT', '/api/system/backup-auto', {'enabled': 'ya'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': 'https://maps.google.com/?q=-6.2,106.8'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': 'https://www.google.com/maps/@-6.21,106.81,15z'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': 'x?ll=1.,2'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': 'center=95,10 lalu -6.5 , 106.9'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': '  -7.25,112.75  '}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': 'tidak ada'}),
        (n, 'POST', '/api/ftth/parse-maps-link', {'text': ''}),
    ]

    def comparable():
        out = {}
        for name in tables:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info({name})')]
            out[name] = [{k: (v is not None if k == 'updated_at' else v) for k, v in zip(columns, row)}
                         for row in db.execute(f'SELECT * FROM {name} ORDER BY id')]
        return out

    def scrub(body):
        for photo in body.get('photos', []):
            photo.pop('mtime')
        return body

    def run(port):
        for name, rows_ in seeded.items():
            put(name, rows_)
        db.commit()
        folder.mkdir(parents=True, exist_ok=True)
        for i, name in enumerate(photos):
            (folder / name).write_bytes(b'x' * (i + 3))
            os.utime(folder / name, (1_700_000_000 + i * 10, 1_700_000_000 + i * 10))
        mark = last_log(db)
        out = []
        for native, method, path, body in calls:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:500])
            out.append((method, path, str(body), status, scrub(json.loads(data)), comparable(),
                        sorted(f.name for f in folder.iterdir())))
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a[:5] == b[:5] and a[6] == b[6], ('jawaban', a[:5], b[:5])
        for name in tables:
            assert a[5][name] == b[5][name], ('tabel', a[:3], name, [p for p in zip(a[5][name], b[5][name])
                                                                    if p[0] != p[1]][:2])
    assert python_log == rust_log, ('log', python_log, rust_log)
    assert python[0][4]['updated'] == 2 and python[0][4]['skipped'] == 1, python[0][4]
    for name, rows_ in before.items():
        put(name, rows_)
    db.commit()
    shutil.rmtree(folder)
    print(f'OK sama simpan lain-lain ({len(calls)} permintaan)')


def file_route_tests(db, env, source):
    """Log ZTP, log sinkron OLT, hapus/bersihkan backup database."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt = db.execute('SELECT id, name, ip_address FROM olts ORDER BY id LIMIT 1').fetchone()
    sync = Path(env['SYNC_LOG_PATH'])
    ztp = source / 'instance' / 'ztp.log'
    folder = Path(env['NMS_DATA_DIR']) / 'instance' / 'backups'
    reads = ['/api/ztp-logs', f'/api/olt/{olt[0]}/sync-logs', f'/api/olt/{olt[0]}/sync-logs?lines=2',
             f'/api/olt/{olt[0]}/sync-logs?lines=0', '/api/olt/999999/sync-logs']

    def get():
        out = []
        for path in reads:
            answers = []
            for port in (PY, RS):
                status, headers, data = request(port, 'GET', path, cookie)
                if port == RS:
                    assert headers.get('x-nms-engine') == 'rust', (path, status, data[:300])
                answers.append((status, json.loads(data)))
            assert answers[0] == answers[1], (path, answers)
            out.append(answers[0])
        return out

    ztp.unlink(missing_ok=True)
    sync.unlink(missing_ok=True)
    get()
    ztp.write_bytes(''.join(f'baris {i}\r\n' for i in range(230)).encode() + b'tanpa akhir')
    sync.write_bytes(f'x {olt[1]} mulai\r\nlain\nAuto-sync jalan\nip {olt[2]}\nStarting parallel'.encode())
    assert get()[1][1]['total_lines'] == 4
    ztp.unlink()
    sync.unlink()

    names = [f'nms_db_backup_{i}.db' for i in range(5)]

    def run(port):
        folder.mkdir(parents=True, exist_ok=True)
        for f in folder.iterdir():
            f.unlink()
        for i, name in enumerate(names + [names[0] + '-wal', names[4] + '-journal', 'lain.txt']):
            (folder / name).write_bytes(b'x' * (i + 1))
            os.utime(folder / name, (1_700_000_000 + i * 10,) * 2)
        mark = last_log(db)
        out = []
        for method, path, body in [('DELETE', f'/api/system/backups/{names[4]}', None),
                                   ('POST', '/api/system/backups/cleanup', {'keep': 2}),
                                   ('POST', '/api/system/backups/cleanup', {'keep': 100})]:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert headers.get('x-nms-engine') == 'rust', (path, status, data[:300])
            out.append((status, json.loads(data), sorted(f.name for f in folder.iterdir())))
        for path, method, body in [('/api/system/backups/nms_db_backup_tidak-ada.db', 'DELETE', None),
                                   ('/api/system/backups/cleanup', 'POST', {'keep': 0})]:
            status, _, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            out.append((status, json.loads(data)))
        return out, log_rows(db, mark)

    python, rust = run(PY), run(RS)
    assert python == rust, ('backup', python, rust)
    assert python[0][1][1]['deleted'] == 2, python[0][1]
    shutil.rmtree(folder)
    print('OK sama log berkas dan hapus backup')

    uploads = source / 'static' / 'uploads'
    assert not list(uploads.glob('company-logo.*')) and not (uploads / 'pwa').exists(), 'sudah ada logo'

    def reset(port):
        (uploads / 'pwa').mkdir(parents=True)
        (uploads / 'pwa' / 'icon-192.png').write_bytes(b'x')
        (uploads / 'company-logo.png').write_bytes(b'x')
        db.execute("DELETE FROM system_config WHERE key = 'nms_logo_url'")
        db.execute("INSERT INTO system_config (key, value) VALUES ('nms_logo_url', '/static/uploads/company-logo.png')")
        db.commit()
        mark = last_log(db)
        status, headers, data = request(port, 'DELETE', '/api/profile/logo', cookie, None, {'X-Requested-With': 'uji'})
        if port == RS:
            assert headers.get('x-nms-engine') == 'rust', (status, data[:300])
        left = db.execute("SELECT count(*) FROM system_config WHERE key = 'nms_logo_url'").fetchone()[0]
        return (status, json.loads(data), left, (uploads / 'company-logo.png').exists(),
                (uploads / 'pwa').exists(), log_rows(db, mark))

    python, rust = reset(PY), reset(RS)
    assert python == rust, ('logo', python, rust)
    assert rust[2:5] == (0, False, False), rust
    print('OK sama reset logo')


def mikrotik_write_tests(db, env):
    """Tambah, ubah, hapus MikroTik: jawaban, data, dan log sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('mikrotik_devices', 'onu_link_states', 'pppoe_session_events')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
    secret = '-'.join(('sandi', 'router'))
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]

    def columns(name):
        return [r[1] for r in db.execute(f'PRAGMA table_info({name})')]

    def snapshot():
        out = {}
        for name in tables:
            out[name] = [{k: (v[:5] if k == 'api_password' and v else v) for k, v in zip(columns(name), row)}
                         for row in db.execute(f'SELECT * FROM {name} ORDER BY id')]
        return out

    def run(port):
        for name in tables:
            db.execute(f'DELETE FROM {name}')
        db.commit()
        mark = last_log(db)
        out = []

        def call(method, path, body, native=True):
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:400])
            out.append((method, str(body), status, json.loads(data), snapshot()))
            return json.loads(data)

        first = call('POST', '/api/mikrotik', {'name': ' Router A ', 'host': '10.9.9.1', 'api_password': secret,
                                               'api_user': 'uji', 'ping_source': 'vps'})['device']['id']
        call('POST', '/api/mikrotik', {'name': 'Router B', 'host': '10.9.9.2', 'api_mode': 'REST',
                                       'api_port': 443, 'api_ssl': True, 'enabled': False, 'ping_batch': 7})
        call('POST', '/api/mikrotik', {'name': '', 'host': '10.9.9.3'}, native=False)
        call('PUT', f'/api/mikrotik/{first}', {'name': 'Router A2', 'api_password': '', 'ping_enabled': False})
        call('PUT', f'/api/mikrotik/{first}', {'api_port': '8729'}, native=False)
        call('PUT', '/api/mikrotik/999999', {'name': 'x'}, native=False)
        db.execute('INSERT INTO onu_link_states (onu_id, mikrotik_id) VALUES (?, ?)', (onu, first))
        db.execute("INSERT INTO pppoe_session_events (onu_id, mikrotik_id, event) VALUES (?, ?, 'up')",
                   (onu, first))
        db.commit()
        call('DELETE', f'/api/mikrotik/{first}', None)
        call('DELETE', '/api/mikrotik/999999', None, native=False)
        return out, log_rows(db, mark)

    (python, python_log), (rust, rust_log) = run(PY), run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('mikrotik', a, b)
    assert python_log == rust_log, ('log', python_log, rust_log)
    for name in tables:
        db.execute(f'DELETE FROM {name}')
        for row in before[name]:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama simpan MikroTik ({len(python)} permintaan)')


def security_settings_tests(db, env, source):
    """Pengaturan keamanan MikroTik, penyedia info IP, dan daftar model OLT."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    where = "FROM system_config WHERE key LIKE 'mt!_%' ESCAPE '!'"
    before = db.execute(f'SELECT key, value, updated_at {where}').fetchall()
    images = source / 'instance' / 'olt_model_images'
    made = not images.exists()
    images.mkdir(parents=True, exist_ok=True)
    photo = images / 'uji--model-x.png'
    photo.write_bytes(b'x')

    def both(path, native=True):
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path, cookie)
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (path, status, data[:400])
            answers.append((status, json.loads(data)))
        assert answers[0] == answers[1], (path, answers)

    bodies = [{'mt_sec_interval': 5, 'mt_sec_enabled': False, 'mt_sec_bf_threshold': 8},
              {'mt_sec_interval': 30},
              {'mt_sec_whitelist': '10.1.2.3/24, 192.168.1.1;10.1.2.9/24\n172.16.0.0/12',
               'mt_sec_fw_lists': 'a b,a  c/d nms-x'},
              {'mt_sec_whitelist': '', 'mt_sec_fw_lists': None, 'lain': 1}]

    def run(port):
        db.execute(f'DELETE {where}')
        db.commit()
        mark = last_log(db)
        out = []
        for body, native in [(b, True) for b in bodies] + [({'mt_sec_interval': '45'}, False)]:
            status, headers, data = request(port, 'PUT', '/api/mikrotik/security/settings', cookie, body,
                                            {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (body, status, data[:400])
            out.append((status, json.loads(data), db.execute(f'SELECT key, value {where} ORDER BY key').fetchall()))
        return out, log_rows(db, mark)

    both('/api/ip-lookup/settings')
    both('/api/olt-models')
    both('/api/mikrotik/security/settings')
    (python, python_log), (rust, rust_log) = run(PY), run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('keamanan', a, b)
    assert python_log == rust_log, ('log', python_log, rust_log)
    both('/api/mikrotik/security/settings')
    db.execute(f'DELETE {where}')
    db.executemany('INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?)', before)
    db.commit()
    photo.unlink()
    if made:
        images.rmdir()
    print('OK sama pengaturan keamanan MikroTik, info IP, model OLT')


def wan_tests(db, onu, cookie, state):
    """Perintah CLI WAN service Rust harus sama persis dengan Python."""
    xhr = {'X-Requested-With': 'x'}
    base = {'vlan': 100, 'download_profile': 'DL', 'upload_profile': 'UL', 'status': 'enable'}
    cases = [
        ('POST', dict(base)),
        ('POST', dict(base, mode='PPPoE NAT', pppoe_username='u1', pppoe_password='-'.join(('uji', 'ppp')))),
        ('POST', dict(base, mode='Wan-IP', ping_response=True, traceroute_response=True)),
        ('POST', dict(base, mode='Wan-IP', wan_ip_mode='static', wan_ip='10.0.0.2', wan_netmask='255.255.255.0',
                      wan_gateway='10.0.0.1', wan_dns1='1.1.1.1', vlan_profile='V')),
        ('POST', dict(base, status='disable')),
        ('DELETE', None),
    ]
    state['nested'] = True
    old = db.execute('SELECT serial_number, card FROM onus WHERE id = ?', (onu,)).fetchone()
    for serial, card in (('ZTEG00000001', 'gpon'), ('FHTT00000001', 'gpon'), ('ZTEG00000001', 'epon')):
        db.execute('UPDATE onus SET serial_number = ?, card = ? WHERE id = ?', (serial, card, onu))
        db.commit()
        for method, body in cases:
            got = []
            for port in (PY, RS):
                # Python gagal (500) saat baris pemilik belum ada (autoflush di set_owner),
                # jadi perbandingan memakai baris yang sudah ada.
                db.execute('DELETE FROM onu_config_owner')
                db.execute("INSERT INTO onu_config_owner (onu_id, domain, method, changed_at)"
                           " VALUES (?, 'wan', 'omci', '2026-01-01 00:00:00.000000')", (onu,))
                db.commit()
                state['commands'].clear()
                status, headers, data = request(port, method, f'/api/onu/{onu}/wan-service/2', cookie,
                                                body=body, headers=xhr)
                assert port == PY or headers.get('x-nms-engine') == 'rust', (status, data[:300])
                sent = [c for c in state['commands'] if c not in ('terminal length 0', 'exit')]
                owner = db.execute("SELECT method FROM onu_config_owner WHERE onu_id = ? AND domain = 'wan'",
                                   (onu,)).fetchone()
                db.commit()
                got.append((status, json.loads(data), sent, owner and owner[0]))
            assert got[0] == got[1], (serial, card, method, body, got)
            assert not db.execute('SELECT 1 FROM onu_config_lock').fetchone()
    db.execute('DELETE FROM onu_config_owner')
    db.commit()
    status, _, data = request(RS, 'DELETE', f'/api/onu/{onu}/wan-service/2', cookie, headers=xhr)
    assert status == 200 and json.loads(data)['success'], data[:300]
    assert db.execute("SELECT method FROM onu_config_owner WHERE onu_id = ?", (onu,)).fetchone()[0] == 'omci'
    db.execute('DELETE FROM onu_config_owner')
    db.commit()
    # Terkunci dan milik ACS: jawaban 409 harus sama.
    db.execute("INSERT INTO onu_config_lock (onu_id, method, operation, holder, acquired_at, expires_at)"
               " VALUES (?, 'omci', 'POST 1', 'x', '2026-01-01 00:00:00.000000', '2099-01-01 00:00:00.000000')", (onu,))
    db.commit()
    for owner in (None, 'acs'):
        if owner:
            db.execute("INSERT INTO onu_config_owner (onu_id, domain, method, changed_at)"
                       " VALUES (?, 'wan', 'acs', '2026-01-01 00:00:00.000000')", (onu,))
            db.commit()
        got = []
        for port in (PY, RS):
            status, _, data = request(port, 'DELETE', f'/api/onu/{onu}/wan-service/2', cookie, headers=xhr)
            got.append((status, json.loads(data)))
        assert got[0] == got[1] and got[0][0] == 409, got
    db.execute('DELETE FROM onu_config_lock')
    db.execute('DELETE FROM onu_config_owner')
    db.execute('UPDATE onus SET serial_number = ?, card = ? WHERE id = ?', (*old, onu))
    db.commit()
    state['commands'].clear()
    del state['nested']
    print('OK sama WAN service')


def section_tests(db, onu, cookie, state):
    """section-config: perintah CLI, jawaban, dan wifi_config harus sama dengan Python."""
    secret = '-'.join(('uji', 'wifi'))
    wifi = {'ssid_num': 1, 'ssid_name': 'Rumah Uji', 'ssid_auth_type': 'wpa2-psk', 'ssid_password': secret,
            'wifiMode': 'Access', 'wifiStatus': 'enable', 'vlan': 100, 'priority': 3}
    cases = [
        {'section': 'wifi', 'data': wifi},
        {'section': 'wifi', 'index': 1, 'data': {'ssid_name': 'Tamu', 'ssid_auth_type': 'open',
                                                 'wifiMode': 'Hybrid', 'vlan': '200', 'priority': '0'}},
        {'section': 'wifi', 'data': {'ssid_num': 1, 'wifiStatus': 'disable', 'wifiMode': 'Trunk'}},
        {'section': 'wifi', 'action': 'delete', 'data': {'ssid_num': 1}},
        {'section': 'lan', 'index': 2, 'data': {'lanMode': 'Hybrid', 'lanStatus': 'disable', 'access_vlan': '10'}},
        {'section': 'lan', 'data': {}},
        {'section': 'veip', 'data': {'mode': 'Trunk'}},
        {'section': 'tr069', 'data': {'acs_url': 'http://acs.uji:7547', 'username': 'u',
                                      'password': secret, 'vlan': '100', 'priority': 2}},
        {'section': 'tr069', 'data': {'vlan': 'untag'}},
        {'section': 'tr069', 'data': {'tr069Status': 'disable'}},
        {'section': 'acl', 'index': 2, 'data': {'mode': 'allow', 'service_list': 'http, ssh,telnet'}},
        {'section': 'acl', 'action': 'delete', 'index': 2},
    ]
    state['nested'] = True
    old = db.execute('SELECT wifi_config FROM onus WHERE id = ?', (onu,)).fetchone()[0]
    for body in cases:
        got = []
        for port in (PY, RS):
            db.execute('DELETE FROM onu_config_owner')
            db.execute('UPDATE onus SET wifi_config = NULL WHERE id = ?', (onu,))
            for domain in ('wifi', 'lan'):
                db.execute("INSERT INTO onu_config_owner (onu_id, domain, method, changed_at)"
                           " VALUES (?, ?, 'omci', '2026-01-01 00:00:00.000000')", (onu, domain))
            db.commit()
            state['commands'].clear()
            status, headers, data = request(port, 'POST', f'/api/onu/{onu}/section-config', cookie,
                                            body=body, headers={'X-Requested-With': 'x'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (status, data[:300])
            sent = [c for c in state['commands'] if c not in ('terminal length 0', 'exit')]
            stored = db.execute('SELECT wifi_config FROM onus WHERE id = ?', (onu,)).fetchone()[0]
            db.commit()
            got.append((status, json.loads(data), sent, stored and json.loads(stored)))
            time.sleep(0.3)
        assert got[0] == got[1], (body, got)
        assert got[0][1]['success'], got[0]
        assert not db.execute('SELECT 1 FROM onu_config_lock').fetchone()
    time.sleep(2)  # sync ringan Python selesai
    db.execute('DELETE FROM onu_config_owner')
    db.execute('UPDATE onus SET wifi_config = ? WHERE id = ?', (old, onu))
    db.commit()
    del state['nested']
    state['commands'].clear()
    print('OK sama section-config')


def uplink_tests(db, cookie, state, olt):
    """uplink/refresh: baris olt_uplinks Rust harus sama dengan Python."""
    state['uplink_on'] = True
    old = [tuple(r) for r in db.execute('SELECT * FROM olt_uplinks')]
    got = []
    for port in (PY, RS):
        db.execute('DELETE FROM olt_uplinks WHERE olt_id = ?', (olt,))
        # IP tersimpan untuk port yang tidak dilaporkan punya IP.
        db.execute("INSERT INTO olt_uplinks (olt_id, port_number, port_name, ip_vlan_id, ip_address, ip_mask,"
                   " ip_gateway) VALUES (?, 9, 'gei_1/3/2', 5, '10.9.9.9', '255.0.0.0', '10.9.9.1')", (olt,))
        db.commit()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/uplink/refresh', cookie,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (status, data[:300])
        cursor = db.execute('SELECT * FROM olt_uplinks WHERE olt_id = ? ORDER BY port_number', (olt,))
        names = [c[0] for c in cursor.description]
        rows = [{k: v for k, v in zip(names, row) if k != 'id'} for row in cursor.fetchall()]
        db.commit()
        got.append((json.loads(data), rows))
    assert got[0] == got[1], got
    assert got[0][0]['count'] == 2, got[0]
    db.execute('DELETE FROM olt_uplinks')
    for row in old:
        db.execute(f'INSERT INTO olt_uplinks VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    del state['uplink_on']
    state['commands'].clear()
    print('OK sama uplink refresh')


def copy_config_tests(db, cookie, state, olt):
    """copy-config: perintah ke OLT tujuan, jawaban, log, dan baris baru harus sama."""
    tables = ('onu_vlans', 'onu_types', 'speed_profiles', 'wan_ip_profiles')
    source = db.execute("INSERT INTO olts (name, ip_address) VALUES ('Sumber Uji', '10.255.0.9')").lastrowid

    def insert(table, **row):
        db.execute(f'INSERT INTO {table} (olt_id, {", ".join(row)}) VALUES (?{", ?" * len(row)})',
                   (source, *row.values()))

    insert('onu_vlans', vlan_id=3001, vlan_name='uji-net', vlan_type='L2', tagged_ports='gei_1/3/1')
    insert('onu_vlans', vlan_id=3002, vlan_name='')
    insert('onu_types', type_name='UJI-F609', pon_type='gpon', description='tipe uji', max_tcont=8)
    insert('onu_types', type_name='UJI-EPON', pon_type='', description='')
    insert('speed_profiles', profile_type='tcont', name='UJI-T', type_val='4', max_bandwidth='1024')
    insert('speed_profiles', profile_type='traffic', name='UJI-R', sir='100', pir='200', max_bandwidth='0')
    insert('wan_ip_profiles', name='UJI-WAN', ip_address='10.0.0.1', netmask='255.255.255.0', gateway='10.0.0.254')
    # Ditolak OLT: masuk errors, tidak dihitung dan tidak disimpan.
    insert('speed_profiles', profile_type='tcont', name='UJI-gagal', type_val='4', max_bandwidth='1')
    insert('wan_ip_profiles', name='UJI-gagal', ip_address='10.0.0.2')
    last = {t: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {t}').fetchone()[0] for t in tables}
    db.commit()
    state['nested'] = True
    got = []
    for port in (PY, RS):
        state['commands'].clear()
        status, headers, data = request(port, 'POST', '/api/olt/copy-config', cookie,
                                        body={'source_olt_id': source, 'target_olt_id': olt},
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        sent = list(state['commands'])
        rows = {}
        for table in tables:
            cursor = db.execute(f'SELECT * FROM {table} WHERE id > ? ORDER BY id', (last[table],))
            names = [c[0] for c in cursor.description]
            rows[table] = [{k: v for k, v in zip(names, row) if k not in ('id', 'created_at')}
                           for row in cursor.fetchall()]
            db.execute(f'DELETE FROM {table} WHERE id > ?', (last[table],))
        logged = tuple(db.execute("SELECT action, category, target, detail FROM action_logs"
                                  " WHERE action = 'copy_olt_config' ORDER BY id DESC LIMIT 1").fetchone())
        db.commit()
        # Perintah salin saja: dari `end` pertama sebelum konfigurasi sampai `write`.
        start = sent.index('configure terminal') - 1
        got.append((json.loads(data), sent[start:sent.index('write') + 1], rows, logged))
    assert got[0] == got[1], got
    assert got[1][0]['copied'] == {'vlans': 2, 'onu_types': 2, 'speed_profiles': 2, 'wan_ip_profiles': 1}, got[1][0]
    assert got[1][0]['errors'] == ['Speed Profile UJI-gagal: %Error 2: ditolak',
                                   'WAN IP Profile UJI-gagal: %Error 1: profil ditolak'], got[1][0]
    for table in tables:
        db.execute(f'DELETE FROM {table} WHERE olt_id = ?', (source,))
    db.execute('DELETE FROM olts WHERE id = ?', (source,))
    db.commit()
    del state['nested']
    state['commands'].clear()
    print('OK sama salin konfigurasi OLT')


def migrate_tests(db, cookie, state, olt, onu):
    """Pindah ONU satuan, massal, dan antar-OLT: perintah, jawaban, dan baris harus sama."""
    keep = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in ('olts', 'onus')}
    other = db.execute("INSERT INTO olts (name, ip_address) VALUES ('Tujuan Uji', '127.0.0.1')").lastrowid
    columns = 'ip_address, telnet_port, cli_username, cli_password, telnet_enabled, ssh_enabled, vendor'
    db.execute(f'UPDATE olts SET ({columns}) = (SELECT {columns} FROM olts WHERE id = ?) WHERE id = ?', (olt, other))
    db.execute("UPDATE onus SET frame = 1, slot = 2, port = 3, onu_id = 1, card = 'gpon', onu_type = 'F670L',"
               " serial_number = 'ZTEGAAAA0001', name = 'budi santoso', description = 'rumah' WHERE id = ?", (onu,))
    db.commit()
    start = tuple(db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone())
    noise = ('', 'enable', 'exit', 'end', 'configure terminal', 'terminal length 0')

    def reset():
        db.execute(f'INSERT OR REPLACE INTO onus VALUES ({", ".join("?" * len(start))})', start)
        db.commit()
        state['commands'].clear()

    def call(port, path, body):
        status, headers, data = request(port, 'POST', path, cookie, body=body,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path, data[:300])
        time.sleep(1)  # Python tidak menunggu prompt perintah terakhir
        row = db.execute('SELECT * FROM onus WHERE id = ?', (onu,))
        names = [c[0] for c in row.description]
        row = {k: v for k, v in zip(names, row.fetchone()) if k not in ('updated_at', 'last_seen')}
        return json.loads(data), [c for c in state['commands'] if c not in noise], row

    state['nested'] = True
    moves = [(f'/api/onu/{onu}/migrate', {'card': 4, 'pon': 5}),
             (f'/api/olt/{olt}/migrate-batch', {'onu_ids': [onu, 999999], 'card': 4, 'pon': 5}),
             ('/api/olt/migrate-cross-olt',
              {'source_olt_id': olt, 'target_olt_id': other, 'onu_ids': [onu], 'card': 4, 'pon': 5})]
    for path, body in moves:
        got = []
        for port in (PY, RS):
            reset()
            got.append(call(port, path, body))
        assert got[0] == got[1], (path, got)
        answer, sent, row = got[1]
        assert answer['success'] and (row['slot'], row['port']) == (4, 5), got[1]
        assert 'no onu 1' in sent and 'onu 1 type F670L sn ZTEGAAAA0001' in sent, sent
        assert not [c for c in sent if c.startswith(('tcont', 'gemport', 'service-port'))], sent

    # Pendaftaran ditolak -> ONU dikembalikan, baris tetap, di Python dan Rust.
    state['reject'] = 'onu 7 type F670L sn ZTEGAAAA0001'
    got = []
    for port in (PY, RS):
        reset()
        got.append(call(port, f'/api/onu/{onu}/migrate',
                        {'card': 4, 'pon': 5, 'onu_id_mode': 'manual', 'onu_id_value': 7}))
    del state['reject']
    assert got[0] == got[1], got
    answer, sent, row = got[1]
    assert not answer['success'] and 'Rolled back' in answer['message'], answer
    assert sent[-2:] == ['interface gpon-olt_1/2/3', 'onu 1 type F670L sn ZTEGAAAA0001'], sent
    assert (row['slot'], row['port'], row['onu_id']) == (2, 3, 1), row
    # ONU milik OLT lain tidak disentuh.
    got = []
    for port in (PY, RS):
        reset()
        got.append(call(port, f'/api/olt/{other}/migrate-batch', {'onu_ids': [onu], 'card': 4, 'pon': 5}))
    assert got[0] == got[1], got
    answer, sent, _ = got[1]
    assert answer['migrated'] == 0 and not sent, (answer, sent)

    del state['nested']
    for table, rows in keep.items():
        db.execute(f'DELETE FROM {table}')
        for row in rows:
            db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    state['commands'].clear()
    print('OK sama pindah ONU antar-PON dan antar-OLT')


def replace_tests(db, onu, cookie, state):
    """Ganti ONU: urutan perintah, jawaban, dan baris database sama dengan Python."""
    state['nested'] = state['replace_on'] = True
    keep = [tuple(r) for r in db.execute('SELECT * FROM onus')]

    def restore():
        time.sleep(3)  # sync dan write latar selesai
        db.execute('DELETE FROM onus')
        for row in keep:
            db.execute(f'INSERT INTO onus VALUES ({", ".join("?" * len(row))})', row)
        db.commit()

    got = []
    for port in (PY, RS):
        db.execute("UPDATE onus SET serial_number = 'ZTEGAAAA0001', card = 'gpon' WHERE id = ?", (onu,))
        db.commit()
        state['commands'].clear()
        status, headers, data = request(port, 'POST', f'/api/onu/{onu}/replace', cookie,
                                        body={'new_serial': 'ztegbbbb0002'}, headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (status, data[:300])
        row = db.execute('SELECT serial_number FROM onus WHERE id = ?', (onu,)).fetchone()
        db.commit()
        sent = list(state['commands'])
        start = sent.index('show running-config interface gpon-onu_1/2/3:1')
        end = next(i for i, c in enumerate(sent) if c.startswith('wan-ip 1 mode')) + 1
        got.append((json.loads(data), sent[start:end], row[0]))
        restore()
    assert got[0] == got[1], got
    assert got[0][0]['success'] and got[0][2] == 'ZTEGBBBB0002', got[0]
    assert 'no onu 1' in got[0][1] and not any('***' in c for c in got[0][1]), got[0][1]
    # Vendor berbeda ditolak sebelum menyentuh OLT.
    db.execute("UPDATE onus SET serial_number = 'ZTEGAAAA0001' WHERE id = ?", (onu,))
    db.commit()
    got = []
    for port in (PY, RS):
        state['commands'].clear()
        status, _, data = request(port, 'POST', f'/api/onu/{onu}/replace', cookie,
                                  body={'new_serial': 'FHTT00000009'}, headers={'X-Requested-With': 'x'})
        got.append((status, json.loads(data), 'no onu 1' in state['commands']))
    assert got[0] == got[1] and not got[0][1]['success'], got
    restore()
    del state['nested'], state['replace_on']
    state['commands'].clear()
    print('OK sama ganti ONU')


def telnet_tests(db, env):
    """Running-config ONU lewat OLT Telnet tiruan: hasil Python dan Rust sama."""
    import socketserver
    import threading
    state = {'mng': True, 'commands': [], 'key': 'abcdef'}
    password = '-'.join(('uji', 'cli'))
    mng = ('pon-onu-mng gpon-onu_1/2/3:1\r\n  service internet gemport 1 vlan 100\r\n'
           '  ssid auth wpa wifi_0/1 key abc#def\r\n  pppoe 1 nat enable user pelanggan-dengan-nama-panj\r\n'
           'ang\r\n!\r\n')

    def answer(command):
        if command == state.get('reject'):
            return '%Error 1: ditolak\r\n'
        if 'replace_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command == 'show running-config interface gpon-onu_1/2/3:1':
                return eol('interface gpon-onu_1/2/3:1', '  name PELANGGAN', '  tcont 1 profile UL',
                           '  gemport 1 tcont 1', '  service-port 1 vport 1 user-vlan 100 vlan 100', '!', 'end')
            if command == 'show running-config pon-onu-mng gpon-onu_1/2/3:1':
                return eol('%Error 20200: invalid')
            if command == 'show running-config':
                return eol('!', 'pon-onu-mng gpon-onu_1/2/3:1', '  service HSI gemport 1 vlan 100',
                           '  tr069-mgmt 1 acs http://a validate basic username u password ***',
                           '  wan-ip 1 mode dhcp vlan-profile V host 1', '!', 'pon-onu-mng gpon-onu_1/2/3:2',
                           '  service LAIN gemport 1', '!', 'end')
        if 'uplink_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command == 'show card':
                return eol('Rack Shelf Slot CfgType RealType Port HardVer SoftVer Status', '-' * 40,
                           '1    1     1    GTGO    GTGOG    8    V1      V2      INSERVICE',
                           '1    1     3    SMXA    SMXA     2    V1      V2      INSERVICE')
            if command == 'show ip interface brief':
                return eol('vlan100   10.1.1.2   255.255.255.0   up', 'vlan200   unassigned   unassigned   down')
            if command == 'show ip route':
                return eol('0.0.0.0   0.0.0.0   10.1.1.1   vlan100')
            if command == 'show running-config interface xgei_1/3/1':
                return eol('interface xgei_1/3/1', '  no shutdown', '  speed 10000', '  description UPSTREAM A',
                           '  hybrid-attribute fiber', '  switchport mode trunk', '  switchport vlan 100,101 tag',
                           '  switchport vlan 300 tag', '!')
            if command == 'show running-config interface gei_1/3/2':
                return eol('interface gei_1/3/2', '  shutdown', '  negotiation enable', '  linktrap disable', '!')
            if command.startswith('show running-config interface'):
                return eol('%Error 20200: invalid')
            if command == 'show interface xgei_1/3/1':
                return eol('xgei_1/3/1 is up, line protocol is up', '  The port is optical', '  Duplex full',
                           '  20 seconds input rate :   9448969 Bps,   7670 pps',
                           '  20 seconds output rate:   128 Bps,   1 pps',
                           '  Interface utilization: input 12.5% output 3%',
                           '  Packets : 55  Bytes : 1234567', '  CRC-ERROR : 2', '  Droppeds : 7')
            if command == 'show interface gei_1/3/2':
                return eol('gei_1/3/2 is down, line protocol is down', '  The port is electric', '  Speed : 1000 Mbps')
            if command == 'show interface optical-module-info xgei_1/3/1':
                return eol('  Optical module information', '  Vendor-Name : ACME         Vendor-Pn : SFP-10G',
                           '  Vendor-Sn   : SN123        Wavelength : 1310(nm)',
                           '  RxPower     : -5.1(dbm)    TxPower    : -2.0(dbm)',
                           '  RxPower-Upper : 1(dbm)     Temperature : 41.2(c)',
                           '  TxBias-Current : 30(mA)    Supply-Vol : 3.3(v)', '  Connector : LC   Module-Type : X')
            if command.startswith('show interface optical'):
                return eol('%Error 1: none')
        if 'traffic_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command.startswith('show interface gpon-onu'):
                return eol('  Input rate :   1200 Bps', '  Output rate:   3 Mbps', 'Input:', '  Bytes:1000',
                           'Output:', '  Bytes        :5000')
            if command == 'show onu-profile sla':
                return eol('Profile name: SLA-A', '  Upstream   CIR: 1024 PIR: 2048', '  Downstream CIR: 512 PIR: 4096',
                           'Profile name: SLA-B', '  upstream cir: 7')
        if 'card_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command == 'show card':
                return eol('Rack Shelf Slot CfgType RealType Port HardVer SoftVer Status', '-' * 40,
                           '1    1     1    GTGH    GTGHK    8    V1.0.0  V2.1.0  INSERVICE',
                           '1    1     2    ETGO             8    offline', 'baris aneh 35 C ya', '1 1 3 SMXA')
            if command == 'show fan':
                return eol('Environment Temperature : 41', 'FanUnitId  SpeedLevel  ActualSpeed', '-----',
                           '1          2           3600', '2          1           0', 'selesai')
            if command == 'show process':
                return eol('rack shelf slot cpu5s cpu1m cpu5m phymem memory', '1 1 1 7% 8% 9% 1024 55%')
            if command.startswith('username tolak'):
                return eol('%Error 1: ditolak')
        if 'epon_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command.startswith('show running-config interface epon-olt'):
                return eol('interface epon-olt_1/2/3', '  onu 1 type F601 mac 543e.6496.f469', '!')
            if command.startswith('show running-config interface epon-onu'):
                return eol('interface epon-onu_1/2/3:1', '  property description Budi$$Rumah$$x',
                           '  service-port 1 vport 1 user-vlan 30 vlan 3', '!')
            if command.startswith('show pon power attenuation'):
                return eol(' up      Rx :-18.5(dbm)      Tx:2.1(dbm)', ' down    Tx :4.2(dbm)        Rx:-19.2(dbm)')
            if command.startswith('show interface epon-onu'):
                return eol('Input:', '  Bytes: 10', '  input rate : 5 Bps', 'Output:', '  Bytes: 20')
            if command == 'show epon onu state':
                return eol('epon-onu_1/2/3:1   PowerOff')
        if 'detail_on' in state:
            eol = lambda *lines: ''.join(line + '\r\n' for line in lines)
            if command.startswith('show gpon onu detail-info'):
                return eol('Name: budi', 'Type: F670L', 'State: ready', 'Admin state: enable',
                           'Phase state: working', 'Config state: success', 'Authentication mode: sn',
                           'Serial number: ZTEGDC79F447', 'Description: rumah budi', 'ONU Distance: 1234m',
                           'Online Duration: 1h 2m 3s', 'FEC: none', 'DBA Mode: Hybrid',
                           '------------------------------------------',
                           '  1   2026-03-01 10:00:00    2026-03-01 11:00:00     DyingGasp',
                           '  2   2026-03-02 10:00:00    0000-00-00 00:00:00')
            if command.startswith('show gpon remote-onu equip'):
                return eol('Vendor ID: ZTEG', 'Equipment ID: F670LV9.0', 'Model: F670L')
            if command.startswith('show pon power attenuation'):
                return eol('           OLT                       ONU              Attenuation',
                           ' up      Rx :-18.519(dbm)      Tx:2.130(dbm)        20.649(dB)',
                           ' down    Tx :4.201(dbm)        Rx:-19.222(dbm)      23.423(dB)')
            if command.startswith('show running-config interface gpon-olt'):
                return eol('interface gpon-olt_1/2/3', '  onu 1 type F670L sn ZTEGDC79F447', '!')
            if command.startswith('show running-config interface gpon-onu'):
                return eol('interface gpon-onu_1/2/3:1', '  name budi', '  tcont 1 name T1 profile UP-10M',
                           '  tcont 2 profile UP-20M', '  gemport 1 name G1 tcont 1', '  gemport 2 tcont 2',
                           '  gemport 3 tcont 2', '  gemport 1 traffic-limit downstream DOWN-10M',
                           '  service-port 1 vport 1 user-vlan 30 vlan 3', '0',
                           '  service-port 2 vport 2 user-vlan 40 vlan 40', '!')
            if command.startswith('show running-config pon-onu-mng'):
                return eol('pon-onu-mng gpon-onu_1/2/3:1', '  service HSI gemport 1 cos 0 vlan 30',
                           '  service TV gemport 2 iphost 1 vlan 40', '  vlan port veip_1 mode hybrid',
                           '  vlan port eth_0/1 mode tag vlan 30', '  vlan port eth_0/2 mode trunk',
                           '  interface eth eth_0/2 state lock', '  interface eth eth_0/3 state lock',
                           '  ssid ctrl wifi_0/1 name Rumah Budi', '  vlan port wifi_0/1 mode tag vlan 30',
                           '  vlan port wifi_0/5 mode untag', '  ssid auth wpa wifi_0/1 encrypt aes key rahasia1',
                           '  ssid auth wep wifi_0/5 open-system', '  tr069-mgmt 1 state unlock',
                           '  tr069-mgmt 1 acs http://acs.lokal:7547 validate basic username acs passwo',
                           'rd acsrahasia', '  wan-ip 1 mode dhcp vlan-profile hsi host 1',
                           '  pppoe 2 nat enable user budi@isp password sandi2', '!')
            if command.startswith('show gpon remote-onu veip'):
                return eol('Admin status: lock', 'IANA assigned port: 80')
            if command.startswith('show gpon remote-onu tr069'):
                return eol('Admin status: unlock', 'ACS: http://acs2.lokal', 'Username: u', 'Password: p',
                           'Tag: priority : 2, vlan : 1010')
            if command.startswith('show gpon remote-onu ip-host'):
                return eol('Host ID:            1', 'Current IP address: 172.16.8.2')
            if command.startswith('show gpon remote-onu security-mgmt'):
                return eol('Service control index: 1', 'Status: enable', 'Control mode: permit',
                           'Service list: web', 'Ingress type: lan', 'Start source IP: 0.0.0.0',
                           'End source IP: 0.0.0.0', 'Service control index: 2', 'Control mode: deny')
            if command.startswith('show interface gpon-onu'):
                return eol('Input:', '  Bytes: 1000 Packets: 1', 'Output:', '  Bytes: 2000 Packets: 2')
        if 'uncfg_on' in state:
            if command == 'show pon onu uncfg':
                return ('OltIndex            Model                SN                 PW\r\n'
                        '-------------------------------------------------\r\n'
                        'gpon-olt_1/1/5      F670LV9.0            ZTEGDC79F447       GDC79F447\r\n'
                        'gpon-olt_1/1/5      HG8245H5             HWTC1234ABCD       x\r\n'
                        'gpon-olt_1/1/6      ZTEGAAAA1111         F609V5.3           x\r\n'
                        'gpon-onu_1/1/7:9    ZXYZ00000001         unknown\r\n')
            if command == 'show epon onu uncfg':
                return 'epon-olt_1/2/1    F601    543e6496f469    x\r\n'
            if command.startswith('show gpon onu baseinfo gpon-olt_1/1/'):
                return 'gpon-onu_1/1/5:1  a\r\ngpon-onu_1/1/5:2  b\r\ngpon-onu_1/1/5:4  c\r\n'
            if command.startswith('show epon onu state epon-olt_'):
                return 'epon-onu_1/2/1:1   offline\r\n'
            if command == 'show onu-type':
                return ''.join(f'ONU type name: {n}\r\nPON type: gpon\r\n\r\n' for n in ('F670L', 'F609', 'HG8245H5', 'All'))
        if command.startswith('fan speed-percent-set '):
            state['fan_p'] = command.split()[2:6]
        if command.startswith('fan control temp_level '):
            state['fan_t'] = command.split()[3:7]
        if command == 'show fan' and 'fan_p' in state:
            return ('TemperatureThreshold : ' + ' '.join(state['fan_t']) + '\r\n'
                    'FanSpeedLevelPercent : ' + ' '.join(v + '%' for v in state['fan_p']) + '\r\n'
                    'FanControlType : auto\r\n')
        if command == 'show running-config interface gpon-onu_1/2/3:1':
            return ('interface gpon-onu_1/2/3:1\r\n  name uji\r\n  tcont 1 profile UP-10M\r\n'
                    '  service-port 1 vport 1 user-vlan 100 vl\r\nan 100\r\n!\r\n')
        if command == 'show running-config interface gpon-olt_1/2/3':
            return 'interface gpon-olt_1/2/3\r\n  onu 1 type ZTE-F660 sn ZTEG00000001\r\n!\r\n'
        if command == 'show running-config pon-onu-mng gpon-onu_1/2/3:1':
            return mng.replace('abc#def', state['key']) if state['mng'] else '%Error 140303: Invalid input\r\n'
        if command == 'show running-config':
            return ('snmp-server community publik view AllView ro\r\nsnmp-server community tulis view AllView rw\r\n'
                    'snmp-server community publik view AllView ro\r\n') + 'hostname ZXAN\r\n!\r\n' + mng.replace('abc#def', state['key']) + 'pon-onu-mng gpon-onu_1/2/3:2\r\n  reboot\r\n!\r\nend\r\n'
        if command == 'show running-config interface epon-onu_1/2/3:1':
            return 'interface epon-onu_1/2/3:1\r\n  property description epon$$uji\r\n  service-port 1 vport 1 user-vlan 100 vlan 200\r\n!\r\n'
        if command == 'show gpon onu history gpon-onu_1/2/3:1':
            return ('History\r\n------------\r\n2026-06-10 20:41:10   Online\r\n2026-06-04 14:16:43 DyingGasp\r\n'
                    'LOS  2026-06-01 01:02:03\r\n')
        if command == 'show onu-type':
            return ('ONU type name:          F660\r\nPON type:               gpon\r\nMax T-CONT:             8\r\n\r\n'
                    'ONU type name:          ALL-EPON\r\nPON type:               epon\r\n')
        if command == 'show vlan summary':
            return 'All created vlan num: 4\r\nDetails are following:\r\n  1,100,200-201\r\n'
        if command.endswith(' onu state gpon-olt_1/5/2'):
            return ('OnuIndex   Admin  OMCC   Phase State\r\n--------\r\n'
                    '1/5/2:1    enable enable working\r\n1/5/2:2    enable disable offline\r\n')
        if ' onu state ' in command:
            return 'No related information to show.\r\n'
        if command == 'show username':
            row = '{}           16    {}   Normal     00:00:00    23:59:59    2099-12-31 23:59:59\r\nEnable\r\n'
            return ('cli user global configuration\r\n---------------------------\r\nsuspend mode: none\r\n'
                    'name     sessions  pri\r\nstatus\r\n---------------------------\r\n'
                    + row.format('zte', 1) + row.format('uji', 15) + row.format('zte', 1))
        if command.startswith('show log '):
            return ('Max 100\r\nCurrent 3\r\n% catatan\r\n\r\n  satu ' + command.split()[-1]
                    + '\r\ndua\r\ntiga\r\n')
        if command.startswith('show interface optical-module-info '):
            return ('Optical module information:\r\n  Vendor-Name : HG GENUINE      Vendor-Pn : MXPD-243MS\r\n'
                    '  RxPower : -20.5(dbm)      TxPower : 4.2(dbm)\r\n  RxPower-Upper : -8(dbm)\r\n'
                    '  Temperature : 35.1(c)   Supply-Vol : 3.3(v)\r\n  Vendor-Sn : N/A\r\n')
        if command == 'show fan':
            return ('FanControlType : temp\r\nTemperatureThreshold : 25 33 39 45\r\n'
                    'FanSpeedLevelPercent : 20% 40% 60% 80%\r\nEnvironment Temperature : 31\r\n'
                    ' 1   2   4300\r\n 2   2   4350\r\n')
        if command.startswith('show interface '):
            return ('  120 seconds input rate :   1200 Bps\r\n  120 seconds output rate:   3 Mbps\r\n'
                    '  Bandwidth utilization: input 1.5%, output 2%\r\n  Input:\r\n    Packets : 1  Bytes : 111\r\n'
                    '  Output:\r\n    Packets : 2  Bytes : 222\r\n')
        if command.startswith('show gpon remote-onu equip '):
            return '  Vendor ID:      ZTEG\r\n  Equipment ID:   F670L\r\n  Version:        V9\r\n'
        if command.startswith('show gpon onu detail-info '):
            return ('ONU interface:  gpon-onu_1/2/3:1\r\n  Name:     uji\r\n  State:    ready\r\n  ------------\r\n'
                    '       Authpass Time          Offline Time             Cause\r\n'
                    '   1   2026-06-04 14:16:43    2026-06-05 01:02:03     DyingGasp\r\n'
                    '   2   2026-06-05 02:00:00    0000-00-00 00:00:00\r\n')
        if command.startswith('show pon power attenuation '):
            down = '  down    Tx :9.604(dbm)        Rx:-14.070(dbm)      23.674(dB)\r\n'
            return ('           OLT                  ONU              Attenuation\r\n-----------\r\n'
                    '  up      Rx :-22.204(dbm)      Tx:2.170(dbm)        24.374(dB)\r\n\r\n' + (down if state.get('down', True) else ''))
        if command.startswith('show gpon remote-onu interface '):
            return '  Temperature : 41(C)\r\n  Supply Voltage : 3.3(V)\r\n  Bias current: 12\r\n  Rx optical level: -14\r\n'
        if command.startswith('show mac gpon-onu '):
            return 'Mac address      Vlan  Type     Port\r\n---------\r\naabb.ccdd.eeff   100   Dynamic  gpon-onu_1/2/3:1  vport1\r\nTotal 1\r\n'
        if command == 'show running-config':
            return 'Building configuration...\r\nhostname OLT-UJI\r\n!\r\ninterface gpon-olt_1/2/3\r\n  name uji#sandi\r\n!\r\nend\r\n'
        if command == 'show running-config interface gei_1/3/1':
            tagged = ''.join(f' switchport vlan {v} tag\r\n' for v in sorted(state.get('tagged', set()), key=int))
            return 'interface gei_1/3/1\r\n switchport mode trunk\r\n' + tagged
        if command.startswith('switchport vlan '):
            if command == 'switchport vlan 999 tag':
                return '%Error 1: VLAN does not exist\r\n'
            state.setdefault('tagged', set()).update(command.split()[2].split(','))
        if command.startswith('no switchport vlan '):
            state.setdefault('tagged', set()).difference_update(command.split()[3].split(','))
        if command == 'no onu-type DIPAKAI':
            return '%Error 1: onu type is used\r\n'
        if command == 'reboot' and state.get('confirm'):
            return 'Confirm to reboot? [yes/no]:\r\n'
        if command.startswith('onu ') and ' type DITOLAK ' in command:
            return '%Error 1: invalid onu type\r\n'
        if command.startswith('wan-ip 1 mode pppoe') and 'vlan-profile DITOLAK ' in command:
            return '%Error 1: vlan profile not found\r\n'
        if command.startswith('tcont ') and command.endswith('profile DITOLAK'):
            return '%Error 1: tcont profile not found\r\n'
        if command == 'name DITOLAK':
            return '%Error 1: invalid name\r\n'
        if command == 'speed 7':
            return '%Error 20200: Invalid speed\r\n'
        if command.startswith(('profile tcont ', 'no profile tcont ', 'profile traffic ', 'no profile traffic ')):
            return '.[Successful]\r\n' if 'gagal' not in command else '%Error 2: ditolak\r\n'
        if command.startswith(('vlan ', 'no vlan ')) and command != 'vlan database':
            return ''
        if command.startswith(('profile wan-ip ', 'no profile wan-ip ')):
            return '.[Successful]\r\n' if 'gagal' not in command else '%Error 1: profil ditolak\r\n'
        return ''

    class Olt(socketserver.BaseRequestHandler):
        def line(self):
            data = b''
            while not data.endswith(b'\n'):
                chunk = self.request.recv(1)
                if not chunk:
                    raise ConnectionError
                if chunk == b'\xff':
                    self.request.recv(2)
                    continue
                data += chunk
            return data.strip().decode()

        def handle(self):
            try:
                self.request.sendall(b'\xff\xfd\x18\r\nUsername:')
                self.line()
                self.request.sendall(b'Password:')
                if self.line() != password:
                    self.request.sendall(b'\r\n%Error: login failed\r\nUsername:')
                    return
                self.request.sendall(b'\r\nZXAN#')
                depth = 0
                while True:
                    command = self.line()
                    state['commands'].append(command)
                    # Uji VLAN membaca ulang setelah keluar dari mode konfigurasi:
                    # di sana `exit` hanya naik satu tingkat.
                    if command == 'configure terminal':
                        depth = 1
                    elif command.startswith(('interface ', 'pon-onu-mng ')) and depth:
                        depth = 2
                    elif command == 'pon' and depth:
                        depth = 2
                    if command == 'exit':
                        if not depth or not ('tagged' in state or 'nested' in state):
                            return
                        depth -= 1
                    self.request.sendall((command + '\r\n' + answer(command) + 'ZXAN#').encode())
            except (ConnectionError, OSError):
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    olt_server = Server(('127.0.0.1', 0), Olt)
    threading.Thread(target=olt_server.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    onu, olt = db.execute('SELECT id, olt_id FROM onus ORDER BY id LIMIT 1').fetchone()
    columns = ('ip_address', 'telnet_port', 'cli_username', 'cli_password', 'telnet_enabled', 'ssh_enabled', 'vendor')
    old_olt = tuple(db.execute(f'SELECT {", ".join(columns)} FROM olts WHERE id = ?', (olt,)).fetchone())
    old_onu = tuple(db.execute('SELECT frame, slot, port, onu_id, card FROM onus WHERE id = ?', (onu,)).fetchone())

    def setup(values, card='gpon', secret=password):
        db.execute(f'UPDATE olts SET {", ".join(c + " = ?" for c in columns)} WHERE id = ?', (*values, olt))
        db.execute('UPDATE onus SET frame = 1, slot = 2, port = 3, onu_id = 1, card = ? WHERE id = ?', (card, onu))
        db.commit()

    base = ('127.0.0.1', olt_server.server_address[1], 'uji', password, 1, 0, 'zte')
    for card, has_mng in (('gpon', True), ('gpon', False), ('epon', True)):
        setup(base, card)
        state['mng'] = has_mng
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', f'/api/onu/{onu}/running-config', cookie)
            assert status == 200, (port, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (card, has_mng)
            got.append(json.loads(data))
        assert got[0] == got[1], (card, has_mng, got)
        assert got[0]['config'] != 'No config available', got
    setup(base)
    reads = [f'/api/onu/{onu}/history', f'/api/olt/{olt}/cli-users', f'/api/olt/{olt}/snmp-communities',
             f'/api/olt/{olt}/olt-logs', f'/api/olt/{olt}/olt-logs?type=cmdlog&lines=2',
             f'/api/olt/{olt}/olt-logs?type=lain&lines=0']
    reads += [f'/api/olt/{olt}/onu-types', f'/api/olt/{olt}/vlans', f'/api/onu-types?olt_id={olt}',
              f'/api/olt/{olt}/pon-ports', f'/api/olt/{olt}/pon-stats/5']
    card = db.execute("INSERT INTO olt_cards (olt_id, slot, card_type, total_ports) VALUES (?, 5, 'GTGH', 2)",
                      (olt,)).lastrowid
    pon_row = db.execute("INSERT INTO olt_pon_ports (olt_id, port_number, port_name, admin_status, name, description,"
                         " linktrap, onu_count, onu_online, onu_offline)"
                         " VALUES (?, 1, 'gpon-olt_1/5/1', 'up', 'x', '', 'disable', 3, 2, 1)", (olt,)).lastrowid
    db.commit()
    for path in reads:
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path, cookie)
            assert status == 200, (port, path, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', path
            got.append(json.loads(data))
        assert got[0] == got[1], (path, got)
        body = got[0]
        filled = (body.get('events') or body.get('users') or body.get('communities') or body.get('lines')
                  or body.get('types') or body.get('vlans') or body.get('ports'))
        assert filled, (path, body)
    db.execute('DELETE FROM olt_cards WHERE id = ?', (card,))
    db.execute('DELETE FROM olt_pon_ports WHERE id = ?', (pon_row,))
    db.commit()
    state['commands'].clear()
    setup(base)
    old_model = db.execute('SELECT model FROM olts WHERE id = ?', (olt,)).fetchone()[0]
    saved = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in ('olt_pon_ports', 'olt_uplinks')}
    db.execute('DELETE FROM olt_uplinks')
    for number, name in ((2, 'xgei_1/3/2'), (1, 'gei_1/3/1')):
        db.execute('INSERT INTO olt_uplinks (olt_id, port_number, port_name) VALUES (?, ?, ?)', (olt, number, name))
    port_id = db.execute("INSERT INTO olt_pon_ports (olt_id, port_number, port_name) VALUES (?, 3, 'gpon-olt_1/2/3')",
                         (olt,)).lastrowid
    for model in ('C320', 'C300'):
        db.execute('UPDATE olts SET model = ? WHERE id = ?', (model, olt))
        db.commit()
        for path in (f'/api/olt/{olt}/fan-config', f'/api/olt/{olt}/uplinks/live-traffic',
                     f'/api/olt/{olt}/pon-port/{port_id}/optical'):
            got = []
            for port in (PY, RS):
                status, headers, data = request(port, 'GET', path, cookie)
                assert status == 200, (port, path, data[:300])
                assert port == PY or headers.get('x-nms-engine') == 'rust', path
                body = json.loads(data)
                body.pop('ts', None)
                got.append(body)
            assert got[0] == got[1], (path, got)
            text = json.dumps(got[0])
            assert any(mark in text for mark in ('"temps": [25, 33, 39, 45]', '"in_rate_str": "1200 Bps"',
                                                 '"vendor": "HG GENUINE"')), (path, got[0])
    db.execute('UPDATE olts SET model = ? WHERE id = ?', (old_model, olt))
    for table, rows in saved.items():
        db.execute(f'DELETE FROM {table}')
        for row in rows:
            db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    old_power = tuple(db.execute('SELECT rx_power, onu_rx_power, tx_power FROM onus WHERE id = ?', (onu,)).fetchone())
    for card in ('gpon', 'epon'):
        setup(base, card)
        got = []
        for port in (PY, RS):
            db.execute('UPDATE onus SET rx_power = -1, onu_rx_power = -2, tx_power = -3 WHERE id = ?', (onu,))
            db.commit()
            status, headers, data = request(port, 'POST', f'/api/onu/{onu}/get-status', cookie,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200, (port, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (card, data[:300])
            power = tuple(db.execute('SELECT rx_power, onu_rx_power, tx_power FROM onus WHERE id = ?', (onu,)).fetchone())
            db.commit()
            got.append((json.loads(data), power))
        assert got[0] == got[1], (card, got)
        assert got[0][1] == (-22.204, -14.07, 2.17), got[0]
    for card in ('gpon', 'epon'):
        setup(base, card)
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', f'/api/onu/{onu}/live-info', cookie)
            assert status == 200, (port, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (card, data[:300])
            got.append(json.loads(data))
        assert got[0] == got[1], (card, got)
        live = got[0]['data']
        assert live['running_config']['service_ports'], (card, live)
        assert card == 'epon' or (live['detail']['history'] and live['equip'] and live['running_config']['tconts']), live
    # Ubah community/user: urutan perintah ke OLT, jawaban, dan catatan sama.
    setup(base)
    secret = '-'.join(('uji', 'user', 'olt'))
    for method, what, body in (('POST', 'snmp-communities', {'community': ' rahasia1 ', 'access': 'rw'}),
                               ('POST', 'snmp-communities', {'community': 'publikuji'}),
                               ('DELETE', 'snmp-communities', {'community': 'rahasia1'}),
                               ('POST', 'cli-users', {'username': 'teknisi', 'password': secret, 'level': 1}),
                               ('DELETE', 'cli-users', {'username': 'teknisi'})):
        got = []
        for port in (PY, RS):
            state['commands'].clear()
            status, headers, data = request(port, method, f'/api/olt/{olt}/{what}', cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200, (port, what, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (method, what, data[:300])
            note = tuple(db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone())
            db.commit()
            sent = [c for c in state['commands'] if c and c not in ('terminal length 0', 'exit') and c != password and c != 'op']
            got.append((json.loads(data), note, sent[-4:]))
        assert got[0] == got[1], (method, what, got)
        assert got[0][0]['success'] and len(got[0][2]) == 4 and got[0][2][-1] == 'write', got[0]
        assert secret not in got[1][0]['log'] and secret not in got[1][1][3], got[1]
    state['commands'].clear()  # pemeriksaan di akhir hanya menerima perintah `show`
    # Simpan konfigurasi dan backup ke database: perintah, jawaban, dan baris sama.
    setup(base)
    for what, commands in (('write-config', ['write']), ('backup-save', ['write memory', 'show running-config'])):
        got = []
        for port in (PY, RS):
            state['commands'].clear()
            status, headers, data = request(port, 'POST', f'/api/olt/{olt}/{what}', cookie,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200, (port, what, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (what, data[:300])
            answer_body = json.loads(data)
            stored = None
            if what == 'backup-save':
                number = answer_body.pop('backup_id')
                stored = tuple(db.execute('SELECT olt_id, config_text, config_size, backup_type, status, error_message'
                                          ' FROM olt_config_backups WHERE id = ?', (number,)).fetchone())
                db.execute('DELETE FROM olt_config_backups WHERE id = ?', (number,))
            note = tuple(db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone())
            db.commit()
            got.append((answer_body, stored, note))
            assert [c for c in state['commands'] if c in commands] == commands, state['commands']
        assert got[0] == got[1], (what, got)
        assert got[0][0]['success'], got[0]
    state['commands'].clear()
    # Unduh backup config: perintah, isi berkas, dan nama sama.
    got = []
    for port in (PY, RS):
        state['commands'].clear()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/backup-config', cookie,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200, (port, data[:300])
        assert port == PY or headers.get('x-nms-engine') == 'rust', data[:300]
        name = headers['content-disposition']
        got.append((data, name[:name.index('_backup_')], headers['content-type']))
        assert [c for c in state['commands'] if c.startswith(('write', 'show running'))] == [
            'write memory', 'show running-config'], state['commands']
    assert got[0] == got[1], got
    state['commands'].clear()
    # Profil WAN IP: tambah lalu hapus, dan daftar profil dari database.
    setup(base)
    fields = {'name': 'uji-wan', 'ip_address': '10.1.1.2', 'netmask': '255.255.255.0', 'gateway': '10.1.1.1',
              'dns1': '8.8.8.8'}
    got = []
    for port in (PY, RS):
        state['commands'].clear()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/wan-ip/add', cookie, body=fields,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        added = json.loads(data)
        row = db.execute('SELECT id, ip_address, netmask, gateway, dns1, dns2 FROM wan_ip_profiles'
                         " WHERE olt_id = ? AND name = 'uji-wan'", (olt,)).fetchone()
        db.commit()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/wan-ip/{row[0]}/delete', cookie,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        left = db.execute("SELECT COUNT(*) FROM wan_ip_profiles WHERE name = 'uji-wan'").fetchone()[0]
        note = tuple(db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone())
        db.commit()
        sent = [c for c in state['commands'] if 'wan-ip' in c or c == 'gpon']
        got.append((added, tuple(row)[1:], json.loads(data), left, note, sent))
    assert got[0] == got[1], got
    assert got[0][0]['success'] and got[0][2]['success'] and got[0][3] == 0, got[0]
    added_rows = []
    for name, kind in (('b-tcont', 'tcont'), ('a-tcont', 'tcont'), ('up10', 'traffic')):
        added_rows.append(db.execute('INSERT INTO speed_profiles (olt_id, profile_type, name) VALUES (?, ?, ?)',
                                     (olt, kind, name)).lastrowid)
    added_rows.append(db.execute("INSERT INTO wan_ip_profiles (olt_id, name, dns1) VALUES (?, 'p', 'cvlan:200')",
                                 (olt,)).lastrowid)
    db.commit()
    got = []
    for port in (PY, RS):
        status, headers, data = request(port, 'GET', f'/api/olt/{olt}/speed-profiles', cookie)
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        got.append(json.loads(data))
    assert got[0] == got[1], got
    assert got[0]['tcont'] and got[0]['wan_ip_profiles'], got[0]
    for number in added_rows[:3]:
        db.execute('DELETE FROM speed_profiles WHERE id = ?', (number,))
    db.execute('DELETE FROM wan_ip_profiles WHERE id = ?', (added_rows[3],))
    db.commit()
    state['commands'].clear()
    # Profil TCONT/Traffic dan VLAN: perintah, jawaban, baris database, dan log sama.
    setup(base)
    def note():
        row = tuple(db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone())
        db.commit()
        return row

    def both_engines(path, body=None, lookup=None):
        got = []
        for port in (PY, RS):
            state['commands'].clear()
            status, headers, data = request(port, 'POST', f'/api/olt/{olt}/{path(port)}', cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path(port), data[:300])
            rows = [tuple(r) for r in db.execute(lookup[0], lookup[1]).fetchall()] if lookup else []
            db.commit()
            skip = ('terminal length 0', 'exit', 'op', password)
            got.append((json.loads(data), rows, note(), [c for c in state['commands'] if c and c not in skip]))
            if port == PY and undo:
                db.execute(*undo[0])
                db.commit()
        assert got[0] == got[1], (path(PY), got)
        assert got[0][0]['success'], got[0]
        return got[0]

    undo = []
    for kind, body in (('tcont', {'name': 'uji-t', 'type_val': '3', 'max_bandwidth': 5000, 'assured_bandwidth': '10'}),
                       ('traffic', {'name': 'uji-f', 'sir': '100', 'pir': 200})):
        rows = ('SELECT profile_type, name, type_val, fixed_bandwidth, assured_bandwidth, max_bandwidth, sir, pir'
                ' FROM speed_profiles WHERE olt_id = ? AND name = ?', (olt, body['name']))
        undo[:] = [('DELETE FROM speed_profiles WHERE olt_id = ? AND name = ?', (olt, body['name']))]
        both_engines(lambda port: f'{kind}/add', body, rows)
        number = db.execute('SELECT id FROM speed_profiles WHERE name = ?', (body['name'],)).fetchone()[0]
        undo[:] = [('INSERT INTO speed_profiles (id, olt_id, profile_type, name) VALUES (?, ?, ?, ?)',
                    (number, olt, kind, body['name']))]
        both_engines(lambda port: f'{kind}/{number}/delete', None, rows)
        db.execute('DELETE FROM speed_profiles WHERE id = ?', (number,))
        db.commit()
    vlans = ('SELECT vlan_id, vlan_name, vlan_type FROM onu_vlans WHERE olt_id = ? AND vlan_id = 3999', (olt,))
    undo[:] = [('DELETE FROM onu_vlans WHERE olt_id = ? AND vlan_id = 3999', (olt,))]
    both_engines(lambda port: 'vlan/create', {'vlan_id': 3999, 'name': 'uji'}, vlans)
    db.execute("INSERT INTO onu_vlans (olt_id, vlan_id, vlan_name, vlan_type) VALUES (?, 3999, 'lama', 'L2')", (olt,))
    db.commit()
    undo[:] = [("UPDATE onu_vlans SET vlan_name = 'lama' WHERE olt_id = ? AND vlan_id = 3999", (olt,))]
    both_engines(lambda port: 'vlan/3999/rename', {'name': 'baru'}, vlans)
    undo[:] = [("INSERT INTO onu_vlans (olt_id, vlan_id, vlan_name, vlan_type) VALUES (?, 3999, 'lama', 'L2')", (olt,))]
    both_engines(lambda port: 'vlan/3999/delete', None, vlans)
    db.execute('DELETE FROM onu_vlans WHERE olt_id = ? AND vlan_id = 3999', (olt,))
    db.commit()
    state['commands'].clear()
    # Port PON dan uplink: perintah, jawaban, baris database, dan log sama.
    pon = db.execute("INSERT INTO olt_pon_ports (olt_id, port_number, port_name, admin_status, name, description, onu_count)"
                     " VALUES (?, 3, 'gpon-olt_1/2/3', 'up', 'lama', '', 4)", (olt,)).lastrowid
    uplink = db.execute("INSERT INTO olt_uplinks (olt_id, port_number, port_name, admin_status, description)"
                        " VALUES (?, 1, 'gei_1/3/1', 'up', '')", (olt,)).lastrowid
    db.commit()

    def port_call(port, path, body):
        state['commands'].clear()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/{path}', cookie, body=body,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path, data[:300])
        skip = ('terminal length 0', 'exit', 'op', password)
        return json.loads(data), [c for c in state['commands'] if c and c not in skip]

    reset = ["UPDATE olt_pon_ports SET admin_status = 'up', name = 'lama', description = '' WHERE id = %d" % pon,
             "UPDATE olt_uplinks SET admin_status = 'up', description = '', speed = '', duplex = '', negotiation = '', flowcontrol = '' WHERE id = %d" % uplink]
    for path, body in ((f'pon-port/{pon}/edit', {'name': 'baru', 'description': ''}),
                       (f'pon-port/{pon}/toggle', {'preview': True}),
                       (f'pon-port/{pon}/toggle', {'action': 'disable'}),
                       (f'uplink/{uplink}/toggle', {'action': 'disable'}),
                       (f'uplink/{uplink}/description', {'description': 'ke core'}),
                       (f'uplink/{uplink}/configure', {'speed': '1000', 'duplex': 'full', 'negotiation': 'off',
                                                       'flowcontrol': 'enable', 'description': 'x'})):
        got = []
        for port in (PY, RS):
            for statement in reset:
                db.execute(statement)
            db.commit()
            body_out, sent = port_call(port, path, body)
            rows = (tuple(db.execute('SELECT admin_status, name, description FROM olt_pon_ports WHERE id = ?', (pon,)).fetchone()),
                    tuple(db.execute('SELECT admin_status, description, speed, duplex, negotiation, flowcontrol'
                                     ' FROM olt_uplinks WHERE id = ?', (uplink,)).fetchone()))
            logged = note() if 'toggle' in path and not body.get('preview') else None
            db.commit()
            got.append((body_out, sent, rows, logged))
        assert got[0] == got[1], (path, got)
        assert got[0][0]['success'], (path, got[0])
    for path, body in ((f'uplink/{uplink}/vlan', {'vlan_ids': ['100', '200'], 'mode': 'trunk'}),
                       (f'uplink/{uplink}/vlan', {'vlan_ids': ['999'], 'mode': 'trunk'}),
                       (f'uplink/{uplink}/vlan', {'vlan_ids': [], 'mode': 'hybrid'}),
                       (f'uplink/{uplink}/vlan/remove', {'vlan_ids': ['100']}),
                       (f'uplink/{uplink}/ip', {'ip_vlan_id': 100, 'ip_address': '10.0.0.2',
                                                'ip_mask': '255.255.255.0', 'ip_gateway': '10.0.0.1'}),
                       (f'uplink/{uplink}/ip', {'ip_vlan_id': 100, 'ip_address': '', 'ip_mask': ''})):
        got = []
        for port in (PY, RS):
            state['tagged'] = {'100', '300'}
            db.execute("UPDATE olt_uplinks SET vlans_tagged = '', switchport_mode = '', ip_vlan_id = 0,"
                       " ip_address = '', ip_mask = '', ip_gateway = '' WHERE id = ?", (uplink,))
            db.commit()
            body_out, sent = port_call(port, path, body)
            row = tuple(db.execute('SELECT vlans_tagged, switchport_mode, ip_vlan_id, ip_address, ip_mask, ip_gateway'
                                   ' FROM olt_uplinks WHERE id = ?', (uplink,)).fetchone())
            db.commit()
            got.append((body_out, sent, row, sorted(state['tagged'])))
        assert got[0] == got[1], (path, body, got)
        assert got[0][0]['success'] == (body.get('vlan_ids') != ['999']), (path, got[0])
    state.pop('tagged')
    # Aksi ONU dan ubah kolom.
    columns_ = 'status, name, description, serial_number, actual_type, latitude, longitude'
    serial, card = db.execute('SELECT serial_number, card FROM onus WHERE id = ?', (onu,)).fetchone()
    before = tuple(db.execute(f'SELECT {columns_} FROM onus WHERE id = ?', (onu,)).fetchone())
    db.execute("UPDATE onus SET serial_number = 'ZTEGUJI00001', card = 'gpon' WHERE id = ?", (onu,))
    db.commit()
    start = tuple(db.execute(f'SELECT {columns_} FROM onus WHERE id = ?', (onu,)).fetchone())
    restore = f'UPDATE onus SET {", ".join(c + " = ?" for c in columns_.split(", "))} WHERE id = ?'

    def onu_call(port, path, body):
        state['commands'].clear()
        status, headers, data = request(port, 'POST', f'/api/onu/{onu}/{path}', cookie, body=body,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path, body, data[:300])
        skip = ('terminal length 0', 'exit', 'end', 'op', password, 'write')
        return json.loads(data), [c for c in state['commands'] if c and c not in skip]

    for path, body in (('action', {'action': 'disable'}), ('action', {'action': 'enable'}),
                       ('action', {'action': 'reboot'}), ('save-config', {}),
                       ('update-field', {'field': 'name', 'value': ' pelanggan baru '}),
                       ('update-field', {'field': 'description', 'value': 'rumah biru'}),
                       ('update-field', {'field': 'actual_type', 'value': 'F670L'}),
                       ('update-field', {'field': 'latitude', 'value': '-6.5'}),
                       ('update-field', {'field': 'longitude', 'value': ''}),
                       ('update-field', {'field': 'location', 'value': '-6.5, 106.8'}),
                       ('update-field', {'field': 'location', 'value': 'salah'})):
        got = []
        for port in (PY, RS):
            db.execute(restore, (*start, onu))
            db.commit()
            body_out, sent = onu_call(port, path, body)
            row = tuple(db.execute(f'SELECT {columns_} FROM onus WHERE id = ?', (onu,)).fetchone())
            logged = note() if body_out['success'] and path != 'save-config' else None
            db.commit()
            time.sleep(0.6)  # auto-write berjalan di latar belakang
            got.append((body_out, sent, row, logged))
        assert got[0] == got[1], (path, body, got)
        assert got[0][0]['success'] == (body.get('value') != 'salah'), (path, got[0])
    # Form edit: perintah, baris, port ODP, dan log sama.
    edit_columns = 'name, description, actual_type, pppoe, onu_id, technician_id, latitude, longitude'
    edit_start = tuple(db.execute(f'SELECT {edit_columns} FROM onus WHERE id = ?', (onu,)).fetchone())
    edit_restore = f"UPDATE onus SET {', '.join(c + ' = ?' for c in edit_columns.split(', '))} WHERE id = ?"
    odp = db.execute("INSERT INTO ftth_odp_port (odp_id, port_number, status, feed_source)"
                     " VALUES (999, 1, 'available', 'direct')").lastrowid
    db.commit()
    for body in ({'name': 'edit baru', 'description': 'ket', 'actual_type': ' F609 ', 'pppoe': 'a@b',
                  'onu_id': '7', 'technician_id': '', 'odp_port_id': odp, 'latitude': '-6.1', 'longitude': None},
                 {'technician_id': 3}, {'odp_port_id': ''}, {'name': '', 'description': ''}):
        got = []
        for port in (PY, RS):
            db.execute(edit_restore, (*edit_start, onu))
            db.execute("UPDATE ftth_odp_port SET onu_id = NULL, status = 'available' WHERE id = ?", (odp,))
            db.commit()
            body_out, sent = onu_call(port, 'update', body)
            time.sleep(1)  # auto-write berjalan di latar belakang
            row = tuple(db.execute(f'SELECT {edit_columns} FROM onus WHERE id = ?', (onu,)).fetchone())
            linked = tuple(db.execute('SELECT onu_id, status FROM ftth_odp_port WHERE id = ?', (odp,)).fetchone())
            logged = tuple(db.execute("SELECT action, category, target, detail FROM action_logs"
                                      " WHERE action = 'onu_update' ORDER BY id DESC LIMIT 1").fetchone())
            db.commit()
            got.append((body_out, [c for c in sent if c.startswith(('name', 'description', 'interface'))],
                        row, linked, logged))
        assert got[0] == got[1], (body, got)
    db.execute('DELETE FROM ftth_odp_port WHERE id = ?', (odp,))
    db.execute(edit_restore, (*edit_start, onu))
    db.commit()
    state['commands'].clear()
    # Registrasi template bridge: perintah, jawaban, dan log sama.
    base_register = {'olt_id': olt, 'frame': 1, 'slot': 2, 'port': 3, 'onu_id': 99, 'serial': 'ZTEGUJI00099',
                     'vlan': 200, 'tcont_profile': 'UJI 10M', 'name': 'rumah uji', 'description': 'blok a',
                     'template': 'bridge', 'extra': {}, 'configure': True, 'pon_port': '1/2/3',
                     'is_epon': False, 'register_mode': 'cli'}
    for change in ({}, {'name': '', 'description': '', 'onu_type': 'DITOLAK'},
                   {'is_epon': True, 'serial': 'AA:BB:CC:00:11:22', 'sla_profile': 'SLA10'},
                   {'template': 'pppoe', 'extra': {'pppoe_user': 'uji@isp', 'pppoe_pass': '-'.join(('rahasia', 'uji'))}},
                   {'template': 'pppoe', 'extra': {'vlan_profile': 'DITOLAK'}}):
        got = []
        state['nested'] = True  # exit dari mode tidak memutus sesi
        for port in (PY, RS):
            state['commands'].clear()
            status, headers, data = request(port, 'POST', '/api/pre-register', cookie,
                                            body={**base_register, **change}, headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
            time.sleep(1)  # auto-write berjalan di latar belakang
            sent = [c for c in state['commands'] if c and c not in ('terminal length 0', 'exit', 'op', password, 'write')]
            logged = tuple(db.execute("SELECT action, category, target, detail FROM action_logs"
                                      " WHERE action = 'onu_register' ORDER BY id DESC LIMIT 1").fetchone() or ())
            db.commit()
            got.append((json.loads(data), sent, logged))
        assert got[0] == got[1], (change, got)
        del state['nested']
    # Template zte_multi (wizard Add ONU): urutan perintah, pesan, dan log sama.
    def service(**change):
        return {'enabled': True, 'service_type': 'internet', 'vlan_mode': 'tag', 'vlans': ['300'],
                'wan_mode': 'webpage', 'wan_ip_mode': 'PPPoE', 'vlan_profile': '', 'username': '',
                'password': '', 'mvlan': '', 'profile_upload': '', 'profile_download': '', **change}

    secret = '-'.join(('uji', 'rahasia'))

    def ssid(**change):
        return {'port': 'wifi_0/1', 'name': 'Rumah Uji', 'pass': secret, 'auth': 'wpa2', 'vlan': '',
                'enabled': True, 'hidden': False, **change}

    def multi(serial, services, **extra):
        return {'template': 'zte_multi', 'serial': serial, 'traffic_profile': 'DL 20M', 'extra': {
            'services': json.dumps(services), 'ssids': [], 'lan_vlans': ['', '', '', ''], 'use_veip': '',
            'enable_tr069': '', 'acs_url': '', 'acs_user': '', 'acs_pass': '', 'tr069_vlan': '',
            'tr069_vlan_mode': 'tag', 'enable_firewall': '', 'firewall_level': 'low', 'ont_style': 'default',
            'port_map': [], 'security_web_port': '212', **extra}}

    cases = [
        multi('ZTEGUJI00101', [service(wan_mode='nat', username='a@isp', password=secret, profile_upload='UP10'),
                               service(service_type='tr069', vlans=['900']),
                               service(service_type='bridge', vlans=[], vlan_mode='untag'),
                               service(service_type='iptv', mvlan='700', profile_download='DL5'),
                               service(enabled=False)],
              enable_tr069='true', acs_url='http://10.0.0.1:7547', acs_user='acs', acs_pass=secret,
              ssids=[ssid(), ssid(port='wifi_0/5', auth='open', hidden=True, vlan='300'),
                     ssid(port='wifi_0/3', enabled=False), ssid(name='')]),
        multi('HWTCUJI00102', [service(service_type='tr069', vlan_profile='acs', vlans=['900']),
                               service(wan_mode='wan', username='b@isp', password=secret, vlan_profile='net'),
                               service(wan_mode='wan', wan_ip_mode='DHCP', vlan_profile='net'),
                               service(wan_mode='wan', wan_ip_mode='STATIC', ip_address='10.1.1.2',
                                       subnet_mask='255.255.255.0', vlan_profile='net', vlan_mode='qinq')],
              enable_tr069='true', tr069_vlan_mode='untag', lan_vlans=['10', '', '30', '']),
        multi('ZTEGUJI00103', [service(service_type='bridge', profile_upload='DITOLAK')], lan_vlans=[]),
        # Untag (wizard mengirim vlan 0) dan IPTV tanpa MVLAN.
        {**multi('ZTEGUJI00104', [service(vlan_mode='untag', vlans=[], cvlan=''),
                                  service(service_type='bridge', vlan_mode='untag', vlans=[]),
                                  service(service_type='iptv', vlans=['600'], mvlan='', cvlan='')],
                 lan_vlans=[]), 'vlan': 0},
    ]
    # Template nokia: baris VLAN, peta port, dan semua mode WAN.
    def nokia(serial, **extra):
        return {'template': 'nokia', 'serial': serial, 'traffic_profile': 'DL 20M', 'extra': {
            'ssids': [], 'vlans': '[]', 'port_map': [], 'wan_mode': 'bridge', 'acs_url': '', 'acs_user': '',
            'acs_pass': '', 'tr069_vlan_mode': 'tag', 'enable_web': 'true', 'security_web_port': '212', **extra}}

    rows = [{'vlan': '100', 'label': 'ACS'}, {'vlan': 300, 'label': 'Inter net', 'cos': '1', 'gemport': '2'},
            {'vlan': '', 'label': 'kosong'}, {'vlan': '100', 'label': 'dobel'}, {'vlan': '400', 'label': ''}]
    cases += [
        nokia('ALCLUJI00201', vlans=json.dumps(rows), wan_mode='pppoe', pppoe_user='a@isp', pppoe_pass=secret,
              vlan_profile='net', acs_pass=secret, ssids=[ssid(vlan='300')],
              port_map=[{'port': 'eth_0/1', 'mode': 'tag', 'vlan': '300'},
                        {'port': 'eth_0/2', 'mode': 'Hybrid', 'vlan': 400},
                        {'port': 'wifi_0/1', 'mode': 'untag'}, {'port': 'eth_0/3', 'mode': 'trunk'},
                        {'port': 'eth_0/4', 'mode': 'skip'}]),
        nokia('ALCLUJI00202', wan_mode='pppoe', pppoe_user='a@isp', pppoe_pass=secret, internet_vlan='55',
              tr069_vlan_mode='untag', enable_web=''),
        nokia('ALCLUJI00203', vlans=rows, wan_mode='dhcp', vlan_profile='net', security_web_port=''),
        nokia('ALCLUJI00204', vlans=rows, wan_ip_mode='STATIC', ip_address='10.1.1.2',
              subnet_mask='255.255.255.0', vlan_profile='net', traffic_profile='DL5'),
    ]
    for case in cases:
        state['nested'] = True
        got = []
        for port in (PY, RS):
            state['commands'].clear()
            status, headers, data = request(port, 'POST', '/api/pre-register', cookie,
                                            body={**base_register, **case}, headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
            time.sleep(1)  # auto-write berjalan di latar belakang
            sent = [c for c in state['commands'] if c and c not in ('terminal length 0', 'exit', 'op', password, 'write')]
            logged = tuple(db.execute("SELECT action, category, target, detail FROM action_logs"
                                      " WHERE action = 'onu_register' ORDER BY id DESC LIMIT 1").fetchone() or ())
            db.commit()
            answer_ = json.loads(data)
            if port == PY and case['extra']['ssids']:
                # Bug Python: perulangan SSID menimpa variabel `port`, sehingga pesan dan
                # verifikasi memakai nama port WiFi. Rust memakai port PON yang benar.
                wrong = re.compile(r'1/2/wifi_0/\d')  # tidak muncul bila Python sudah diperbaiki
                answer_['message'] = wrong.sub('1/2/3', answer_['message'])
                sent = [wrong.sub('1/2/3', c) for c in sent]
            got.append((answer_, sent, logged))
        assert got[0] == got[1], (case['serial'], got)
        assert secret not in got[1][0]['message']
        del state['nested']
    state['commands'].clear()
    # Konfirmasi reboot dijawab, dan penolakan OLT tidak disimpan.
    db.execute(restore, (*start, onu))
    db.commit()
    state['confirm'] = True
    body_out, sent = onu_call(RS, 'action', {'action': 'reboot'})
    assert body_out['success'] and sent[-1] == 'yes', (body_out, sent)
    state.pop('confirm')
    body_out, _ = onu_call(RS, 'update-field', {'field': 'name', 'value': 'DITOLAK'})
    row = tuple(db.execute(f'SELECT {columns_} FROM onus WHERE id = ?', (onu,)).fetchone())
    db.commit()
    assert not body_out['success'] and row == start, (body_out, row)
    db.execute(restore, (*before, onu))
    db.execute('UPDATE onus SET serial_number = ?, card = ? WHERE id = ?', (serial, card, onu))
    db.commit()
    time.sleep(1)
    state['commands'].clear()
    # Sinkronisasi penuh Python setelah hapus mengubah tabel; kembalikan sesudahnya.
    kept = {name: [tuple(r) for r in db.execute(f'SELECT * FROM {name}')]
            for name in [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'olt%'")] + ['onus']}
    # Hapus ONU: perintah, baris tertaut, dan log sama.
    saved_row = dict(db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone()) if hasattr(
        db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone(), 'keys') else None
    names_ = [r[1] for r in db.execute('PRAGMA table_info(onus)')]
    whole = tuple(db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone())
    counters = 'total_onu, online_onu, los_onu, dyinggasp_onu, offline_onu, other_onu'
    old_counts = tuple(db.execute(f'SELECT {counters} FROM olts WHERE id = ?', (olt,)).fetchone())
    db.commit()
    got = []
    for port in (PY, RS):
        db.execute('INSERT OR IGNORE INTO onu_link_states (onu_id) VALUES (?)', (onu,))
        db.commit()
        body_out, sent = onu_call(port, 'action', {'action': 'delete'})
        left = (db.execute('SELECT count(*) FROM onus WHERE id = ?', (onu,)).fetchone()[0],
                db.execute('SELECT count(*) FROM onu_link_states WHERE onu_id = ?', (onu,)).fetchone()[0])
        # Log simpan-otomatis latar belakang bisa menyusul, jadi ambil log hapusnya.
        logged = tuple(db.execute("SELECT action, category, target, detail FROM action_logs"
                                  " WHERE action = 'onu_delete' ORDER BY id DESC LIMIT 1").fetchone())
        db.commit()
        time.sleep(4.5)  # sinkronisasi dan auto-write latar belakang
        sent = [c for c in sent if not c.startswith('show ') and c != 'enable']
        got.append((body_out, sent, left, logged))
        db.execute(f"INSERT OR REPLACE INTO onus ({', '.join(names_)}) VALUES ({', '.join('?' * len(names_))})", whole)
        db.commit()
    db.execute(f'UPDATE olts SET {", ".join(c + " = ?" for c in counters.split(", "))} WHERE id = ?', (*old_counts, olt))
    db.commit()
    assert got[0][0] == got[1][0] and got[0][2:] == got[1][2:] and got[0][2] == (0, 0), got
    # Python juga menyinkronkan setelah hapus; bandingkan perintah hapusnya saja.
    wanted = [c for c in got[1][1] if c.startswith(('interface ', 'no onu ', 'configure'))]
    assert wanted == got[1][1] and all(c in got[0][1] for c in wanted), got
    state['commands'].clear()
    time.sleep(3)
    for name, rows in kept.items():
        db.execute(f'DELETE FROM {name}')
        if rows:
            db.executemany(f'INSERT INTO {name} VALUES ({", ".join("?" * len(rows[0]))})', rows)
    db.commit()
    state['commands'].clear()
    # Pencarian dan pembersihan log harian.
    folder = Path(env['NMS_DATA_DIR']) / 'syslog'
    folder.mkdir(exist_ok=True)

    def day_file(day, rows):
        log = sqlite3.connect(folder / f'logs-{day}.db')
        log.execute('CREATE TABLE log (id INTEGER PRIMARY KEY, ts INTEGER, src TEXT, host TEXT,'
                    ' severity INTEGER, topics TEXT, msg TEXT)')
        log.execute("CREATE VIRTUAL TABLE log_fts USING fts5(msg, content='log', content_rowid='id')")
        for number, (ts, src, severity, msg) in enumerate(rows, 1):
            log.execute('INSERT INTO log VALUES (?, ?, ?, ?, ?, ?, ?)',
                        (number, ts, src, 'router-x', severity, 'ppp,info', msg))
            log.execute('INSERT INTO log_fts (rowid, msg) VALUES (?, ?)', (number, msg))
        log.commit()
        log.close()

    day_file('2026-03-01', [(1772323200, '10.0.0.1', 6, 'pppoe budi masuk'), (1772326800, '10.0.0.2', 3, 'link ether1 putus')])
    day_file('2026-03-02', [(1772409600, '10.0.0.1', 6, 'pppoe budi keluar'), (1772413200, '10.0.0.1', 4, 'login gagal admin')])
    for query in ('', '?limit=3', '?limit=3&cursor=2026-03-01:2', '?q=budi', '?q=pppoe+kel', '?src=10.0.0.2',
                  '?severity=4', '?severity=9&limit=0', '?from=1772326800&to=1772409600', '?q=%22budi', '?to=1772323300'):
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', f'/api/syslog/search{query}', cookie)
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, query, data[:300])
            got.append(json.loads(data))
        assert got[0] == got[1], (query, got)
        assert got[0]['rows'], (query, got[0])
    got = []
    for port in (PY, RS):
        if port == RS:
            day_file('2026-03-01', [(1772323200, '10.0.0.1', 6, 'x')])
            day_file('2026-03-02', [(1772409600, '10.0.0.1', 6, 'y')])
        status, headers, data = request(port, 'POST', '/api/syslog/clear', cookie, body={'keep_days': 0},
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        got.append((json.loads(data), list(folder.glob('logs-*')), note()))
    assert got[0] == got[1] and got[0][0]['removed'] == 2, got
    folder.rmdir()
    state['commands'].clear()
    # Pindai ONU belum terdaftar: daftar, ID kosong, dan tipe yang cocok sama.
    state['uncfg_on'] = True
    scans = []
    for port in (PY, RS):
        status, headers, data = request(port, 'POST', '/api/scan-unconfigured', cookie, body={'olt_id': olt},
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, status, data[:300])
        scans.append(json.loads(data))
    assert scans[0] == scans[1] and len(scans[0]['onus']) == 5, scans
    del state['uncfg_on']
    state['commands'].clear()
    # Detail ONU live: hasil baca, simpan ke database, dan sandi yang disamarkan sama.
    state['detail_on'] = True
    fields = 'rx_power, onu_rx_power, tx_power, onu_type, actual_type, wifi_config'
    kept_onu = tuple(db.execute(f'SELECT {fields} FROM onus WHERE id = ?', (onu,)).fetchone())
    stored = json.dumps({'ssids': [{'ssid_num': 1, 'ssid_password': 'lama'}, {'ssid_num': 8, 'ssid_name': 'baru'}]})
    got = []
    for port in (PY, RS):
        db.execute("UPDATE onus SET onu_type = '', actual_type = '', wifi_config = ? WHERE id = ?", (stored, onu))
        db.commit()
        status, headers, data = request(port, 'GET', f'/api/onu/{onu}/live-detail', cookie)
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, status, data[:300])
        body_out = json.loads(data)
        body_out['wan_services_json'] = json.loads(body_out['wan_services_json'])
        row = dict(zip(fields.split(', '), db.execute(f'SELECT {fields} FROM onus WHERE id = ?', (onu,)).fetchone()))
        row['wifi_config'] = json.loads(row['wifi_config'] or '{}')
        db.commit()
        got.append((body_out, row))
    py_detail, rs_detail = got[0][0]['live_detail'], got[1][0]['live_detail']
    differ = {k: (py_detail.get(k), rs_detail.get(k)) for k in set(py_detail) | set(rs_detail)
              if py_detail.get(k) != rs_detail.get(k)}
    assert not differ, differ
    assert got[0] == got[1], got
    assert py_detail['wan_services']['service1']['ip'] == '172.16.8.2' and py_detail['tr069_entries'], py_detail
    db.execute(f'UPDATE onus SET {", ".join(c + " = ?" for c in fields.split(", "))} WHERE id = ?', (*kept_onu, onu))
    db.commit()
    # Refresh status, resync config, dan aksi resync: jawaban dan isi baris sama.
    onu_cols = [r[1] for r in db.execute('PRAGMA table_info(onus)')]
    watched = [c for c in onu_cols if c not in ('id', 'updated_at', 'last_seen', 'last_online', 'last_offline')]
    whole = tuple(db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone())
    for path, body_in, card in (('refresh-status', None, None), ('resync-config', None, None),
                                ('action', {'action': 'resync'}, None), ('refresh-status', None, 'epon'),
                                ('resync-config', None, 'epon')):
        if card:
            state['epon_on'] = True
        got = []
        for port in (PY, RS):
            db.execute("UPDATE onus SET name = '', description = '', status = 'los', distance = 0, rx_power = NULL,"
                       " onu_rx_power = NULL, tx_power = NULL, wifi_config = ?, card = ? WHERE id = ?",
                       (stored, card or 'GTGO', onu))
            db.commit()
            status, headers, data = request(port, 'POST', f'/api/onu/{onu}/{path}', cookie, body=body_in,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (path, card, port, status, data[:300])
            row = dict(zip(onu_cols, db.execute('SELECT * FROM onus WHERE id = ?', (onu,)).fetchone()))
            row = {c: row[c] for c in watched}
            row['wifi_config'] = json.loads(row['wifi_config'] or '{}')
            db.commit()
            got.append((json.loads(data), row))
        assert got[0][0] == got[1][0], (path, card, got[0][0], got[1][0])
        diff = {c: (got[0][1][c], got[1][1][c]) for c in watched if got[0][1][c] != got[1][1][c]}
        assert not diff, (path, card, diff)
        state.pop('epon_on', None)
    db.execute(f"INSERT OR REPLACE INTO onus ({', '.join(onu_cols)}) VALUES ({', '.join('?' * len(onu_cols))})", whole)
    db.commit()
    del state['detail_on']
    state['commands'].clear()
    # Tipe ONU, SLA, dan kipas.
    def typed(method, path, body):
        got = []
        for port in (PY, RS):
            state['commands'].clear()
            state['fan_p'], state['fan_t'] = ['20', '30', '40', '50'], ['20', '30', '40', '50']
            status, headers, data = request(port, method, f'/api/olt/{olt}/{path()}', cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path(), data[:300])
            rows = ([tuple(r) for r in db.execute(
                        'SELECT type_name, pon_type, description, max_tcont, max_gem, max_switch, max_flow,'
                        " max_ip_host, max_veip, interfaces FROM onu_types WHERE type_name = 'UJI-T'")],
                    [tuple(r) for r in db.execute(
                        'SELECT profile_type, name, sir, pir, assured_bandwidth, max_bandwidth'
                        " FROM speed_profiles WHERE name = 'uji-sla'")])
            db.commit()
            answer_ = json.loads(data)
            answer_.pop('log', None)
            skip = ('terminal length 0', 'exit', 'op', password)
            got.append((answer_, rows, [c for c in state['commands'] if c and c not in skip]))
            if port == PY:
                for statement in undo_types:
                    db.execute(statement)
                db.commit()
        assert got[0] == got[1], (path(), got)
        assert got[0][0]['success'], (path(), got[0])

    def only(table, column, value):
        number = db.execute(f'SELECT id FROM {table} WHERE {column} = ?', (value,)).fetchone()[0]
        db.commit()
        return number

    undo_types = ["DELETE FROM onu_types WHERE type_name = 'UJI-T'"]
    typed('POST', lambda: 'onu-type/add', {'type_name': 'UJI-T', 'description': 'uji', 'max_tcont': '4',
                                           'interfaces': 'eth_0/1,wifi_0/1'})
    number = only('onu_types', 'type_name', 'UJI-T')
    undo_types = [f"INSERT INTO onu_types (id, olt_id, type_name, pon_type) VALUES ({number}, {olt}, 'UJI-T', 'gpon')"]
    typed('POST', lambda: f'onu-type/{number}/delete', {})
    db.execute("DELETE FROM onu_types WHERE type_name = 'UJI-T'")
    db.commit()
    undo_types = ["DELETE FROM speed_profiles WHERE name = 'uji-sla'"]
    typed('POST', lambda: 'sla/add', {'name': 'uji-sla', 'up_cir': '10', 'up_pir': '1000',
                                      'down_cir': '20', 'down_pir': 2000})
    number = only('speed_profiles', 'name', 'uji-sla')
    undo_types = [f"INSERT INTO speed_profiles (id, olt_id, profile_type, name) VALUES ({number}, {olt}, 'sla', 'uji-sla')"]
    typed('POST', lambda: f'sla/{number}/delete', {})
    db.execute("DELETE FROM speed_profiles WHERE name = 'uji-sla'")
    model = db.execute('SELECT model FROM olts WHERE id = ?', (olt,)).fetchone()[0]
    db.execute("UPDATE olts SET model = 'C320' WHERE id = ?", (olt,))
    db.commit()
    undo_types = []
    typed('PUT', lambda: 'fan-config', {'percents': [30, 40, 50, 60], 'temps': [25, 33, 39, 45]})
    db.execute('UPDATE olts SET model = ? WHERE id = ?', (model, olt))
    # Tipe yang dipakai: OLT menolak, baris tetap ada.
    used = db.execute("INSERT INTO onu_types (olt_id, type_name, pon_type) VALUES (?, 'DIPAKAI', 'gpon')", (olt,)).lastrowid
    db.commit()
    body_out, _ = port_call(RS, f'onu-type/{used}/delete', {})
    left = db.execute('SELECT count(*) FROM onu_types WHERE id = ?', (used,)).fetchone()[0]
    assert not body_out['success'] and left == 1, (body_out, left)
    db.execute('DELETE FROM onu_types WHERE id = ?', (used,))
    db.commit()
    state.pop('fan_p')
    state.pop('fan_t')
    state['commands'].clear()
    # OLT menolak: Rust melaporkan gagal dan database tidak berubah (Python melaporkan sukses).
    for statement in reset:
        db.execute(statement)
    db.commit()
    body_out, _ = port_call(RS, f'uplink/{uplink}/configure', {'speed': '7'})
    speed = db.execute('SELECT speed FROM olt_uplinks WHERE id = ?', (uplink,)).fetchone()[0]
    db.commit()
    assert not body_out['success'] and speed == '', (body_out, speed)
    db.execute('DELETE FROM olt_pon_ports WHERE id = ?', (pon,))
    db.execute('DELETE FROM olt_uplinks WHERE id = ?', (uplink,))
    db.commit()
    state['commands'].clear()
    # Nilai tidak lengkap: diserahkan ke Python (pelengkap SNMP).
    setup(base)
    state['down'] = False
    status, headers, data = request(RS, 'POST', f'/api/onu/{onu}/get-status', cookie, headers={'X-Requested-With': 'x'})
    assert status == 200 and headers.get('x-nms-engine') != 'rust', (status, data[:200])
    state['down'] = True
    db.execute('UPDATE onus SET rx_power = ?, onu_rx_power = ?, tx_power = ? WHERE id = ?', (*old_power, onu))
    db.commit()
    # Bug Python: '#' di sandi WiFi dikira prompt sehingga konfigurasi terpotong. Rust utuh.
    setup(base)
    state['mng'], state['key'] = True, 'abc#def'
    status, headers, data = request(RS, 'GET', f'/api/onu/{onu}/running-config', cookie)
    assert headers.get('x-nms-engine') == 'rust' and 'key abc#def\n' in json.loads(data)['config'], data
    assert 'pppoe 1 nat' in json.loads(data)['config'], data
    # Sandi salah: Rust menyerah dan Python yang menjawab.
    setup(('127.0.0.1', olt_server.server_address[1], 'uji', 'salah', 1, 0, 'zte'))
    status, headers, data = request(RS, 'GET', f'/api/onu/{onu}/running-config', cookie)
    assert json.loads(data) == {'success': True, 'config': 'No config available'}, data
    assert headers.get('x-nms-engine') != 'rust'
    assert all(c.startswith(('show ', 'terminal length', 'exit')) for c in state['commands']), state['commands']
    setup(base)
    state['card_on'] = True
    hardware = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in ('olt_cards', 'fans')}
    secret_columns = ('snmp_community', 'snmp_community_write', 'cli_username', 'cli_password')
    old_secrets = tuple(db.execute(f'SELECT {", ".join(secret_columns)} FROM olts WHERE id = ?', (olt,)).fetchone())
    system = {'snmp_community_ro': 'baca', 'snmp_community_rw': 'tulis', 'admin_username': 'operator',
              'admin_password': '-'.join(('uji', 'baru'))}

    def mutate(path, body):
        got = []
        for port in (PY, RS):
            db.execute(f'UPDATE olts SET {", ".join(c + " = ?" for c in secret_columns)} WHERE id = ?',
                       (*old_secrets, olt))
            db.commit()
            state['commands'].clear()
            status, headers, data = request(port, 'POST', path, cookie, body=body, headers={'X-Requested-With': 'x'})
            assert status == 200, (port, path, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', (path, data[:300])
            stored = tuple(db.execute(f'SELECT {", ".join(secret_columns)} FROM olts WHERE id = ?', (olt,)).fetchone())
            rows = [sorted(tuple(r)[1:] for r in db.execute(f'SELECT * FROM {t} WHERE olt_id = ?', (olt,)))
                    for t in ('olt_cards', 'fans')]
            sent = [c for c in state['commands'] if not c.startswith(('terminal', 'exit'))]
            got.append((json.loads(data), [bool(a != b) for a, b in zip(stored, old_secrets)], rows, sent))
            db.commit()
        return got

    py, rs = mutate(f'/api/olt/{olt}/discover-slots', {})
    assert py == rs and py[0]['success'] and len(py[0]['cards']) == 3, (py, rs)
    py, rs = mutate(f'/api/olt/{olt}/system-config', system)
    assert py[0]['success'] and rs[0]['success'], (py, rs)
    assert py[1:] == rs[1:] and rs[1] == [True, True, True, True], (py, rs)
    assert system['admin_password'] not in rs[0]['log'], rs[0]
    # Rust menganggap '%Error' sebagai gagal dan tidak mengubah kredensial tersimpan.
    state['commands'].clear()
    status, headers, data = request(RS, 'POST', f'/api/olt/{olt}/system-config', cookie,
                                    body={**system, 'admin_username': 'tolak'}, headers={'X-Requested-With': 'x'})
    assert status == 200 and not json.loads(data)['success'], data
    del state['card_on']
    state['commands'].clear()
    db.execute(f'UPDATE olts SET {", ".join(c + " = ?" for c in secret_columns)} WHERE id = ?', (*old_secrets, olt))
    for table, saved_rows in hardware.items():
        db.execute(f'DELETE FROM {table}')
        for row in saved_rows:
            db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    print('OK sama kartu OLT dan konfigurasi sistem')
    setup(base)
    state['traffic_on'] = True
    profiles = [tuple(r) for r in db.execute('SELECT * FROM speed_profiles')]
    # Bacaan pertama Rust memakai baris rate. Python sudah punya bacaan lama dari
    # sync detail, jadi keduanya dibandingkan pada bacaan berikutnya (byte tetap).
    first = json.loads(request(RS, 'GET', f'/api/onu/{onu}/traffic', cookie)[2])['traffic']
    assert first == {'downstream_kbps': '3.0 Mbps', 'upstream_kbps': '9.6 Kbps'}, first
    request(PY, 'GET', f'/api/onu/{onu}/traffic', cookie)
    time.sleep(1)
    for path in (f'/api/onu/{onu}/traffic', f'/api/olt/{olt}/speed-profiles-full'):
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path, cookie)
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path, data[:300])
            body = json.loads(data)
            for item in body.get('speed_profiles', []):
                item.pop('id')
            got.append(body)
        assert got[0] == got[1], (path, got)
    assert got[0]['speed_profiles'] and any(p['name'] == 'SLA-A' for p in got[0]['speed_profiles']), got[0]
    del state['traffic_on']
    state['commands'].clear()
    db.execute('DELETE FROM speed_profiles')
    for row in profiles:
        db.execute(f'INSERT INTO speed_profiles VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    # Sync sesudah hapus bisa mengubah ONU lain, jadi seluruh tabel dipulihkan.
    keep = [tuple(r) for r in db.execute('SELECT * FROM onus')]
    mark = db.execute('SELECT COALESCE(max(id), 0) FROM action_logs').fetchone()[0]
    status, headers, data = request(RS, 'POST', f'/api/onu/{onu}/delete', cookie, headers={'X-Requested-With': 'x'})
    assert status == 200 and headers.get('x-nms-engine') == 'rust' and json.loads(data)['success'], data[:300]
    assert not db.execute('SELECT 1 FROM onus WHERE id = ?', (onu,)).fetchone()
    assert db.execute("SELECT 1 FROM action_logs WHERE id > ? AND action = 'onu_delete'", (mark,)).fetchone()
    for _ in range(100):
        time.sleep(0.2)
        row = db.execute('SELECT status FROM olt_sync_status WHERE olt_id = ?', (olt,)).fetchone()
        db.commit()
        if row and row[0] != 'running':
            break
    time.sleep(2)
    db.execute('DELETE FROM onus')
    for row in keep:
        db.execute(f'INSERT INTO onus VALUES ({", ".join("?" * len(row))})', row)
    db.commit()
    state['commands'].clear()
    print('OK trafik ONU, profil SLA, dan hapus ONU')
    uplink_tests(db, cookie, state, olt)
    copy_config_tests(db, cookie, state, olt)
    migrate_tests(db, cookie, state, olt, onu)
    replace_tests(db, onu, cookie, state)
    wan_tests(db, onu, cookie, state)
    section_tests(db, onu, cookie, state)
    olt_server.shutdown()
    olt_server.server_close()
    db.execute(f'UPDATE olts SET {", ".join(c + " = ?" for c in columns)} WHERE id = ?', (*old_olt, olt))
    db.execute('UPDATE onus SET frame = ?, slot = ?, port = ?, onu_id = ?, card = ? WHERE id = ?', (*old_onu, onu))
    db.commit()
    print('OK sama running-config lewat Telnet')


def db_backup_tests(db, env):
    """Unduh backup database: isi, header, dan log sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    folder = Path(env['NMS_DATA_DIR']) / 'instance' / 'backups'
    folder.mkdir(parents=True, exist_ok=True)
    name = 'nms_db_backup_20261229_010101.db'
    target = folder / name
    target.write_bytes(bytes(range(256)) * 4)
    got = []
    for port in (PY, RS):
        status, headers, data = request(port, 'GET', f'/api/system/backups/{name}', cookie)
        assert status == 200, (port, data[:200])
        assert port == PY or headers.get('x-nms-engine') == 'rust'
        log = db.execute('SELECT action, category, target, detail, username FROM action_logs ORDER BY id DESC LIMIT 1').fetchone()
        got.append((data, headers['content-type'], headers['content-disposition'], tuple(log)))
        db.commit()
    assert got[0] == got[1], [g[1:] for g in got]
    target.unlink()
    print('OK sama unduh backup database')


def olt_delete_tests(db, env):
    """Pindah ONU dan hapus OLT: jawaban serta isi database sesudahnya sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
              if r[0] != 'action_logs' and not r[0].startswith('sqlite_')]

    def snapshot():
        return {t: sorted(map(repr, map(tuple, db.execute(f'SELECT * FROM "{t}"')))) for t in tables}

    def restore(saved):
        for t, rows in saved.items():
            db.execute(f'DELETE FROM "{t}"')
            for row in rows:
                db.execute(f'INSERT INTO "{t}" VALUES ({", ".join("?" * len(row))})', row)
        db.commit()

    def dump():
        return {t: [tuple(r) for r in db.execute(f'SELECT * FROM "{t}"')] for t in tables}

    olt, onu = db.execute('SELECT olt_id, id FROM onus ORDER BY id LIMIT 1').fetchone()
    db.execute('UPDATE ftth_odp_port SET onu_id = ?, status = ? WHERE id = (SELECT MIN(id) FROM ftth_odp_port)',
               (onu, 'used'))
    db.commit()
    before = dump()
    total = 0

    def both(method, path, body=None):
        nonlocal total
        got = []
        for port in (PY, RS):
            restore(before)
            status, headers, data = request(port, method, path, cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (path, status, data)
            log = db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone()
            got.append((status, json.loads(data), tuple(log), snapshot()))
            db.commit()
        assert got[0][:3] == got[1][:3], (path, body, got[0][:3], got[1][:3])
        for t in tables:
            assert got[0][3][t] == got[1][3][t], (path, t, set(got[0][3][t]) ^ set(got[1][3][t]))
        total += 1

    for body in ({}, {'card': 7, 'pon': 3}, {'onu_id_mode': 'manual', 'onu_id_value': 128},
                 {'card': 2, 'onu_id_mode': 'manual'}):
        both('POST', f'/api/onu/{onu}/move', body)
    # Ubah OLT: kolom sama, sandi/community tersimpan terenkripsi, *** tidak mengganti.
    secret = '-'.join(('uji', 'olt', 'baru'))
    edit = {'name': 'OLT ubah', 'ip_address': '10.9.9.9', 'snmp_port': 1161, 'telnet_enabled': False,
            'monitoring_enabled': True, 'polling_interval': 600, 'cli_username': 'op', 'asing': 'x',
            'cli_password': secret, 'snmp_community': '***abc', 'snmp_community_write': ''}
    columns = ('name, ip_address, snmp_port, telnet_enabled, monitoring_enabled, polling_interval, cli_username,'
               ' snmp_community, snmp_community_write')
    seen = []
    for port in (PY, RS):
        db.execute("UPDATE olts SET name = 'lama', cli_password = '' WHERE id = ?", (olt,))
        db.commit()
        status, headers, data = request(port, 'PUT', f'/api/olt/{olt}', cookie, body=edit,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200, (port, data[:300])
        assert port == PY or headers.get('x-nms-engine') == 'rust', data[:300]
        row = tuple(db.execute(f'SELECT {columns} FROM olts WHERE id = ?', (olt,)).fetchone())
        stored = db.execute('SELECT cli_password FROM olts WHERE id = ?', (olt,)).fetchone()[0]
        assert stored and secret not in stored, stored[:20]
        note = tuple(db.execute('SELECT action, category, target, detail FROM action_logs ORDER BY id DESC LIMIT 1').fetchone())
        db.commit()
        seen.append((json.loads(data), row, note))
        total += 1
    assert seen[0] == seen[1], seen
    status, headers, _ = request(RS, 'PUT', f'/api/olt/{olt}', cookie, body={'snmp_port': 'abc'},
                                 headers={'X-Requested-With': 'x'})
    assert headers.get('x-nms-engine') != 'rust', status
    both('DELETE', f'/api/olt/{olt}')
    restore(before)
    print(f'OK sama pindah ONU dan hapus OLT ({total} permintaan)')


def whatsapp_tests(db, env):
    """WhatsApp Native ke gateway tiruan di port 3000: permintaan dan jawaban sama."""
    import threading
    state = {'calls': [], 'status': 200}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, body):
            data = json.dumps(body).encode()
            self.send_response(state['status'])
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            state['calls'].append(('GET', self.path, None))
            self.reply({'qr': 'abc', 'connected': False, 'b': 1, 'a': [1.5, None]})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['content-length'])))
            state['calls'].append(('POST', self.path, body))
            self.reply({'error': 'x' * 300})

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 3000), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    saved = db.execute("SELECT * FROM bot_config WHERE bot_type = 'whatsapp_native'").fetchall()
    total = 0

    def both(method, action):
        nonlocal total
        got = []
        for port in (PY, RS):
            state['calls'].clear()
            status, headers, data = request(port, method, f'/api/bot-config/whatsapp-native/{action}', cookie,
                                            headers={'X-Requested-With': 'x'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (action, data)
            got.append((status, json.loads(data), list(state['calls'])))
        assert got[0] == got[1], (action, got)
        total += 1

    def config(enabled, phone):
        db.execute("DELETE FROM bot_config WHERE bot_type = 'whatsapp_native'")
        db.execute("INSERT INTO bot_config (bot_type, enabled, phone_number) VALUES ('whatsapp_native', ?, ?)",
                   (enabled, phone))
        db.commit()

    for enabled, phone in ((0, '62811'), (1, ''), (1, '62811')):
        config(enabled, phone)
        both('POST', 'test')
    both('GET', 'status')
    both('GET', 'qr')
    for code in (200, 202, 500):
        state['status'] = code
        for action in ('test', 'logout', 'reconnect'):
            if (action, code) != ('test', 500):
                both('POST', action)
                continue
            # Bug Python: `_urllib.error` tidak ada, jadi penolakan gateway berakhir 500.
            # Rust mengembalikan pesan yang memang dimaksudkan.
            state['calls'].clear()
            status, headers, data = request(RS, 'POST', '/api/bot-config/whatsapp-native/test', cookie,
                                            headers={'X-Requested-With': 'x'})
            body = json.loads(data)
            assert status == 200 and headers.get('x-nms-engine') == 'rust', data
            assert body['message'].startswith('Gateway error: 500 — {') and not body['success'], body
            assert len(state['calls']) == 1, state['calls']
    web.shutdown()
    web.server_close()
    db.execute("DELETE FROM bot_config WHERE bot_type = 'whatsapp_native'")
    for row in saved:
        db.execute(f"INSERT INTO bot_config VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama WhatsApp Native ({total} permintaan)')


def chassis_tests(db, env):
    """Rak OLT: kartu, port PON, uplink, dan kipas dari database."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    tables = ('olt_cards', 'olt_pon_ports', 'olt_uplinks', 'fans')
    saved = {t: db.execute(f'SELECT * FROM {t}').fetchall() for t in tables}
    onus = db.execute('SELECT id, slot, port, status, rx_power FROM onus WHERE olt_id = ?', (olt,)).fetchall()
    for table in tables:
        db.execute(f'DELETE FROM {table}')
    for slot, card, total in ((1, 'GTGH', 8), (2, 'etgo', None), (3, 'SMXA', 0), (5, 'PRWH', 0), (6, 'XYZ', 2)):
        db.execute('INSERT INTO olt_cards (olt_id, slot, card_type, status, total_ports, cpu_usage)'
                   " VALUES (?, ?, ?, 'INSERVICE', ?, ?)", (olt, slot, card, total, 5 if slot == 1 else None))
    for number, name in ((2, 'gpon-olt_1/1/2'), (12, 'gpon-olt_1/1/12'), (3, 'aneh')):
        db.execute('INSERT INTO olt_pon_ports (olt_id, port_number, port_name, onu_count, onu_online, name)'
                   " VALUES (?, ?, ?, 4, 3, 'uji')", (olt, number, name))
    for name, admin in (('xgei_1/3/2', 'up'), ('gei_1/3/1', 'down'), ('gei_1/x/1', 'up')):
        db.execute('INSERT INTO olt_uplinks (olt_id, port_number, port_name, admin_status, oper_status,'
                   " input_bytes, sfp_vendor) VALUES (?, 1, ?, ?, 'UP', 0, '')", (olt, name, admin))
    for i, state in enumerate(('Online', 'fault')):
        db.execute('INSERT INTO fans (olt_id, fan_number, status, rpm) VALUES (?, ?, ?, 3000)', (olt, i + 1, state))
    for i, row in enumerate(onus[:6]):
        db.execute('UPDATE onus SET slot = 1, port = ?, status = ?, rx_power = ? WHERE id = ?',
                   (1 + i // 3, ('online', 'los', 'dyinggasp')[i % 3], -20.15 - i, row[0]))
    db.commit()
    got = []
    for port in (PY, RS):
        status, headers, data = request(port, 'GET', f'/api/olt/{olt}/chassis', cookie)
        assert status == 200, (port, status, data[:300])
        assert port == PY or headers.get('x-nms-engine') == 'rust'
        got.append(json.loads(data))
    assert got[0] == got[1], next(((a, b) for a, b in zip(got[0]['chassis'], got[1]['chassis']) if a != b), got)
    # Diagram rak: uptime dibaca lewat SNMP dari agen tiruan.
    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(('127.0.0.1', 0))

    def serve():
        def item(data):
            size, start = data[1], 2
            if size & 0x80:
                start = 2 + (size & 0x7f)
                size = int.from_bytes(data[2:start], 'big')
            return data[:start + size], data[start:start + size], data[start + size:]

        def tlv(tag, body):
            return bytes([tag, len(body)]) + body

        while True:
            try:
                packet, peer = agent.recvfrom(1500)
            except OSError:
                return
            message = item(packet)[1]
            version, _, rest = item(message)
            community, _, rest = item(rest)
            request_id = item(item(rest)[1])[0]
            bind = tlv(0x30, tlv(0x06, bytes([0x2b, 6, 1, 2, 1, 1, 3, 0])) + tlv(0x43, (12345678).to_bytes(4, 'big')))
            pdu = tlv(0xa2, request_id + tlv(2, b'\0') + tlv(2, b'\0') + tlv(0x30, bind))
            agent.sendto(tlv(0x30, version + community + pdu), peer)

    threading.Thread(target=serve, daemon=True).start()
    old = tuple(db.execute('SELECT ip_address, snmp_port FROM olts WHERE id = ?', (olt,)).fetchone())
    db.execute("UPDATE olts SET ip_address = '127.0.0.1', snmp_port = ? WHERE id = ?", (agent.getsockname()[1], olt))
    db.execute("UPDATE olt_pon_ports SET sfp_tx_power = '-3.5', sfp_voltage = '3.3', sfp_wavelength = 'N/A', sfp_vendor = 'X'")
    db.execute("UPDATE olt_uplinks SET sfp_temperature = '41', description = '' WHERE port_name = 'xgei_1/3/2'")
    db.commit()
    racks = []
    for port in (PY, RS):
        status, headers, data = request(port, 'GET', f'/api/olt/{olt}/rack', cookie)
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, status, data[:300])
        racks.append(json.loads(data))
    assert racks[0] == racks[1], next(((a, b) for a, b in zip(racks[0]['slots'], racks[1]['slots']) if a != b), racks)
    assert racks[0]['uptime'] == '1 days 10 hours 17 minutes' and racks[0]['slots'], racks[0]
    agent.close()
    db.execute('UPDATE olts SET ip_address = ?, snmp_port = ? WHERE id = ?', (*old, olt))
    for table in tables:
        db.execute(f'DELETE FROM {table}')
        for row in saved[table]:
            db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", tuple(row))
    for row in onus:
        db.execute('UPDATE onus SET slot = ?, port = ?, status = ?, rx_power = ? WHERE id = ?',
                   tuple(row)[1:] + (row[0],))
    db.commit()
    print(f'OK sama rak OLT ({len(got[0]["chassis"])} slot)')


def signal_tests(db, env):
    """refresh-signal: walk SNMP ke agen tiruan (community dan port dari OLT); hasil harus sama."""
    def item(data):
        size, start = data[1], 2
        if size & 0x80:
            start = 2 + (size & 0x7f)
            size = int.from_bytes(data[2:start], 'big')
        return data[:start + size], data[start:start + size], data[start + size:]

    def tlv(tag, body):
        size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, 'big')
        return bytes([tag]) + size + body

    def oid(text):
        parts = [int(p) for p in text.split('.')]
        out = bytearray([parts[0] * 40 + parts[1]])
        for part in parts[2:]:
            chunk = [part & 0x7f]
            while part > 0x7f:
                part >>= 7
                chunk.append(part & 0x7f | 0x80)
            out += bytes(reversed(chunk))
        return bytes(out)

    def number(value):
        return tlv(0x02, value.to_bytes(4, 'big', signed=True))

    base = '1.3.6.1.4.1.3902.1012.3.'
    # (oper, dereg, rx, tx, olt_rx): online, dyinggasp tanpa sinyal, LOS, dan online.
    onus = [(4, 9, 6000, 16000, 5137), (5, 9, 0, 0, 65535), (2, 3, 0, 0, 0), (5, 0, 7001, 15999, 4999)]
    table = {}
    for index, values in enumerate(onus, 1):
        key = f'268501248.{index}'
        table[f'{base}28.1.1.5.{key}'] = tlv(0x04, b'ZTEG' + bytes([0xC0, 0, 0, index]))
        for column, value in zip((6, 7, 10, 11, 18), values):
            tail = '.1' if column >= 10 else ''
            table[f'{base}50.12.1.1.{column}.{key}{tail}'] = number(value)
    ordered = sorted((tuple(map(int, k.split('.'))), k, v) for k, v in table.items())
    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(('127.0.0.1', 0))
    community_ = '-'.join(('uji', 'baca'))

    def serve():
        while True:
            try:
                packet, peer = agent.recvfrom(1500)
            except OSError:
                return
            version, _, rest = item(item(packet)[1])
            community, sent_community, rest = item(rest)
            if sent_community != community_.encode():
                continue
            request_id, _, rest = item(item(rest)[1])
            rest = item(item(rest)[2])[2]
            asked = item(item(item(rest)[1])[1])[1]
            values = [asked[0] // 40, asked[0] % 40]
            part = 0
            for byte in asked[1:]:
                part = part << 7 | byte & 0x7f
                if not byte & 0x80:
                    values.append(part)
                    part = 0
            found = next((e for e in ordered if e[0] > tuple(values)), None)
            # SNMP v1: akhir MIB dijawab noSuchName (2).
            name, value = (oid(found[1]), found[2]) if found else (asked, tlv(0x05, b''))
            error = tlv(2, b'\0' if found else b'\2')
            pdu = tlv(0xa2, request_id + error + tlv(2, b'\0') + tlv(0x30, tlv(0x30, tlv(0x06, name) + value)))
            agent.sendto(tlv(0x30, version + community + pdu), peer)

    threading.Thread(target=serve, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt, *old = db.execute('SELECT id, ip_address, snmp_community, snmp_port FROM olts'
                           ' ORDER BY id LIMIT 1').fetchone()
    db.execute("UPDATE olts SET ip_address = '127.0.0.1', snmp_community = ?, snmp_port = ? WHERE id = ?",
               (community_, agent.getsockname()[1], olt))
    ids = [r[0] for r in db.execute('SELECT id FROM onus WHERE olt_id = ? ORDER BY id LIMIT 4', (olt,))]
    assert ids, 'tidak ada ONU uji'
    columns = 'status, oper_state, rx_power, onu_rx_power, tx_power, last_dereg_reason, serial_number'
    original = [(*db.execute(f'SELECT {columns} FROM onus WHERE id = ?', (i,)).fetchone(), i) for i in ids]
    history = db.execute('SELECT COALESCE(MAX(id), 0) FROM onu_status_history').fetchone()[0]
    restore = 'UPDATE onus SET ' + ', '.join(c + ' = ?' for c in columns.split(', ')) + ' WHERE id = ?'
    got = []
    for port in (PY, RS):
        for index, row in enumerate(original, 1):
            db.execute(restore, (*row[:-1], row[-1]))
            db.execute("UPDATE onus SET serial_number = ?, status = 'online', rx_power = -20 WHERE id = ?",
                       (f'ZTEGC00000{index:02X}', row[-1]))
        db.execute('DELETE FROM onu_status_history WHERE id > ?', (history,))
        db.commit()
        status, headers, data = request(port, 'POST', f'/api/olt/{olt}/refresh-signal', cookie,
                                        headers={'X-Requested-With': 'x'})
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
        rows = [tuple(db.execute(f'SELECT {columns} FROM onus WHERE id = ?', (i,)).fetchone()) for i in ids]
        logged = [tuple(r) for r in db.execute(
            'SELECT onu_id, onu_index, old_status, new_status, dereg_reason, rx_power, source'
            ' FROM onu_status_history WHERE id > ? ORDER BY onu_id', (history,))]
        db.commit()
        got.append((json.loads(data), rows, logged))
    assert got[0] == got[1], got
    assert got[1][0]['success'] and got[1][0]['updated'] == len(ids), got[1][0]
    for row in original:
        db.execute(restore, (*row[:-1], row[-1]))
    db.execute('DELETE FROM onu_status_history WHERE id > ?', (history,))
    db.execute('UPDATE olts SET ip_address = ?, snmp_community = ?, snmp_port = ? WHERE id = ?', (*old, olt))
    db.commit()
    agent.close()
    print(f'OK sama refresh-signal ({len(ids)} ONU)')


def olt_connection_tests(db, env):
    """Tes koneksi OLT ke agen SNMP, Telnet, dan web tiruan: jawaban dan kolom status sama."""
    import socketserver
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    password = '-'.join(('uji', 'cli'))
    state = {'web': 200}
    descr = b'ZXAN C320 Software, Version V2.1.0 Copyright ZTE ' * 3
    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(('127.0.0.1', 0))

    def serve():
        def item(data):
            size, start = data[1], 2
            if size & 0x80:
                start = 2 + (size & 0x7f)
                size = int.from_bytes(data[2:start], 'big')
            return data[:start + size], data[start:start + size], data[start + size:]

        def tlv(tag, body):
            size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, 'big')
            return bytes([tag]) + size + body

        while True:
            try:
                packet, peer = agent.recvfrom(1500)
            except OSError:
                return
            message = item(packet)[1]
            version, _, rest = item(message)
            community, _, rest = item(rest)
            request_id, _, rest = item(item(rest)[1])
            rest = item(item(rest)[2])[2]
            oid = item(item(item(rest)[1])[1])[0]
            if oid.endswith(bytes([1, 3, 0])):
                value = tlv(0x43, (500).to_bytes(2, 'big'))
            else:
                value = tlv(0x04, descr)
            pdu = tlv(0xa2, request_id + tlv(2, b'\0') + tlv(2, b'\0') + tlv(0x30, tlv(0x30, oid + value)))
            agent.sendto(tlv(0x30, version + community + pdu), peer)

    threading.Thread(target=serve, daemon=True).start()

    class Cli(socketserver.BaseRequestHandler):
        def handle(self):
            for prompt in (b'Username:', b'Password:', b'ZXAN#'):
                self.request.sendall(prompt)
                if not self.request.recv(1024):
                    return
            self.request.sendall(b'ZXAN#')
            self.request.recv(1024)

    class Web(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(state['web'])
            self.send_header('Content-Length', '0')
            self.end_headers()

    socketserver.ThreadingTCPServer.daemon_threads = True
    cli = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Cli)
    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Web)
    for server in (cli, web):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    columns = 'firmware_version, snmp_status, telnet_status, is_online, connection_status'
    old = tuple(db.execute(f'SELECT {columns} FROM olts WHERE id = ?', (olt,)).fetchone())
    ports = {'ip_address': '127.0.0.1', 'snmp_port': agent.getsockname()[1],
             'telnet_port': cli.server_address[1], 'web_port': web.server_address[1]}
    login = {'cli_username': 'zte', 'cli_password': password, 'ssh_enabled': False}
    total = 0
    for path in (f'/api/olt/{olt}/test-connection', '/api/olt/test-connection'):
        for code, extra in ((200, login), (401, login), (500, login), (200, {'cli_username': ''})):
            state['web'] = code
            got = []
            for port in (PY, RS):
                db.execute(f"UPDATE olts SET firmware_version = '', snmp_status = '', telnet_status = '',"
                           f" is_online = 0, connection_status = '' WHERE id = ?", (olt,))
                db.commit()
                status, headers, data = request(port, 'POST', path, cookie, body={**ports, **extra},
                                                headers={'X-Requested-With': 'x'})
                assert port == PY or headers.get('x-nms-engine') == 'rust', (path, code, data[:300])
                row = tuple(db.execute(f'SELECT {columns} FROM olts WHERE id = ?', (olt,)).fetchone())
                got.append((status, json.loads(data), row))
            assert got[0] == got[1], (path, code, got)
            assert got[0][1]['results']['snmp']['ok'], got[0]
            total += 1
    agent.close()
    for server in (cli, web):
        server.shutdown()
        server.server_close()
    db.execute(f"UPDATE olts SET {', '.join(c + ' = ?' for c in columns.split(', '))} WHERE id = ?", (*old, olt))
    db.commit()
    print(f'OK sama tes koneksi OLT ({total} permintaan)')


def olt_create_tests(db, env):
    """Tambah OLT: baris, rahasia, log, dan status sync sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    secrets = ('snmp_community', 'snmp_community_write', 'cli_password')
    full = {'name': 'Uji Baru', 'ip_address': '127.0.0.1', 'model': 'C300', 'snmp_port': 1, 'telnet_port': '2',
            'web_port': 3, 'ssh_enabled': True, 'cli_username': 'zte', 'cli_password': '-'.join(('uji', 'cli')),
            'snmp_community_write': '-'.join(('tulis', 'uji')), 'telnet_enabled': False, 'polling_interval': 600}
    total = 0
    for body in (full, {'name': 'Minimal', 'ip_address': '127.0.0.1'}):
        got = []
        for port in (PY, RS):
            mark = db.execute('SELECT COALESCE(max(id), 0) FROM action_logs').fetchone()[0]
            status, headers, data = request(port, 'POST', '/api/olt', cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            reply = json.loads(data)
            assert status == 200 and reply['success'], (port, data[:300])
            assert port == PY or headers.get('x-nms-engine') == 'rust', data[:300]
            cursor = db.execute('SELECT * FROM olts WHERE id = ?', (reply['id'],))
            row = dict(zip([c[0] for c in cursor.description], cursor.fetchone()))
            assert row.pop('created_at'), row
            row.pop('id')
            encrypted = [bool(row.pop(k)) for k in secrets]
            # Sync awal berjalan di thread Python dan mengubah kolom status.
            for column in ('connection_status', 'snmp_status', 'telnet_status', 'last_sync', 'last_full_sync'):
                row.pop(column)
            synced = db.execute('SELECT count(*) FROM olt_sync_status WHERE olt_id = ?', (reply['id'],)).fetchone()[0]
            log = [tuple(r) for r in db.execute(
                "SELECT action, category, target, detail FROM action_logs WHERE id > ? AND action = 'olt_create'",
                (mark,))]
            got.append((row, encrypted, synced, log))
            status, _, data = request(PY, 'GET', f"/api/olt/{reply['id']}", cookie)
            got[-1] += ({k: v for k, v in json.loads(data).items()
                         if k in ('snmp_community', 'snmp_community_write', 'cli_username')},)
            for _ in range(200):
                state = db.execute('SELECT status FROM olt_sync_status WHERE olt_id = ?', (reply['id'],)).fetchone()
                if not state or state[0] != 'running':
                    break
                time.sleep(0.2)
            status, _, data = request(PY, 'DELETE', f"/api/olt/{reply['id']}", cookie,
                                      headers={'X-Requested-With': 'x'})
            assert status == 200, data
        assert got[0] == got[1], (body['name'], got)
        assert got[1][2] == 1, got[1]
        total += 1
    print(f'OK sama tambah OLT ({total} permintaan)')


def vps_route_tests(db, env):
    """Rute VPS tanpa helper terpasang: daftar, usulan, pasang ulang, dan hapus sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    states = [tuple(r) for r in db.execute('SELECT id, pppoe_ip, mikrotik_id FROM onu_link_states')]
    onus = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 5')]
    db.execute('DELETE FROM vps_routes')
    added = []
    for onu, ip in zip(onus, ('10.20.1.2', '10.20.9.9', '192.168.7.4', '8.8.8.8', 'aneh')):
        if not db.execute('SELECT 1 FROM onu_link_states WHERE onu_id = ?', (onu,)).fetchone():
            db.execute("INSERT INTO onu_link_states (onu_id, link_state, fail_count) VALUES (?, 'ok', 0)", (onu,))
            added.append(onu)
        db.execute('UPDATE onu_link_states SET pppoe_ip = ? WHERE onu_id = ?', (ip, onu))

    def seed():
        db.execute('DELETE FROM vps_routes')
        db.execute("INSERT INTO vps_routes (id, cidr, gateway, note, enabled, status, last_error, applied_at)"
                   " VALUES (1, '10.20.0.0/16', '192.168.1.1', 'uji', 1, 'ok', '', '2026-01-02 03:04:05.000000')")
        db.commit()

    total = 0
    for method, path, body in (('GET', '/api/vps-routes', None), ('POST', '/api/vps-routes/1/apply', None),
                               ('DELETE', '/api/vps-routes/1', None)):
        got = []
        for port in (PY, RS):
            seed()
            mark = db.execute('SELECT COALESCE(max(id), 0) FROM action_logs').fetchone()[0]
            status, headers, data = request(port, method, path, cookie, body=body,
                                            headers={'X-Requested-With': 'x'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (path, data[:300])
            rows = [tuple(r) for r in db.execute('SELECT id, cidr, status, last_error, applied_at FROM vps_routes')]
            log = [tuple(r) for r in db.execute(
                "SELECT action, category, target, detail FROM action_logs WHERE id > ? AND action LIKE 'vps%'",
                (mark,))]
            got.append((status, json.loads(data), rows, log))
        assert got[0] == got[1], (path, got)
        total += 1
    db.execute('DELETE FROM vps_routes')
    for onu in added:
        db.execute('DELETE FROM onu_link_states WHERE onu_id = ?', (onu,))
    for row in states:
        db.execute('UPDATE onu_link_states SET pppoe_ip = ?, mikrotik_id = ? WHERE id = ?', (row[1], row[2], row[0]))
    db.commit()
    print(f'OK sama rute VPS ({total} permintaan)')


def branding_tests(db, env):
    """Favicon dari logo dan GET /logout sama."""
    import pathlib
    static = pathlib.Path(env.get('NMS_STATIC_DIR') or pathlib.Path(env.get('NMS_DATA_DIR', '.')) / 'static')
    icons = static / 'uploads' / 'pwa'
    total = 0
    if not icons.exists():
        icons.mkdir(parents=True)
        for name in ('icon-192.png', 'favicon-32.png', 'favicon.ico', 'apple-touch-icon.png'):
            (icons / name).write_bytes(name.encode())
        for path in ('/favicon.ico', '/branding/favicon.ico', '/branding/favicon.png',
                     '/branding/apple-touch-icon.png'):
            status, headers, data = request(RS, 'GET', path)
            name = {'/branding/favicon.png': 'favicon-32.png',
                    '/branding/apple-touch-icon.png': 'apple-touch-icon.png'}.get(path, 'favicon.ico')
            data = data if isinstance(data, bytes) else data.encode()
            assert status == 200 and headers.get('x-nms-engine') == 'rust' and data == name.encode(), (path, data)
            total += 1
        for file in icons.iterdir():
            file.unlink()
        icons.rmdir()
    for port in (PY, RS):
        status, headers, _ = request(port, 'GET', '/logout')
        assert status == 302 and headers.get('location', '').endswith('/login'), (port, status, headers)
    assert headers.get('x-nms-engine') == 'rust'
    total += 1
    print(f'OK favicon dan logout ({total} permintaan)')


def snmp_report_tests(db):
    """Laporan SNMP, billing, dan grafik: JSON dan CSV sama."""
    import datetime as dt
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('snmp_devices', 'snmp_ports', 'snmp_events', 'snmp_samples', 'snmp_samples_hourly',
              'snmp_sensor_rules')
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    for name in tables:
        db.execute(f'DELETE FROM {name}')
    stamp = lambda t: t.strftime('%Y-%m-%d %H:%M:%S.%f')
    add('snmp_devices', id=1, name='Sw, uji', host='10.0.0.1', enabled=1)
    add('snmp_devices', id=2, name='Rt', host='10.0.0.2', enabled=1)
    port = dict(device_id=1, deleted=0, ignored=0)
    add('snmp_ports', id=1, if_index=1, name='xe1', alias='ke "A"', speed_mbps=1000, watched=1,
        customer='PT Uji', commit_mbps=1.5, overage_rate=1000.0, **port)
    add('snmp_ports', id=2, if_index=2, name='xe2', watched=1, **port)
    add('snmp_ports', id=3, if_index=3, name='xe3', watched=0, customer='Lain', **port)
    base = dt.datetime(2026, 3, 5, 0, 0)
    for hour in range(40):
        for metric, scale in (('in', 1234567.0), ('out', 7654321.0)):
            add('snmp_samples_hourly', device_id=1, port_id=1, metric=metric, hour=stamp(base + dt.timedelta(hours=hour)),
                total=scale * (hour % 7 + 1) * 3, count=3, vmax=scale * (hour % 7 + 2))
        add('snmp_samples_hourly', device_id=1, port_id=None, metric='cpu:cpu',
            hour=stamp(base + dt.timedelta(hours=hour)), total=33.3 * 3, count=3, vmax=40.0 + hour)
    for kind, at in (('device_down', base), ('device_up', base + dt.timedelta(minutes=95)),
                     ('device_down', base + dt.timedelta(days=2))):
        add('snmp_events', device_id=1, kind=kind, created_at=stamp(at))
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    for i in range(1, 8):
        add('snmp_samples', device_id=1, port_id=1, metric='in', ts=stamp(now - dt.timedelta(minutes=i * 50)),
            value=1000.5 * i)
        add('snmp_samples_hourly', device_id=1, port_id=None, metric='temperature:a',
            hour=stamp(now - dt.timedelta(hours=i * 30)), total=50.0 * i, count=2, vmax=None if i % 2 else 30.0 * i)
    db.commit()
    paths = [f'/api/snmp/{page}?month=2026-03&tz=420{extra}' for page in ('report', 'billing')
             for extra in ('', '&format=csv', '&device_id=1')]
    paths += ['/api/snmp/report?month=2026-03&scope=all', '/api/snmp/billing?month=2026-03&customer=PT+Uji&format=csv']
    paths += [f'/api/snmp/graph?device_id=1&metrics={m}&range={r}{extra}' for m, r, extra in (
        ('in', '6h', '&port_id=1'), ('in,out', '24h', '&port_id=1&compare=1'), ('cpu:cpu', '7d', ''),
        ('temperature:a', '30d', ''), ('temperature:a', '1y', ''))]
    total = 0
    for path in paths:
        got = []
        for server in (PY, RS):
            status, headers, data = request(server, 'GET', path, cookie)
            assert status == 200, (server, path, data[:300])
            assert server == PY or headers.get('x-nms-engine') == 'rust', (path, data[:300])
            text = data.decode() if isinstance(data, bytes) else data
            if 'format=csv' in path:
                # Flask menulis charset dua kali; cukup jenisnya yang sama.
                got.append((text, headers['content-type'].split(';')[0], headers['content-disposition']))
            else:
                got.append(json.loads(text))
        assert got[0] == got[1], (path, got)
        total += 1
    # PDF: data kejadian di sekitar sekarang agar uptime, flap, dan sensor terisi.
    recent = lambda **ago: stamp(now - dt.timedelta(**ago))
    for kind, at, port_id in (('device_down', recent(days=3), None), ('device_up', recent(days=2, hours=20), None),
                              ('port_down', recent(days=1), 2), ('port_down', recent(days=1), 1),
                              ('port_down', recent(hours=5), 1)):
        values = dict(device_id=1, kind=kind, created_at=at)
        if port_id:
            values['port_id'] = port_id
        add('snmp_events', **values)
    db.execute("UPDATE snmp_devices SET status = 'up' WHERE id = 2")
    db.execute("UPDATE snmp_ports SET oper_status = 'up', speed_mbps = 1000, in_bps = 420000000, out_bps = 5 "
               'WHERE id IN (1, 2)')
    add('snmp_sensor_rules', id=1, device_id=1, name='Suhu (rak)', enabled=1, status='down')
    add('snmp_sensor_rules', id=2, device_id=2, name='Fan é ☃', enabled=1, status='warning')
    for i in range(3, 60):
        add('snmp_devices', id=i, name=f'Node {i:02d} ' + 'x' * (i % 5 * 12), host=f'10.1.0.{i}', enabled=1,
            status='up')
    db.commit()

    def layout(data):
        import io
        from pypdf import PdfReader
        pages = []
        for page in PdfReader(io.BytesIO(data), strict=True).pages:
            found = []

            def visit(text, cm, tm, font, size, found=found):
                text = re.sub(r'Periode .*', 'Periode', text.strip('\n'))
                if text:
                    found.append((text, round(tm[4]), round(tm[5]), round(size)))

            page.extract_text(visitor_text=visit)
            pages.append(found)
        return pages

    for path in ('/api/snmp/report.pdf', '/api/snmp/report.pdf?days=30'):
        got = []
        for server in (PY, RS):
            status, headers, data = request(server, 'GET', path, cookie)
            assert status == 200, (server, path, data[:300])
            assert server == PY or headers.get('x-nms-engine') == 'rust', (path, data[:300])
            got.append((layout(data), headers['content-type'], headers['content-disposition']))
        assert got[0] == got[1], (path, got)
        assert len(got[0][0]) > 1
        total += 1
    for name in tables:
        db.execute(f'DELETE FROM {name}')
        for row in before[name]:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama laporan SNMP ({total} permintaan)')


def tr069_docs():
    """Dokumen perangkat TR-098 dan TR-181 tiruan, termasuk yang jarang terisi."""
    def v(value):
        return {'_value': value, '_timestamp': 't'}

    igd = {'DeviceInfo': {'SoftwareVersion': v('1.2'), 'UpTime': v(3600), 'ModelName': v(''), 'Manufacturer': v('ZTE')},
           'LANDevice': {'1': {
               'Hosts': {'Host': {'10': {'HostName': v('hp'), 'IPAddress': v('192.168.1.10'), 'MACAddress': v('aa'),
                                         'InterfaceType': v('802.11'), 'Active': v(True)},
                                  '2': {'HostName': v('pc'), 'Layer2Interface': v('eth0'), 'Active': v('0')},
                                  '3': {'HostName': v('x')}, '_object': True}},
               'WLANConfiguration': {'1': {'SSID': v('Rumah'), 'Enable': v(True), 'SSIDAdvertisementEnabled': v(1),
                                           'Channel': v(6)},
                                     '5': {'SSID': v('Rumah5'), 'Enable': v(False)}, '2': {'SSID': v('')}}}},
           'WANDevice': {'1': {'X_GponInterfaceConfig': {'RXPower': v(-21500)},
                               'WANConnectionDevice': {'1': {
                                   'WANIPConnection': {'1': {'ExternalIPAddress': v(''), 'Enable': v(False)}},
                                   'WANPPPConnection': {'2': {'Username': v('budi'), 'ExternalIPAddress': v('10.1.1.2'),
                                                              'ConnectionStatus': v('Connected'), 'Enable': v(True)}}}}}}}
    tr181 = {'DeviceInfo': {'SoftwareVersion': v('3'), 'UpTime': v(5)},
             'PPP': {'Interface': {'1': {'Username': v('ani'), 'Enable': v(True), 'IPCP': {'LocalIPAddress': v('')}}}},
             'IP': {'Interface': {'1': {'IPv4Address': {'1': {'IPAddress': v('192.168.1.1')}}},
                                  '2': {'IPv4Address': {'1': {'IPAddress': v('100.64.0.9')}}}}},
             'WiFi': {'Radio': {'1': {'OperatingFrequencyBand': v('2.4GHz'), 'Channel': v(11)},
                                '2': {'OperatingFrequencyBand': v('5GHz')}},
                      'AccessPoint': {'2': {'SSIDAdvertisementEnabled': v(False)}},
                      'SSID': {'1': {'SSID': v('A'), 'Enable': v(True), 'LowerLayers': v('Device.WiFi.Radio.1.')},
                               '2': {'SSID': v('B'), 'Enable': v(True), 'LowerLayers': v('Device.WiFi.Radio.2.')},
                               '3': {'SSID': v('C'), 'Enable': v(True)}}},
             'Optical': {'Interface': {'1': {'OpticalSignalLevel': v(-19870)}}},
             'Hosts': {'Host': {'1': {'HostName': v('tv'), 'PhysAddress': v('bb'), 'Layer1Interface': v('Device.WiFi.SSID.1')}}}}
    return [{'InternetGatewayDevice': igd, '_lastInform': '2026-01-01T00:00:00Z'}, {'Device': tr181},
            {'InternetGatewayDevice': {}}, None]


def genieacs_tests(db, env):
    """Aksi GenieACS ke server NBI tiruan: permintaan yang dikirim, jawaban, dan log sama."""
    import threading
    import urllib.parse
    state = {'calls': [], 'status': 200, 'doc': {}}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def record(self, body=None):
            url = urllib.parse.urlsplit(self.path)
            query = sorted((k, json.loads(v) if k == 'query' else v) for k, v in urllib.parse.parse_qsl(url.query, True))
            state['calls'].append((self.command, url.path, query, self.headers.get('authorization'), body))
            return url.path

        def do_GET(self):
            path = self.record()
            if path == '/files':
                return self.reply(200, [
                    {'_id': 'fw-1.bin', 'length': 10, 'metadata': {'fileType': '1 Firmware Upgrade Image', 'version': '2'}},
                    {'filename': 'lain.cfg'}])
            if path == '/faults':
                return self.reply(state['status'], [
                    {'_id': 'D-1:default', 'device': 'D-1', 'channel': 'default', 'code': 9002,
                     'detail': {'faultString': 'x' * 400}, 'retries': 2, 'timestamp': '2026-01-01T00:00:00Z'},
                    {'_id': 'D-2:a', 'device': 'D-2', 'message': 'gagal'}])
            if path == '/tasks':
                return self.reply(state['status'], [{'_id': str(i), 'name': 'reboot', '_timestamp': 't'} for i in range(12)])
            if 'full' in state:
                return self.reply(state['status'], [state['full']] if state['full'] is not None else [])
            return self.reply(state['status'], [{'InternetGatewayDevice': state['doc']}])

        def do_POST(self):
            self.record(json.loads(self.rfile.read(int(self.headers['content-length']))))
            self.reply(state.get('post') or state['status'], {'instance': '3'})

        def do_DELETE(self):
            self.record()
            self.reply(state['status'], {})

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    where = "FROM system_config WHERE key LIKE 'genieacs!_%' ESCAPE '!'"
    before = db.execute(f'SELECT key, value, updated_at {where}').fetchall()
    saved = db.execute('SELECT * FROM genieacs_device_map').fetchall()
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    db.execute(f'DELETE {where}')
    db.execute('DELETE FROM genieacs_device_map')
    db.execute("INSERT INTO system_config (key, value) VALUES ('genieacs_nbi_url', ?)",
               (f'http://127.0.0.1:{web.server_address[1]}/',))
    db.execute("INSERT INTO system_config (key, value) VALUES ('genieacs_nbi_user', 'uji')")
    informed = (datetime.now(timezone.utc) - timedelta(hours=50)).strftime('%Y-%m-%d %H:%M:%S.000000')
    db.execute("INSERT INTO genieacs_device_map (onu_id, device_id, last_inform) VALUES (?, 'D-1', ?)",
               (onu, informed))
    status_before = db.execute('SELECT status FROM onus WHERE id = ?', (onu,)).fetchone()[0]
    db.execute("UPDATE onus SET status = 'online' WHERE id = ?", (onu,))
    db.commit()

    def scenario(port):
        state['calls'] = []
        mark = last_log(db)
        out = []

        def call(method, path, body=None, native=True):
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, status, data[:300])
            out.append((method, path, status, json.loads(data)))

        base = f'/api/onu/{onu}/tr069'
        for code in (200, 202, 500):
            state['status'] = code
            for action in ('reboot', 'factory-reset'):
                call('POST', f'{base}/{action}')
            call('POST', f'{base}/params', {'params': {'a.b': 'x', 'c': 5}})
            call('POST', f'{base}/del-object', {'object_name': 'InternetGatewayDevice.X.1.'})
            call('POST', f'{base}/add-object', {'object_name': 'Lain.X.'})
        state['status'] = 200
        call('POST', f'{base}/refresh')
        call('POST', f'{base}/wifi', {'ssid': 'uji', 'password': '-'.join(('sandi', 'uji')), 'band': '5g'})
        call('POST', f'{base}/wifi', {'ssid': 'uji', 'index': 3})
        call('POST', f'{base}/add-object', {'object_name': 'InternetGatewayDevice.X.'})
        call('GET', f'{base}/tasks')
        call('GET', '/api/genieacs/faults')
        for full in tr069_docs():
            state['full'] = full
            call('GET', base)
        del state['full']
        call('GET', '/api/onu/999999/tr069')
        call('POST', '/api/genieacs/test')
        call('DELETE', '/api/genieacs/faults/D-1%3Adefault')
        ppp = {'WANDevice': {'1': {'WANConnectionDevice': {'2': {'WANPPPConnection': {
            '_object': True, '3': {'Username': {'_value': 'lama'}}}}}}}}
        secret = '-'.join(('sandi', 'uji'))
        for doc in ({}, ppp):
            state['doc'] = doc
            call('POST', f'{base}/pppoe', {'username': 'baru@uji', 'password': secret})
        call('POST', f'{base}/pppoe', {'username': 'baru@uji'})
        wan_secret = '-'.join(('sandi', 'wan'))
        docs = [
            {},
            {'WANDevice': {'1': {'WANConnectionDevice': {'1': {
                'VLANID': {'_value': 1}, 'WANPPPConnection': {'2': {'Username': {'_value': 'a'}}}}}}}},
            {'WANDevice': {'1': {'WANConnectionDevice': {'1': {'WANPPPConnection': {'4': {
                'X_CT_VLANIDMark': {'_value': 1}, 'VLANEnable': {'_value': True}}}}}}}},
        ]
        for code in (200, 202, 500):
            state['status'], state['post'] = 200, code  # hanya jawaban tugas yang berubah
            for doc in docs:
                state['doc'] = doc
                call('POST', f'{base}/wan-bind', {'conn_key': 'WANPPPConnection.3', 'vlan_id': 200})
                call('POST', f'{base}/add-wan', {'type': 'pppoe', 'vlan_id': ' 300 ', 'username': 'u@uji',
                                                 'password': wan_secret, 'nat': False})
                call('POST', f'{base}/add-wan', {'type': 'ip', 'addressing': '', 'service': ''})
        state['post'] = None
        job = db.execute("INSERT INTO acs_bulk_jobs (action, params, filters, total, done, queued, failed, status,"
                         " created_by, created_at) VALUES ('reboot', '{}', '{\"olt_id\": 1}', 2, 1, 0, 1, 'finished',"
                         " 'admin', '2026-01-02 03:04:05.000000')").lastrowid
        for state_ in ('done', 'failed'):
            db.execute("INSERT INTO acs_bulk_job_items (job_id, onu_id, onu_name, status, message)"
                       " VALUES (?, ?, 'A', ?, 'm')", (job, onu, state_))
        db.commit()
        call('GET', f'/api/genieacs/bulk/jobs/{job}')
        call('GET', '/api/genieacs/bulk/options')
        db.execute('DELETE FROM acs_bulk_job_items WHERE job_id = ?', (job,))
        db.execute('DELETE FROM acs_bulk_jobs WHERE id = ?', (job,))
        db.commit()
        for query in ('', '?hours=1', '?hours=1000'):
            call('GET', '/api/genieacs/stale' + query)
        state['doc'] = {}
        call('POST', f'{base}/params', {'params': {}}, native=False)
        call('POST', '/api/onu/999999/tr069/reboot', native=False)
        return out, state['calls'], log_rows(db, mark)

    python, rust = scenario(PY), scenario(RS)
    for a, b in zip(python[0], rust[0]):
        assert a == b, ('genie', a, b)
    # Python menyimpan jenis data model per proses; Rust menanyakannya lagi. Selain itu harus identik.
    def sent(calls):
        return [c for c in calls if not any(k == 'projection' for k, _ in c[2])]
    python, rust = (python[0], sent(python[1]), python[2]), (rust[0], sent(rust[1]), rust[2])
    assert len(python[1]) == len(rust[1]), (len(python[1]), len(rust[1]))
    for a, b in zip(python[1], rust[1]):
        assert a == b, ('genie kirim', a, b)
    assert python[2] == rust[2], (python[2], rust[2])
    web.shutdown()
    web.server_close()
    db.execute(f'DELETE {where}')
    for row in before:
        db.execute('INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?)', tuple(row))
    db.execute('DELETE FROM genieacs_device_map')
    for row in saved:
        db.execute(f"INSERT INTO genieacs_device_map VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    db.execute('UPDATE onus SET status = ? WHERE id = ?', (status_before, onu))
    db.commit()
    print(f'OK sama aksi GenieACS ({len(rust[0])} permintaan)')


def image_pin_tests(db, env):
    """Hapus foto OLT/model dan pin/unpin TR-069: jawaban, berkas, tabel, dan log sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    instance = Path(env['NMS_INSTANCE_DIR'])
    photos = [instance / 'olt_images' / '8801.png', instance / 'olt_images' / '8801.webp',
              instance / 'olt_model_images' / 'uji--hapus.jpg']
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    saved = db.execute('SELECT * FROM genieacs_device_map').fetchall()

    def scenario(port):
        for path in photos:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'x')
        db.execute('DELETE FROM genieacs_device_map')
        db.commit()
        mark = last_log(db)
        out = []

        def call(method, path, body=None, native=True):
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, status, data[:300])
            rows = db.execute('SELECT onu_id, device_id, match_method, pinned, last_inform'
                              ' FROM genieacs_device_map').fetchall()
            out.append((method, path, status, json.loads(data), [tuple(r) for r in rows],
                        [p.exists() for p in photos]))

        call('DELETE', '/api/olt/8801/image')
        call('DELETE', '/api/olt-models/uji--hapus/image')
        call('POST', f'/api/onu/{onu}/tr069/unpin')
        call('POST', f'/api/onu/{onu}/tr069/pin', {'device_id': 'UJI-1'})
        call('POST', f'/api/onu/{onu}/tr069/pin', {'device_id': 'UJI-2'})
        call('POST', f'/api/onu/{onu}/tr069/unpin')
        call('POST', f'/api/onu/{onu}/tr069/pin', {'device_id': ''}, native=False)
        return out, log_rows(db, mark)

    python, rust = scenario(PY), scenario(RS)
    for a, b in zip(python[0], rust[0]):
        assert a == b, ('pin', a, b)
    assert python[1] == rust[1], (python[1], rust[1])
    db.execute('DELETE FROM genieacs_device_map')
    for row in saved:
        db.execute(f"INSERT INTO genieacs_device_map VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print('OK sama hapus foto dan pin TR-069')


def download_tests(db, env):
    """Foto, backup konfigurasi, dan token WebSocket: isi dan header sama dengan Python."""
    import hashlib
    import hmac
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    instance = Path(env['NMS_INSTANCE_DIR'])
    png = b'\x89PNG\r\n\x1a\n' + b'uji'
    name = '0123456789abcdef'
    files = [instance / 'olt_images' / '901.png', instance / 'olt_model_images' / 'zte--c320.jpg',
             instance / 'ftth_photos' / 'odp' / '7' / f'{name}.webp', instance / 'incident_photos' / '5' / f'{name}.png']
    made = []
    for path in files:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(png)
            made.append(path)
    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.000000')
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    backup = db.execute('INSERT INTO olt_config_backups (olt_id, config_text, created_at) VALUES (?, ?, ?)',
                        (olt, 'interface uji\n!\n', stamp)).lastrowid
    log = db.execute('INSERT INTO incident_logs (incident_id, action, photo, created_at) VALUES (5, ?, ?, ?)',
                     ('note', f'{name}.png', stamp)).lastrowid
    db.commit()

    def compare(path, native=True):
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path, cookie)
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (path, status, data[:300])
            if status == 200:
                kept = [headers.get(h) for h in ('content-type', 'content-disposition', 'x-content-type-options')]
                kept.append(headers.get('cache-control'))
                got.append((status, data, kept))
            else:
                got.append((status, None, None))
        assert got[0] == got[1], (path, got[0], got[1])

    compare(f'/api/olt/{olt}/backup/{backup}/download')
    compare(f'/api/olt/{olt}/backup/999999/download', native=False)
    compare('/api/olt/901/image?v=1')
    compare('/api/olt-models/zte--c320/image')
    compare('/api/olt-models/zte--tidak-ada/image', native=False)
    compare(f'/api/ftth/photos/odp/7/{name}.webp')
    compare(f'/api/incidents/5/photos/{name}.png')
    compare(f'/api/incidents/6/photos/{name}.png', native=False)
    for port in (PY, RS):
        status, headers, data = request(port, 'GET', '/api/ws-token', cookie)
        assert status == 200, data
        user, expiry, signature = json.loads(data)['token'].split('.')
        assert user == '1' and abs(int(expiry) - int(datetime.now(timezone.utc).timestamp()) - 300) < 10
        want = hmac.new(env['INTERNAL_API_KEY'].encode(), f'{user}.{expiry}'.encode(), hashlib.sha256).hexdigest()
        assert signature == want, port
        assert port == PY or headers.get('x-nms-engine') == 'rust'
    for path in made:
        path.unlink()
    db.execute('DELETE FROM olt_config_backups WHERE id = ?', (backup,))
    db.execute('DELETE FROM incident_logs WHERE id = ?', (log,))
    db.commit()
    print('OK sama unduhan berkas dan token WebSocket')


def diagnosis_tests(db, env):
    """Diagnosis ONU: berbagai gabungan status, redaman, PPPoE, dan riwayat."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    one = db.execute('SELECT id, olt_id, status, rx_power FROM onus ORDER BY id LIMIT 1').fetchone()
    onu, olt = one[0], one[1]
    other_tables = ('onu_link_states', 'pppoe_session_events', 'onu_status_history', 'genieacs_device_map',
                    'acs_device_map', 'ftth_odp_port')
    saved = {t: db.execute(f'SELECT * FROM {t}').fetchall() for t in other_tables}
    for table in other_tables:
        db.execute(f'DELETE FROM {table}')

    def stamp(**ago):
        return (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(**ago)).strftime('%Y-%m-%d %H:%M:%S.%f')

    def compare(label, native=True):
        db.commit()
        got = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', f'/api/onu/{onu}/diagnosis', cookie)
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (label, status, data[:400])
            got.append((status, json.loads(data)))
        assert got[0] == got[1], (label, got[0], got[1])
        return got[1][1]['diagnosis']['code']

    def onu_is(status, rx):
        db.execute('UPDATE onus SET status = ?, rx_power = ? WHERE id = ?', (status, rx, onu))

    codes = []
    for status, rx in (('online', -20.0), ('online', -31.5), ('los', None), ('dyinggasp', -30.0),
                       ('offline', None), ('', None)):
        onu_is(status, rx)
        codes.append(compare((status, rx)))
    onu_is('online', -20)
    for state, rtt, loss in (('ok', 3.5, 0.0), ('slow', 300.0, 0.0), ('slow', None, 25.0),
                             ('down', None, 100.0), ('no_session', None, None)):
        db.execute('DELETE FROM onu_link_states')
        db.execute('INSERT INTO onu_link_states (onu_id, pppoe_user, pppoe_ip, session_up, link_state, rtt_ms,'
                   " loss_pct, checked_at) VALUES (?, 'diag@uji', '', 1, ?, ?, ?, ?)",
                   (onu, state, rtt, loss, stamp(minutes=3)))
        codes.append(compare(state))
    db.execute("UPDATE onu_link_states SET link_state = 'ok', mikrotik_id = 999")
    for i in range(12):
        db.execute("INSERT INTO pppoe_session_events (onu_id, event, at, ip, prev_uptime) VALUES (?, ?, ?, '', ?)",
                   (onu, 'down' if i % 2 else 'up', stamp(hours=i), '1h' if i else None))
    codes.append(compare('putus pppoe'))
    for i in range(3):
        db.execute('INSERT INTO onu_status_history (onu_id, olt_id, new_status, created_at) VALUES (?, ?, ?, ?)',
                   (onu, olt, 'los', stamp(hours=i + 1)))
    codes.append(compare('putus fisik'))
    db.execute('DELETE FROM pppoe_session_events')
    codes.append(compare('putus optik'))
    db.execute('DELETE FROM onu_status_history')
    db.execute('INSERT INTO genieacs_device_map (onu_id, device_id, last_inform) VALUES (?, ?, ?)',
               (onu, 'uji', stamp(hours=50, minutes=30)))
    codes.append(compare('genieacs basi'))
    db.execute('DELETE FROM onu_link_states')
    db.execute('DELETE FROM genieacs_device_map')
    codes.append(compare('tanpa pppoe'))
    db.execute('INSERT INTO acs_device_map (onu_id, device_id, confidence, pinned, stale, linked_at)'
               " VALUES (?, 1, 'manual', 1, 0, ?)", (onu, stamp()))
    compare('tertaut acs', native=False)

    for table in other_tables:
        db.execute(f'DELETE FROM {table}')
        for row in saved[table]:
            db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.execute('UPDATE onus SET status = ?, rx_power = ? WHERE id = ?', (one[2], one[3], onu))
    db.commit()
    assert len(set(codes)) >= 10, codes
    print(f'OK sama diagnosis ONU ({len(codes) + 1} keadaan)')


def router_ops_tests(db, env):
    """Tes koneksi, blokir, dan buka blokir ke router tiruan (REST): sama dengan Python."""
    import threading

    state = {'list': [], 'next': 1, 'calls': [], 'sessions': [{'name': 'a'}, {'name': 'b'}]}

    class Router(http.server.BaseHTTPRequestHandler):
        def reply(self, data, code=200):
            body = json.dumps(data).encode() if data is not None else b''
            self.send_response(code)
            self.send_header('content-type', 'application/json')
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.removeprefix('/rest/').split('?')[0]
            if path == 'system/identity':
                return self.reply({'name': 'R-uji'})
            if path == 'ppp/active':
                return self.reply(state['sessions'])
            if path == 'ip/firewall/address-list':
                return self.reply(state['list'])
            if path == 'ip/firewall/filter':
                return self.reply([{'action': 'drop', 'src-address-list': 'nms-blokir', 'disabled': 'false'}])
            return self.reply([])

        def do_PUT(self):
            entry = json.loads(self.rfile.read(int(self.headers['content-length'])))
            entry['.id'] = f"*{state['next']}"
            state['next'] += 1
            state['list'].append(entry)
            state['calls'].append(('add', entry['list'], entry['address'], entry['timeout'], entry['comment']))
            self.reply(entry)

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers['content-length'])))
            state['calls'].append(('ping', asked['address'], str(asked['count'])))
            self.reply([{'seq': '0', 'time': '200ms', 'sent': '1', 'received': '1', 'packet-loss': '0',
                         'avg-rtt': '200ms'}])

        def do_DELETE(self):
            key = self.path.rsplit('/', 1)[1]
            state['list'] = [e for e in state['list'] if e['.id'] != key]
            state['calls'].append(('remove', key))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Router)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    before = db.execute('SELECT * FROM mikrotik_devices').fetchall()
    db.execute('DELETE FROM mikrotik_devices')
    db.commit()
    status, _, data = request(PY, 'POST', '/api/mikrotik', cookie,
                              {'name': 'Tiruan', 'host': '127.0.0.1', 'api_mode': 'rest',
                               'api_port': web.server_address[1], 'api_user': 'uji',
                               'api_password': '-'.join(('sandi', 'router'))}, {'X-Requested-With': 'uji'})
    assert status == 200, data
    dev = json.loads(data)['device']['id']
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.000000')
    db.execute("INSERT INTO mt_sec_events (device_id, kind, ip, created_at) VALUES (?, 'login_fail', ?, ?)",
               (dev, '45.9.9.9', now))
    db.commit()

    def run(port):
        state.update(list=[], next=1, calls=[])
        mark = last_log(db)
        out = []

        def call(method, path, body, native=True):
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:400])
            out.append((method, path, status, json.loads(data), list(state['calls'])))

        call('POST', f'/api/mikrotik/{dev}/test', None)
        call('POST', '/api/mikrotik/security/block', {'ip': '45.9.9.9'})
        call('POST', '/api/mikrotik/security/block', {'ip': '45.9.9.9'})
        call('GET', '/api/mikrotik/security/blocked', None)
        call('POST', '/api/mikrotik/security/block', {'ip': '192.168.1.1'}, native=False)
        call('POST', '/api/mikrotik/security/block', {'ip': '45.8.8.8'}, native=False)
        call('POST', '/api/mikrotik/security/unblock', {'ip': '45.9.9.9', 'device_id': dev})
        call('POST', '/api/mikrotik/security/unblock', {'ip': '45.9.9.9', 'device_id': '1'}, native=False)
        call('GET', '/api/mikrotik/security/blocked', None)
        row = db.execute('SELECT last_ok, last_error, last_polled_at IS NOT NULL FROM mikrotik_devices'
                         ' WHERE id = ?', (dev,)).fetchone()
        return out, row, log_rows(db, mark)

    python, rust = run(PY), run(RS)
    for a, b in zip(python[0], rust[0]):
        assert a == b, ('router', a, b)
    assert python[1:] == rust[1:], ('router', python[1:], rust[1:])
    onus_before = db.execute('SELECT * FROM onus ORDER BY id').fetchall()
    olts_before = db.execute('SELECT id, vendor FROM olts').fetchall()
    links_before = db.execute('SELECT * FROM onu_link_states').fetchall()
    ids = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 3')]
    db.execute("UPDATE olts SET vendor = 'hioso'")
    for i, onu in enumerate(ids):
        db.execute('UPDATE onus SET serial_number = ? WHERE id = ?', (f'AABBCC0000{50 + i * 16:02d}', onu))
    state['sessions'] = [
        {'name': 'satu@uji', 'caller-id': 'AA:BB:CC:00:00:51', 'address': '10.0.0.1', 'uptime': '1h'},
        {'name': 'dua@uji', 'caller-id': 'AA:BB:CC:00:00:42', 'address': '10.0.0.2'},
        {'name': 'tiga@uji', 'caller-id': 'bukan mac'}]

    def mac_and_ping(port):
        db.execute('DELETE FROM onu_link_states')
        db.execute('INSERT INTO onu_link_states (onu_id, mikrotik_id, pppoe_user, pppoe_ip, session_up,'
                   " link_state, fail_count) VALUES (?, ?, 'satu@uji', '10.0.0.1', 1, 'ok', 0)", (ids[0], dev))
        for i, onu in enumerate(ids):
            db.execute("UPDATE onus SET name = '', pppoe = ? WHERE id = ?", (None if i else 'lama@uji', onu))
        db.commit()
        state['calls'] = []
        mark = last_log(db)
        out = []

        def call(method, path, body=None, native=True):
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:400])
            got = json.loads(data)
            for key in ('checked_at', 'ping_checked_at'):
                if got.get('state', {}).get(key):
                    got['state'][key] = 'ada'
            out.append((method, path, status, got))

        for query in ('', '?strip=1', '?offset=4&unnamed=0', '?strip=3&unnamed=1'):
            call('GET', '/api/mikrotik/mac-match' + query)
        call('POST', '/api/mikrotik/mac-match', {'pairs': [
            {'onu_id': ids[0], 'name': ' satu@uji '}, {'onu_id': ids[1], 'name': 'dua@uji'},
            {'onu_id': ids[2], 'name': 'spasi salah'}, {'onu_id': 999999, 'name': 'x'}]})
        call('POST', '/api/mikrotik/mac-match', {'pairs': 'x'}, native=False)
        call('POST', f'/api/onu/{ids[0]}/ping')
        call('POST', f'/api/onu/{ids[1]}/ping', native=False)
        call('POST', '/api/vps-routes/test', {'ip': 'bukan'}, native=False)
        names = db.execute('SELECT name, pppoe FROM onus ORDER BY id').fetchall()
        link = db.execute('SELECT link_state, fail_count, rtt_ms, loss_pct FROM onu_link_states').fetchall()
        return out, state['calls'], names, link, log_rows(db, mark)

    python, rust = mac_and_ping(PY), mac_and_ping(RS)
    for a, b in zip(python[0], rust[0]):
        assert a == b, ('mac', a, b)
    assert python[1:] == rust[1:], ('mac', python[1:], rust[1:])
    assert rust[0][2][3]['matches'], rust[0][2]
    db.execute('DELETE FROM onu_link_states')
    for row in links_before:
        db.execute(f"INSERT INTO onu_link_states VALUES ({', '.join('?' * len(row))})", tuple(row))
    for row in onus_before:
        keys = [c[1] for c in db.execute('PRAGMA table_info(onus)')]
        db.execute(f"UPDATE onus SET {', '.join(k + ' = ?' for k in keys[1:])} WHERE id = ?",
                   tuple(row)[1:] + (row[0],))
    for olt_id, vendor in olts_before:
        db.execute('UPDATE olts SET vendor = ? WHERE id = ?', (vendor, olt_id))
    print('OK sama pencocokan MAC dan ping ONU')
    web.shutdown()
    db.execute('DELETE FROM mt_sec_events WHERE device_id = ?', (dev,))
    db.execute('DELETE FROM mikrotik_devices')
    for row in before:
        db.execute(f"INSERT INTO mikrotik_devices VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama tes dan blokir router ({len(python[0])} permintaan)')


def pdf_text(data):
    """Per halaman: (teks, posisi) tiap potongan teks; jam cetak disamakan."""
    import io, re
    from pypdf import PdfReader
    pages = []
    for page in PdfReader(io.BytesIO(data), strict=True).pages:
        found = []

        def visit(text, cm, tm, font, size):
            text = re.sub(r'\d{4}-\d\d-\d\d \d\d:\d\d(?= \|)', 'JAM', text.strip('\n'))
            if text:
                found.append((text, round(tm[4]), round(tm[5]), round(size)))

        page.extract_text(visitor_text=visit)
        pages.append(found)
    # nms-ztec320 lama menaruh kaki di halaman tambahan; samakan sebelum dibandingkan.
    foot = [t for t in pages[-1] if t[0].startswith('Dibuat: JAM')]
    assert len(foot) == 1, pages[-1]
    if len(pages) > 1 and pages[-1] == foot:
        pages.pop()
    else:
        pages[-1] = [t for t in pages[-1] if t != foot[0]]
    pages[-1].append(foot[0][0])
    return pages


def report_tests(db, env):
    """Laporan CSV sama persis dengan Python; PDF tetap diteruskan."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in ('onus', 'alert_history')}
    ids = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 3')]
    olt = db.execute('SELECT olt_id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    db.execute("UPDATE onus SET status = 'los', last_offline = '2026-01-02 03:04:05.000000', distance = 0,"
               " name = ? WHERE id = ?", ('nama, "kutip"', ids[0]))
    db.execute("UPDATE onus SET status = 'online', rx_power = -30.125, tx_power = 2, onu_rx_power = NULL"
               " WHERE id = ?", (ids[1],))
    db.execute("UPDATE onus SET status = 'offline', last_offline = NULL WHERE id = ?", (ids[2],))
    recent = (datetime.now(timezone.utc) - timedelta(days=2)).strftime('%Y-%m-%d %H:%M:%S.000000')
    for name, key in (('alert_history', 1),):
        columns = db.execute(f'PRAGMA table_info({name})').fetchall()
        values = {c[1]: (0 if 'INT' in c[2].upper() else '') for c in columns if c[3] and c[4] is None and not c[5]}
        values.update(olt_id=olt, alert_type='los', onu_id=ids[0], last_alert_at=recent)
        db.execute(f"INSERT INTO {name} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))
    db.commit()
    paths = []
    for name in ('inventory', 'poor-rx', 'long-offline', 'alarms', 'olt-sla'):
        paths += [f'/api/reports/{name}.csv', f'/api/reports/{name}.csv?olt_id={olt}',
                  f'/api/reports/{name}.csv?olt_id=99999']
    paths += ['/api/reports/long-offline.csv?days=0', '/api/reports/alarms.csv?days=1',
              '/api/reports/poor-rx.csv?threshold=-31']
    for path in paths:
        a = request(PY, 'GET', path, cookie)
        b = request(RS, 'GET', path, cookie)
        assert b[1].get('x-nms-engine') == 'rust', (path, b[0], b[2][:500])
        assert a[0] == b[0] == 200 and a[2] == b[2], (path, a[2][:1200], b[2][:1200])
        for header in ('content-type', 'content-disposition'):
            assert a[1].get(header) == b[1].get(header), (path, header, a[1], b[1])
    for path in [p.replace('.csv', '.pdf') for p in paths]:
        a = request(PY, 'GET', path, cookie)
        b = request(RS, 'GET', path, cookie)
        assert b[1].get('x-nms-engine') == 'rust', (path, b[0], b[2][:500])
        assert a[0] == b[0] == 200 and b[2].startswith(b'%PDF-'), (path, a[0], b[0])
        assert pdf_text(a[2]) == pdf_text(b[2]), (path, pdf_text(a[2]), pdf_text(b[2]))
        import io
        from pypdf import PdfReader
        last = PdfReader(io.BytesIO(b[2])).pages[-1].extract_text().strip()
        assert not last.startswith('Dibuat:'), (path, last)
        for header in ('content-type', 'content-disposition'):
            assert a[1].get(header) == b[1].get(header), (path, header, a[1], b[1])
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama laporan CSV dan PDF ({2 * len(paths)} permintaan)')


def onu_export_tests(db, env):
    """CSV semua ONU sama persis dengan Python untuk berbagai saringan dan urutan."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt = db.execute('SELECT olt_id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    queries = ['', f'?olt={olt}', f'?olt={olt}&pon=1/1/1', f'?olt={olt}&pon=slot/1', '?status=online',
               '?status=problem', '?signal=green', '?signal=red', '?signal=na', '?signal=los_na',
               '?signal=anomaly', '?search=a', '?search=%22', '?vendor=zte']
    for column in ('olt', 'name', 'rx_onu', 'distance', 'status'):
        queries += [f'?sort_by={column}', f'?sort_by={column}&sort_dir=desc']
    native = 0
    for q in queries:
        path = '/api/all-onus/export' + q
        a = request(PY, 'GET', path, cookie)
        b = request(RS, 'GET', path, cookie)
        assert a[0] == b[0] == 200, (path, a[0], b[0])
        assert a[2] == b[2], (path, a[2][:1500], b[2][:1500])
        if b[1].get('x-nms-engine') == 'rust':
            native += 1
            for header in ('content-type', 'content-disposition'):
                assert a[1].get(header) == b[1].get(header), (header, a[1], b[1])
    assert native == len(queries), (native, len(queries))
    print(f'OK sama CSV ONU ({len(queries)} permintaan)')


def ftth_export_check(db, env, cookie):
    """Cadangan FTTH (dengan foto dan status core) sama dengan Python."""
    photos = Path(env['NMS_INSTANCE_DIR']) / 'ftth_photos' / 'odp' / '8301'
    photos.mkdir(parents=True, exist_ok=True)
    for i, name in enumerate(('0123456789abcdef.jpg', 'fedcba9876543210.png', 'bukan-foto.txt')):
        (photos / name).write_bytes(b'x' * (i + 3))
        os.utime(photos / name, (1_700_000_000 - i * 10, 1_700_000_000 - i * 10))
    cores = db.execute('SELECT COUNT(*) FROM ftth_fiber_core').fetchone()[0]
    db.execute("INSERT INTO ftth_fiber_core (id, owner_type, owner_id, core_number, status, updated_at)"
               " VALUES (8601, 'otb', 8101, 1, 'used', '2026-03-04 05:06:07.000000')")
    db.commit()
    a = request(PY, 'GET', '/api/ftth/export.json', cookie)
    b = request(RS, 'GET', '/api/ftth/export.json', cookie)
    assert b[1].get('x-nms-engine') == 'rust', (b[0], b[2][:500])
    assert a[1].get('content-disposition') == b[1].get('content-disposition'), (a[1], b[1])
    left, right = json.loads(a[2]), json.loads(b[2])
    assert left.pop('exported_at')[-6:] == right.pop('exported_at')[-6:]
    assert left.keys() == right.keys()
    for key in left:
        assert left[key] == right[key], (key, left[key], right[key])
    assert len(left['photos']['odp:8301']) == 2 and len(left['fiber_cores']) == cores + 1, left['photos']
    db.execute('UPDATE ftth_odc SET description = ? WHERE id = 8201', ('koma, "kutip"\nbaris dua',))
    db.commit()
    for path in ('/api/ftth/export', '/api/ftth/photos/odp/8301', '/api/ftth/photos/odp/999999',
                 '/api/ftth/photos/abc/1'):
        x = request(PY, 'GET', path, cookie)
        y = request(RS, 'GET', path, cookie)
        assert y[1].get('x-nms-engine') == 'rust', (path, y[0], y[2][:500])
        assert x[0] == y[0], (path, x[0], y[0])
        if path.endswith('export'):
            for header in ('content-type', 'content-disposition'):
                assert x[1].get(header) == y[1].get(header), (header, x[1], y[1])
            assert x[2] == y[2], (x[2], y[2])
        else:
            assert json.loads(x[2]) == json.loads(y[2]), (path, x[2], y[2])
    db.execute('DELETE FROM ftth_fiber_core WHERE id = 8601')
    db.commit()
    shutil.rmtree(photos)
    print(f"OK sama cadangan FTTH ({len(left['odp_ports'])} port ODP)")


def ftth_map_tests(db, env):
    """Peta FTTH dengan semua jenis sambungan: penanda dan garis sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('ftth_otb', 'ftth_odc', 'ftth_odp', 'ftth_jc', 'ftth_jc_splice', 'ftth_odp_port', 'onus',
              'onu_link_states')
    before = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    def at(i):
        return {'latitude': -6.2 - i / 100, 'longitude': 106.8 + i / 100}

    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    admin = db.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
    add('ftth_jc', id=8001, name='JC A', parent_type='otb', parent_id=8101, total_cores=12, **at(1))
    add('ftth_jc', id=8002, name='JC B', parent_type='jc', parent_id=8001, **at(2))
    add('ftth_jc_splice', id=8050, jc_id=8001, core_in=1, core_out=2)
    add('ftth_otb', id=8101, name='OTB A', type='otb', olt_id=olt, total_cores=12, feed_source='pon', **at(3))
    add('ftth_otb', id=8102, name='OTB B', feed_source='jc', jc_id=8001, jc_core_number=None, **at(4))
    add('ftth_odc', id=8201, name='ODC A', feed_source='otb', otb_id=8101, otb_core_number=1, **at(5))
    add('ftth_odc', id=8202, name='ODC B', feed_source='jc', jc_id=8002, jc_core_number=3, **at(6))
    add('ftth_odp', id=8301, name='ODP A', feed_source='odc', odc_id=8201, odc_core_number=1, total_ports=4, **at(7))
    add('ftth_odp', id=8302, name='ODP B', feed_source='jc', jc_id=8001, jc_core_number=2, total_ports=2, **at(8))
    add('ftth_odp', id=8303, name='ODP C', feed_source='odp', parent_odp_port_id=8401, total_ports=1, **at(9))
    onus = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 3')]
    for i, onu in enumerate(onus):
        db.execute('UPDATE onus SET latitude = ?, longitude = ?, technician_id = ?, map_locked = ? WHERE id = ?',
                   (-6.3 - i / 100, 106.9, admin if i == 0 else None, i == 1, onu))
    add('ftth_odp_port', id=8401, odp_id=8301, port_number=1, status='used', onu_id=onus[0],
        customer_name='Budi', feed_source='direct')
    add('ftth_odp_port', id=8402, odp_id=8301, port_number=2, status='used', onu_id=onus[1], feed_source='jc',
        jc_id=8001, jc_core_number=4)
    add('ftth_odp_port', id=8403, odp_id=8303, port_number=1, status='available')
    db.execute('DELETE FROM onu_link_states')
    add('onu_link_states', onu_id=onus[0], link_state='up', pppoe_ip='10.0.0.5', rtt_ms=1.5, loss_pct=0,
        checked_at='2026-03-04 05:06:07.000000')
    db.commit()
    a = request(PY, 'GET', '/api/ftth/map', cookie)
    b = request(RS, 'GET', '/api/ftth/map', cookie)
    assert b[1].get('x-nms-engine') == 'rust', (b[0], b[2][:500])
    left, right = json.loads(a[2]), json.loads(b[2])
    assert a[0] == b[0] == 200 and left.keys() == right.keys(), (a[0], b[0])
    for key in ('markers', 'lines'):
        assert len(left[key]) == len(right[key]), (key, len(left[key]), len(right[key]))
        for x, y in zip(left[key], right[key]):
            assert x == y, (key, x, y)
    ftth_export_check(db, env, cookie)
    total = len(left['markers']), len(left['lines'])
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama peta FTTH ({total[0]} penanda, {total[1]} garis)')


def ftth_trace_tests(db):
    """Dampak gangguan, jalur ONU + anggaran redaman, kualitas data: jawaban Python = Rust."""
    tables = ('ftth_otb', 'ftth_odc', 'ftth_odp', 'ftth_jc', 'ftth_jc_splice', 'ftth_odp_port', 'ftth_pon_port',
              'ftth_fiber_core', 'olt_pon_ports')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    saved = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    onus = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 4')]

    def put(table, **values):
        for col in db.execute(f'PRAGMA table_info({table})').fetchall():
            name, kind, required, default = col[1], col[2].upper(), col[3], col[4]
            if required and default is None and name not in values and name != 'id':
                values[name] = '2026-01-01 00:00:00.000000' if 'DATE' in kind else \
                    (0 if any(k in kind for k in ('INT', 'FLOAT', 'BOOL', 'REAL')) else '')
        db.execute(f'INSERT OR REPLACE INTO {table} ({",".join(values)}) VALUES ({",".join("?" * len(values))})',
                   list(values.values()))

    for n in tables:
        db.execute(f'DELETE FROM {n}')
    put('ftth_otb', id=1, name='OTB Pusat', total_cores=12, olt_id=olt, pon_port='gpon-olt_1/2/3', latitude=-6.1,
        longitude=106.8, cable_length_meters=120, feed_source='pon')
    put('ftth_otb', id=2, name='Yatim', total_cores=4)
    put('ftth_pon_port', id=1, olt_id=olt, frame=1, slot=2, port=3, otb_id=1, otb_core_number=1, pon_name='')
    put('olt_pon_ports', id=1, olt_id=olt, port_name='gpon-olt_1/2/3', sfp_tx_power='4.25 dBm')
    put('ftth_jc', id=1, name='JC Simpang', total_cores=12, parent_type='otb', parent_id=1, cable_length_meters=900,
        cable_attenuation_per_km=0.25)
    put('ftth_jc_splice', id=1, jc_id=1, core_in=1, core_out=5, label='biru')
    put('ftth_odc', id=1, name='ODC Pasar', total_cores=8, feed_source='jc', jc_id=1, jc_core_number=5,
        splitter_model='PLC 1x8', cable_length_meters=333)
    put('ftth_odc', id=2, name='Barat', total_cores=2, feed_source='otb', otb_id=1, otb_core_number=1)
    put('ftth_odc', id=3, name='Lepas', total_cores=2, feed_source='otb')
    put('ftth_odp', id=1, name='ODP Melati', total_ports=2, feed_source='odc', odc_id=1, odc_core_number=2,
        splitter_model='1:8', splitter_ratio_type='uneven', splitter_tap_loss_db=13.5,
        splitter_through_loss_db=1.2, cable_length_meters=77)
    put('ftth_odp_port', id=1, odp_id=1, port_number=1, onu_id=onus[0], status='used', cable_length_meters=45)
    put('ftth_odp_port', id=2, odp_id=1, port_number=2, status='used')
    put('ftth_odp', id=2, name='Anggrek', total_ports=8, feed_source='odp', parent_odp_port_id=2,
        splitter_model='rahasia', latitude=-6.2, longitude=106.9)
    put('ftth_odp_port', id=3, odp_id=2, port_number=1, onu_id=onus[1], status='used', feed_source='jc', jc_id=1,
        jc_core_number=9)
    put('ftth_odp', id=3, name='Kenanga', total_ports=8, feed_source='jc', jc_id=1, jc_core_number=7)
    put('ftth_odp_port', id=4, odp_id=3, port_number=4, onu_id=onus[2], status='used')
    put('ftth_odp', id=4, name='Mawar', total_ports=8, feed_source='odc', odc_id=2, odc_core_number=3,
        splitter_model='1/16')
    put('ftth_odp_port', id=5, odp_id=4, port_number=1, onu_id=onus[3], status='used')
    put('ftth_fiber_core', id=1, owner_type='jc', owner_id=1, core_number=5, status='damaged')
    put('ftth_fiber_core', id=2, owner_type='otb', owner_id=1, core_number=1, status='damaged')
    db.execute('UPDATE onus SET onu_rx_power=-24.5, status=? WHERE id=?', ('online', onus[0]))
    db.commit()

    paths = ['/api/ftth/quality'] + [f'/api/ftth/trace/onu/{i}' for i in onus + [999999]]
    paths += [f'/api/ftth/impact/{k}/{i}' for k in ('otb', 'jc', 'odc', 'odp') for i in (1, 2, 3, 99)]
    native = 0
    for path in paths:
        a = request(PY, 'GET', path, cookie=cookie)
        b = request(RS, 'GET', path, cookie=cookie)
        assert (a[0], json.loads(a[2])) == (b[0], json.loads(b[2])), (path, a[0], b[0], a[2][:1500], b[2][:1500])
        native += b[1].get('x-nms-engine') == 'rust'
    assert native == 14, native  # id yang tidak ada (404) dijawab Python
    print(f'Jalur FTTH: {len(paths)} permintaan sama ({native} dijawab Rust)')
    for n, rows in saved.items():
        db.execute(f'DELETE FROM {n}')
        for row in rows:
            db.execute(f'INSERT INTO {n} VALUES ({",".join("?" * len(row))})', tuple(row))
    db.commit()


def settings_tests(db):
    """Log aktivitas, konfigurasi bot, pengaturan AI, kunci push, nomor ONU berikutnya."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]

    def same(path, native=True):
        a = request(PY, 'GET', path, cookie=cookie)
        b = request(RS, 'GET', path, cookie=cookie)
        assert (a[0], json.loads(a[2])) == (b[0], json.loads(b[2])), (path, a[0], b[0], a[2][:1500], b[2][:1500])
        assert (b[1].get('x-nms-engine') == 'rust') == native, (path, b[1].get('x-nms-engine'), b[2][:500])

    olt, frame, slot, port, onu_id = db.execute(
        'SELECT olt_id, frame, slot, port, onu_id FROM onus ORDER BY id LIMIT 1').fetchone()
    cli = db.execute('SELECT telnet_enabled, ssh_enabled FROM olts WHERE id = ?', (olt,)).fetchone()
    db.execute('UPDATE olts SET telnet_enabled = 0, ssh_enabled = 0 WHERE id = ?', (olt,))
    db.execute("DELETE FROM bot_config")
    from cryptography.fernet import Fernet
    secret = next(line.split('=', 1)[1] for line in ENV_FILE.read_text().splitlines() if line.startswith('SECRET_KEY='))
    box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.strip().encode()).digest()))

    def seal(value):  # seperti aplikasi asli: kolom token/kunci terenkripsi
        return box.encrypt(value.encode()).decode() if value else ''

    for kind, token, url, key in (('telegram', 'abcdefghij', '', ''), ('whatsapp', 'auto', 'https://api.fonnte.com/send',
                                  'kunci-rahasia-panjang'), ('whatsapp', '', 'http://10.0.0.1/send/message', 'abc')):
        values = {'bot_type': kind, 'enabled': 1, 'bot_token': seal(token), 'api_url': url, 'api_key': seal(key)}
        for col in db.execute('PRAGMA table_info(bot_config)').fetchall():
            if col[3] and col[4] is None and col[1] not in values and not col[5]:
                values[col[1]] = '2026-01-01 00:00:00.000000' if 'DATE' in col[2].upper() else ''
        if token == '':
            values['bot_type'] = 'discord'
        db.execute(f'INSERT INTO bot_config ({",".join(values)}) VALUES ({",".join("?" * len(values))})',
                   list(values.values()))
    for key, value in (('vapid_public_key', 'kunci-publik-uji'), ('vapid_private_key', 'x'),
                       ('ip_lookup_provider', 'off'), ('ai_provider', 'openai'), ('ai_base_url', 'http://ai.local/v1/'),
                       ('ai_model', ''), ('ai_api_key_enc', 'polos')):
        db.execute('DELETE FROM system_config WHERE key = ?', (key,))
        db.execute("INSERT INTO system_config (key, value) VALUES (?, ?)", (key, value))
    for ip in ('8.8.8.8', '10.1.2.3', '100.64.1.1', '127.0.0.1', '203.0.113.9', '198.51.100.2', '192.0.2.1', '198.19.0.1', 'bukan-ip', None):
        db.execute("INSERT INTO action_logs (username, action, category, target, detail, ip_address, created_at) "
                   "VALUES ('Admin', 'uji_Aksi', 'uji', 't', 'd', ?, '2026-12-01 10:00:00.000000')", (ip,))
    db.commit()

    paths = ['/api/action-logs', '/api/action-logs?page=2&per_page=3', '/api/action-logs?per_page=999',
             '/api/action-logs?category=uji', '/api/action-logs?search=UJI_a&username=adm',
             '/api/action-logs?ip=8.8.8.8', '/api/action-logs?page=99', '/api/bot-config', '/api/ai/settings',
             '/api/push/vapid-key', f'/api/onu/next-id?olt_id={olt}&frame={frame}&slot={slot}&port={port}',
             f'/api/onu/next-id?olt_id={olt}&slot=9&port=9']
    for path in paths:
        same(path)
    same('/api/onu/next-id?olt_id=999999', native=False)
    # Penyedia info IP aktif dan IP publik belum di cache: Python yang memulai pencarian.
    db.execute("UPDATE system_config SET value = 'ip-api' WHERE key = 'ip_lookup_provider'")
    db.execute('DELETE FROM ip_info')
    db.commit()
    status, headers, data = request(RS, 'GET', '/api/action-logs?ip=10.1.2.3', cookie=cookie)
    assert status == 200 and headers.get('x-nms-engine') == 'rust', data
    db.execute("UPDATE system_config SET value = 'off' WHERE key = 'ip_lookup_provider'")
    db.execute('UPDATE olts SET telnet_enabled = ?, ssh_enabled = ? WHERE id = ?', (*cli, olt))
    db.execute("DELETE FROM action_logs WHERE action = 'uji_Aksi'")  # tanpa hash: merusak rantai audit
    db.execute('DELETE FROM bot_config')
    db.commit()
    print(f'OK log & pengaturan ({len(paths) + 2} permintaan)')


def snmp_settings_tests(db):
    """Setelan Monitoring SNMP: jawaban GET/PUT, system_config, dan log sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    saved = db.execute('SELECT * FROM system_config ORDER BY id').fetchall()
    columns = [r[1] for r in db.execute('PRAGMA table_info(system_config)')]

    def restore():
        db.execute('DELETE FROM system_config')
        for row in saved:
            db.execute(f"INSERT INTO system_config VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def comparable():
        out = {}
        for row in db.execute("SELECT * FROM system_config WHERE key LIKE 'snmp%' OR key LIKE 'flow_anomaly%'"):
            item = dict(zip(columns, row))
            value = item['value']
            if item['key'] == 'snmp_default_community' and value:
                value = value.startswith('gAAAA')
            out[item['key']] = value
        return out

    community = '-'.join(('komunitas', 'uji'))
    url = '/api/snmp/settings'
    calls = [
        None,
        {'snmp_down_minutes': 500, 'snmp_cpu_threshold': '70', 'snmp_err_threshold': 0, 'snmp_rx_low_dbm': -50,
         'snmp_temp_threshold': 65.5, 'snmp_util_cycles': None},
        {'snmp_err_threshold': 2, 'snmp_rx_low_dbm': -27.5, 'snmp_poll_interval': 10, 'snmp_timeout': '4',
         'snmp_retries': 2.5, 'snmp_default_version': '3', 'snmp_default_community': community},
        {'snmp_default_community': community, 'snmp_default_version': '9', 'snmp_digest_enabled': True,
         'snmp_digest_day': '3', 'snmp_digest_hour': 30, 'flow_anomaly_enabled': 0,
         'flow_anomaly_min_gb': 3.456, 'flow_anomaly_factor': 1},
        {'flow_anomaly_min_gb': 5000, 'flow_anomaly_factor': 7,
         'group_overrides': {'Inti': {'snmp_cpu_threshold': 300, 'snmp_rx_low_dbm': '-30', 'x': 1,
                                      'snmp_down_minutes': ''}, 'Kosong': {}, '': {'snmp_cpu_cycles': 2}}},
        {'snmp_default_community': '', 'group_overrides': []},
        {},
        None,
    ]

    def run(port):
        restore()
        out = []
        for body in calls:
            mark = last_log(db)
            method = 'GET' if body is None else 'PUT'
            status, headers, data = request(port, method, url, body=body,
                                            headers={'Cookie': cookie, 'X-Requested-With': 'x'})
            if port == RS:
                assert headers.get('x-nms-engine') == 'rust', (method, body, data)
            out.append((status, json.loads(data), comparable(), log_rows(db, mark)))
        return out

    python, rust = run(PY), run(RS)
    for body, p, r in zip(calls, python, rust):
        assert p == r, (body, p, r)
    restore()
    print(f'OK sama setelan SNMP ({len(calls)} permintaan)')


def settings_write_tests(db):
    """Simpan ambang server, info IP, dan konfigurasi bot: jawaban, isi tabel, dan log sama."""
    from cryptography.fernet import Fernet
    secret = next(line.split('=', 1)[1] for line in ENV_FILE.read_text().splitlines() if line.startswith('SECRET_KEY='))
    box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.strip().encode()).digest()))
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('system_config', 'bot_config', 'alert_rules', 'ip_info', 'acs_devices', 'acs_device_label',
              'acs_device_cr')
    untouched = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
    values = {'id': 901, 'device_key': 'AA-BB-1'}
    for col in db.execute('PRAGMA table_info(acs_devices)').fetchall():
        if col[3] and col[4] is None and col[1] not in values:
            kind = col[2].upper()
            values[col[1]] = '2026-01-01 00:00:00.000000' if 'DATE' in kind else \
                (0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else '')
    db.execute(f'INSERT INTO acs_devices ({",".join(values)}) VALUES ({",".join("?" * len(values))})',
               list(values.values()))
    db.commit()

    def dump():
        return {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def restore(state):
        for n, rows in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in rows:
                db.execute(f'INSERT INTO {n} VALUES ({",".join("?" * len(row))})', tuple(row))
        db.commit()

    def plain(value):
        if isinstance(value, str) and value.startswith('gAAAA'):
            return 'sandi:' + box.decrypt(value.encode()).decode()
        if isinstance(value, str) and len(value) >= 19 and value[:2] == '20' and value[10] == ' ':
            return 'waktu'
        return value

    def comparable():
        out = {}
        for n, rows in dump().items():
            cols = [c[1] for c in db.execute(f'PRAGMA table_info({n})').fetchall()]
            out[n] = sorted(str([plain(v) for c, v in zip(cols, row) if c != 'id']) for row in rows)
        return out

    start = dump()
    bot = '/api/bot-config/'
    cases = [
        ('/api/system/server-thresholds', {'srv_cpu_warn': 70, 'srv_load_crit': 4.5, 'srv_load_warn': 2.0, 'x': 1}),
        ('/api/system/server-thresholds', {'srv_cpu_warn': 99}),
        ('/api/system/server-thresholds', {'srv_cycles': '5'}),
        ('/api/ip-lookup/settings', {'provider': 'ipinfo', 'token': '  token-uji  '}),
        ('/api/ip-lookup/settings', {'provider': 'lain'}),
        ('/api/ip-lookup/settings', {'token': ''}),
        (bot + 'telegram', {'enabled': True, 'bot_token': 'rahasia-bot', 'chat_id': '-100'}),
        (bot + 'telegram', {'enabled': False, 'bot_token': 'abc...', 'api_key': '***'}),
        (bot + 'whatsapp', {'provider': ' fonnte ', 'sender': ' 62 ', 'bot_token': 'diabaikan', 'api_key': 'kunci'}),
        (bot + 'whatsapp_native', {'enabled': True, 'phone_number': '628'}),
        (bot + 'whatsapp', {'enabled': 'ya'}),
        ('POST /api/ai/settings', {'ai_provider': 'openai', 'ai_enabled': True, 'ai_max_tokens': 900,
                                   'api_key': ' ' + '-'.join(('uji', 'ai')) + ' ', 'ai_model': ' m '}),
        ('POST /api/ai/settings', {'clear_api_key': True, 'ai_channel_telegram': False}),
        ('POST /api/ai/settings', {'ai_provider': 'lain'}),
        ('/api/acs/devices/901/label', {'label': '  Rumah Pak RT  '}),
        ('/api/acs/devices/901/label', {'label': 'x' * 101}),
        ('/api/acs/devices/999/label', {'label': 'a'}),
        ('/api/acs/devices/901/cr', {'username': 'cr', 'password': ''}),
        ('/api/acs/devices/901/cr', {'username': 'cr', 'password': '-'.join(('uji', 'cr'))}),
        ('/api/acs/devices/901/cr', {'username': 'a"b'}),
        ('DELETE /api/acs/devices/901/cr', None),
        ('/api/acs/devices/901/label', {'label': ''}),
    ]
    native = 0
    for path, body in cases:
        before, mark = dump(), last_log(db)
        results = []
        for port in (PY, RS):
            method, _, url = path.rpartition(' ')
            status, headers, data = request(port, method or 'PUT', url, cookie=cookie, body=body,
                                            headers={'X-Requested-With': 'XMLHttpRequest'})
            results.append((status, json.loads(data), comparable(), [tuple(r) for r in log_rows(db, mark)]))
            native += port == RS and headers.get('x-nms-engine') == 'rust'
            db.execute('DELETE FROM action_logs WHERE id > ?', (mark,))
            after = dump()
            restore(before)
        a, b = results
        for i, label in enumerate(('status', 'jawaban', 'tabel', 'log')):
            assert a[i] == b[i], (path, body, label, a[i], b[i])
        restore(after)
    restore(untouched)
    assert native == 14, native
    print(f'OK simpan pengaturan ({len(cases)} permintaan, {native} dijawab Rust)')


def acs_tests(db):
    """Integrasi ACS (database saja): baca & simpan sama di Python dan Rust."""
    from datetime import datetime, timedelta, timezone
    tables = ('acs_devices', 'acs_tasks', 'acs_device_map', 'acs_device_label', 'acs_device_tag', 'acs_fault_ack',
              'acs_map_history', 'acs_parameters', 'acs_device_state', 'acs_device_events', 'system_config')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]

    def snapshot():
        return {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def add(table, **values):
        for _, name, kind, notnull, default, _pk in db.execute(f'PRAGMA table_info({table})').fetchall():
            if notnull and default is None and name != 'id' and name not in values:
                values[name] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    original = snapshot()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ago = lambda **k: (now - timedelta(**k)).strftime('%Y-%m-%d %H:%M:%S.%f')
    for n in tables[:-1]:
        db.execute(f'DELETE FROM {n}')
    add('acs_devices', id=1, device_key='K-1', serial_number='S1', model_name='M1', last_inform_at=ago(hours=1))
    add('acs_devices', id=2, device_key='K-2', serial_number='S2', last_inform_at=ago(days=10))
    add('acs_devices', id=3, device_key='K-3', serial_number='S3', last_inform_at=None)
    add('acs_device_map', device_id=1, onu_id=onu, confidence='exact', linked_at=ago(days=3))
    add('acs_device_label', device_id=2, label='Rumah dua', updated_at=ago(days=1))
    add('acs_device_tag', device_id=1, tag='b', created_at=ago(days=1))
    add('acs_device_tag', device_id=2, tag='b', created_at=ago(days=1))
    add('acs_device_tag', device_id=2, tag='a', created_at=ago(days=1))
    for i in range(1, 9):
        add('acs_tasks', id=i, device_key=f'K-{1 + i % 3}', rpc='Reboot' if i % 2 else 'GetParameterValues',
            status='failed' if i < 7 else 'completed', fault_code=9000 + i % 2, fault_string=f'galat {i % 2}',
            created_by='admin', created_at=ago(hours=i), finished_at=ago(hours=i) if i % 2 else None)
    add('acs_fault_ack', task_id=2, acked_at=ago(hours=1), acked_by='x')
    add('acs_map_history', onu_id=onu, device_key='K-1', action='link', at=ago(days=2))
    add('acs_map_history', onu_id=None, device_key='K-2', action='stale', note='n', at=ago(days=1))
    serial, = db.execute('SELECT serial_number FROM onus WHERE id = ?', (onu,)).fetchone()
    db.execute('UPDATE acs_devices SET serial_number = ? WHERE id = 3', (serial,))
    add('acs_parameters', device_id=2, path='InternetGatewayDevice.WANDevice.1.WANPPPConnection.1.Username',
        value='Pelanggan-Uji', secret=0, updated_at=ago(hours=1))
    root = 'InternetGatewayDevice.'
    field = ''.join(('Key', 'Pass', 'phrase'))
    hidden = f'{root}LANDevice.1.WLANConfiguration.1.{field}'
    add('acs_parameters', device_id=1, path=root + 'ManagementServer.PeriodicInformInterval', value='300',
        secret=0, xsd_type='unsignedInt', updated_at=ago(hours=1))
    add('acs_parameters', device_id=1, path=hidden, value='',
        secret=1, updated_at=ago(hours=1))
    add('acs_parameters', device_id=2, path=root + 'WANDevice.1.WANIPConnection.1.MACAddress',
        value='AA:BB:CC:00:11:22', secret=0, updated_at=ago(hours=1))
    db.execute("UPDATE acs_devices SET mac_address = 'aa:bb:cc:00:11:22', manufacturer = 'ZTE', "
               "data_model = 'tr098', profile_key = 'zte', profile_version = 2, profile_status = 'ok' WHERE id = 1")
    for domain, value, valid, when in (('optical.rx_power', '-21.5 dBm', 1, ago(hours=1)),
                                       ('wan.ip', '10.0.0.2', 1, ago(days=3)), ('lan.hosts', 'x', 1, ago(hours=1)),
                                       ('optical.tx_power', '2', 0, ago(hours=1)), ('aaa.lain', None, 1, ago(hours=1))):
        add('acs_device_state', device_id=1, domain=domain, value=value, valid=valid, raw_path=domain,
            raw_value='r', updated_at=when)
    wlan = root + 'LANDevice.1.WLANConfiguration.1.'
    wan = root + 'WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.'
    web = root + 'DeviceInfo.X_UJI_ServiceManage.X_UJI_WebUserInfo.'
    for path, value, kind, writable in (
            (wlan + 'SSID', 'rumah', 'xsd:string', 1), (wlan + 'Enable', '1', 'xsd:boolean', 1),
            (wlan + 'PreSharedKey.1.' + field, '', 'string', 1), (wlan + 'PreSharedKey.1.PreSharedKey', '', 'string', 1),
            (wlan + 'Channel', '6', 'unsignedInt', None), (wlan + 'BSSID', 'aa:bb', 'string', 0),
            (root + 'LANDevice.1.WLANConfiguration.10.SSID', 'sepuluh', 'string', 1),
            (root + 'LANDevice.1.WLANConfiguration.2.SSID', 'dua', 'string', 0),
            (wan + 'Username', 'plg', 'string', 1), (wan + 'VLANID', '100', 'unsignedInt', 1),
            (web + 'UserName', 'admin', 'string', 1), (web + 'Enable', 'true', 'boolean', 1),
            (web + 'Lain', 'z', 'string', 1),
            (root + 'LANDevice.1.Hosts.Host.2.HostName', '', 'string', 0),
            (root + 'LANDevice.1.Hosts.Host.2.IPAddress', '192.168.1.3', 'string', 0),
            (root + 'LANDevice.1.Hosts.Host.2.Active', '0', 'boolean', 0),
            (root + 'LANDevice.1.Hosts.Host.10.X_HostName', 'hp', 'string', 0),
            (root + 'LANDevice.1.Hosts.Host.10.Active', 'TRUE', 'boolean', 0)):
        add('acs_parameters', device_id=1, path=path, value=value, xsd_type=kind, secret=0,
            **({} if writable is None else {'writable': writable}), updated_at=ago(hours=1))
    add('acs_device_events', device_id=1, code='2 PERIODIC', command_key='', at=ago(hours=1))
    db.execute("UPDATE acs_tasks SET result = ? WHERE id = 1", ('{"params": [1, 2], "x": 1}',))
    db.execute("UPDATE acs_tasks SET result = ? WHERE id = 4", ('[1]',))
    db.execute("INSERT INTO system_config (key, value) VALUES ('acs_pinned_params', ?)",
               (json.dumps([root + 'ManagementServer.PeriodicInformInterval',
                            hidden, 'Device.Tidak.Ada']),))
    db.commit()
    state = snapshot()

    reads = ['/api/genieacs/settings', '/api/genieacs/status', '/api/acs/provider', '/api/acs/pins',
             '/api/acs/map-history', f'/api/acs/map-history?onu_id={onu}', '/api/acs/map-history?device_key=K-2',
             '/api/acs/tags', '/api/acs/silent', '/api/acs/tasks', '/api/acs/tasks?status=failed&per_page=2&page=2',
             '/api/acs/tasks?rpc=Reboot', '/api/acs/faults', '/api/acs/faults?acked=1', '/api/acs/faults?code=9001',
             '/api/acs/faults?per_page=2&page=2', '/api/acs/remote', '/api/acs/devices', '/api/acs/devices/1',
             '/api/acs/devices/2', '/api/acs/devices/3']
    reads += [f'/api/acs/devices/{i}/config' for i in (1, 2, 3)]
    reads += [f'/api/acs/devices?{q}' for q in (
        'filter=mapped', 'filter=unmapped', 'filter=stale', 'filter=manual', 'filter=silent', 'filter=silent&days=30',
        'filter=online', 'filter=offline', 'tag=B', 'q=aabb.cc00', 'q=rumah', 'q=zte', 'q=s2', 'sort=model',
        'sort=serial', 'sort=vendor', 'per_page=2&page=2')]
    long = 'InternetGatewayDevice.DeviceInfo.UpTime'
    writes = [
        (True, 'POST', '/api/acs/reconcile', None),
        (True, 'POST', '/api/genieacs/settings', {'nbi_url': 'http://nbi:7557/', 'nbi_user': 'u', 'nbi_password': ''}),
        (True, 'POST', '/api/acs/provider', {'provider': 'genieacs'}),
        (False, 'POST', '/api/acs/provider', {'provider': 'lain'}),
        (True, 'PUT', '/api/acs/pins', {'pins': [long, ' ' + long, '', None, 'Device.A.{i}']}),
        (False, 'PUT', '/api/acs/pins', {'pins': ['A.B.Password']}),
        (False, 'PUT', '/api/acs/pins', {'pins': 'x'}),
        (True, 'POST', '/api/acs/faults/ack', {'task_ids': [1, 2, 3, 99]}),
        (True, 'POST', '/api/acs/faults/ack', {'all': True, 'code': 9001}),
        (True, 'POST', '/api/acs/faults/ack', {'all': True}),
        (False, 'POST', '/api/acs/faults/ack', {'task_ids': []}),
        (True, 'POST', '/api/acs/map', {'device_id': 2, 'onu_id': onu}),
        (True, 'POST', '/api/acs/map', {'device_id': '2', 'onu_id': onu, 'replace': True}),
        (True, 'POST', '/api/acs/map', {'device_id': 2, 'onu_id': onu}),
        (False, 'POST', '/api/acs/map', {'device_id': 99, 'onu_id': onu}),
        (True, 'DELETE', f'/api/acs/map/{onu}', None),
        (False, 'DELETE', f'/api/acs/map/{onu}', None),
        (True, 'POST', '/api/acs/reconcile', None),
        (True, 'POST', '/api/acs/reconcile', None),
    ]

    def clean(rows):
        times = ('updated_at', 'acked_at', 'linked_at', 'checked_at', 'at')
        return [{k: (v is not None if k in times else v) for k, v in dict(r).items()} for r in rows]

    def scrub(value):
        if isinstance(value, dict):
            return {k: (v is not None if k in ('linked_at', 'checked_at', 'at', 'age_seconds') else scrub(v)) for k, v in value.items()}
        return [scrub(v) for v in value] if isinstance(value, list) else value

    def run(port):
        restore(state)
        mark = last_log(db)
        out = []

        def get(path):
            status, headers, data = request(port, 'GET', path, cookie)
            if port == RS:
                assert headers.get('x-nms-engine') == 'rust', (path, status, data[:500])
            out.append((path, status, scrub(json.loads(data))))

        for path in reads:
            get(path)
        for native, method, path, body in writes:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'XMLHttpRequest'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:500])
            out.append((path, status, scrub(json.loads(data))))
        for path in reads:
            get(path)
        columns = {n: [r[1] for r in db.execute(f'PRAGMA table_info({n})')] for n in tables}
        rows = {n: clean(dict(zip(columns[n], r)) for r in db.execute(f'SELECT * FROM {n} ORDER BY id'))
                for n in tables}
        # Poller Python menulis kunci lain kapan saja; bandingkan hanya kunci ACS.
        rows['system_config'] = [{k: v for k, v in r.items() if k != 'id'} for r in rows['system_config']
                                 if str(r['key']).startswith(('acs_', 'genieacs_'))]
        for r in rows['system_config']:
            if r['key'] == 'genieacs_nbi_password':
                r['value'] = bool(r['value'])
        return out, rows, log_rows(db, mark)

    python, python_rows, python_log = run(PY)
    rust, rust_rows, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('jawaban', a, b)
    for n in tables:
        assert python_rows[n] == rust_rows[n], ('tabel', n, python_rows[n][-4:], rust_rows[n][-4:])
    assert python_log == rust_log, ('log', python_log, rust_log)
    restore(original)
    print(f'OK sama ACS ({len(reads) * 2 + len(writes)} permintaan)')


def dd_tests(db):
    """Down Detector + DNS Monitor: baca & simpan sama di Python dan Rust."""
    from datetime import datetime, timedelta, timezone
    tables = ('dd_targets', 'dd_checks', 'dd_state', 'dns_resolvers', 'dns_domains', 'dns_checks',
              'mikrotik_devices', 'system_config')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]

    def snapshot():
        return {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def add(table, **values):
        for _, name, kind, notnull, default, _pk in db.execute(f'PRAGMA table_info({table})').fetchall():
            if notnull and default is None and name != 'id' and name not in values:
                values[name] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    original = snapshot()
    # Python menanam data bawaan saat overview pertama.
    assert request(PY, 'GET', '/api/downdetector/overview', cookie)[0] == 200
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ago = lambda **k: (now - timedelta(**k)).strftime('%Y-%m-%d %H:%M:%S.%f')
    for n in ('dd_checks', 'dd_state', 'dns_checks', 'mikrotik_devices'):
        db.execute(f'DELETE FROM {n}')
    add('mikrotik_devices', id=1, name='R1', host='192.168.88.1', enabled=1)
    add('mikrotik_devices', id=2, name='R0', host='router.lan', enabled=1)
    ids = [r[0] for r in db.execute('SELECT id FROM dd_targets ORDER BY id LIMIT 6')]
    cases = [('up', 'up'), ('down', 'down'), ('up', 'down'), ('down', 'up'), ('degraded', 'slow'), ('unknown', 'slow')]
    for target, (nms, router) in zip(ids, cases):
        for source, state in (('nms', nms), ('mt:1', router), ('mt:99', 'down')):
            add('dd_state', target_id=target, source=source, status=state, fails=0, since=ago(hours=1),
                latency_ms=12.5, detail='d')
        for minutes in (50, 20, 10, 5):
            add('dd_checks', target_id=target, source='nms', ts=ago(minutes=minutes), ok=int(minutes != 10),
                latency_ms=minutes + 0.25, detail='')
    for resolver in ('8.8.8.8', '192.168.88.1'):
        for i, domain in enumerate(('x.com', 'google.com', 'detik.com')):
            for minutes in (40, 8, 2):
                add('dns_checks', resolver=resolver, domain=domain, ts=ago(minutes=minutes, seconds=i),
                    ok=int(not (i == 1 and minutes == 2)), latency_ms=(None if i == 2 and minutes == 2 else
                    100.15 * (i + 1) * 2 + minutes), rcode='NOERROR', answers='1.2.3.4',
                    flag='suspect' if i == 0 else '', detail='')
    db.commit()
    state = snapshot()
    nxt = {n: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {n}').fetchone()[0] + 1 for n in tables}
    target, resolver, domain = nxt['dd_targets'], nxt['dns_resolvers'], nxt['dns_domains']
    reads = ['/api/downdetector/overview', '/api/dnsmon/overview', f'/api/downdetector/targets/{ids[0]}/history',
             f'/api/downdetector/targets/{ids[1]}/history?hours=99']
    n_, x_ = True, False
    writes = [
        (n_, 'POST', '/api/downdetector/targets', {'name': ' Uji ', 'host': 'WWW.Contoh.com.', 'check_icmp': False}),
        (x_, 'POST', '/api/downdetector/targets', {'name': 'x', 'host': 'www.contoh.com'}),
        (x_, 'POST', '/api/downdetector/targets', {'name': 'x', 'host': '10.0.0.1'}),
        (n_, 'PUT', f'/api/downdetector/targets/{target}', {'category': 'game', 'enabled': False, 'host': 'a.b.co'}),
        (n_, 'PUT', f'/api/downdetector/targets/{ids[0]}', {'host': 'lain.com', 'name': 'FB'}),
        (x_, 'DELETE', f'/api/downdetector/targets/{ids[0]}', None),
        (n_, 'DELETE', f'/api/downdetector/targets/{target}', None),
        (n_, 'PUT', '/api/downdetector/settings', {'enabled': False, 'interval': 60, 'slow_ms': 900}),
        (x_, 'PUT', '/api/downdetector/settings', {'interval': 45, 'fail_threshold': 99}),
        (n_, 'POST', '/api/dnsmon/resolvers', {'name': 'ISP', 'ip': ' 10.1.1.1 ', 'kind': 'isp'}),
        (x_, 'POST', '/api/dnsmon/resolvers', {'name': 'x', 'ip': '127.0.0.1'}),
        (x_, 'POST', '/api/dnsmon/resolvers', {'name': 'x', 'ip': '8.8.8.8'}),
        (n_, 'PUT', f'/api/dnsmon/resolvers/{resolver}', {'enabled': False}),
        (n_, 'DELETE', f'/api/dnsmon/resolvers/{resolver}', None),
        (x_, 'DELETE', '/api/dnsmon/resolvers/1', None),
        (n_, 'POST', '/api/dnsmon/domains', {'domain': 'Contoh.ID'}),
        (x_, 'POST', '/api/dnsmon/domains', {'domain': 'x.local'}),
        (n_, 'DELETE', f'/api/dnsmon/domains/{domain}', None),
    ]

    def scrub(body):
        if isinstance(body, dict):
            body.pop('server_time', None)
        return body

    def run(port):
        restore(state)
        mark = last_log(db)
        out = []

        def get(path):
            status, headers, data = request(port, 'GET', path, cookie)
            if port == RS:
                assert headers.get('x-nms-engine') == 'rust', (path, status, data[:500])
            out.append((path, status, scrub(json.loads(data))))

        for path in reads:
            get(path)
        for native, method, path, body in writes:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'XMLHttpRequest'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (method, path, body, status, data[:500])
            out.append((path, status, json.loads(data)))
            rows = {n: [tuple(r) for r in db.execute(f'SELECT * FROM {n} ORDER BY id')] for n in tables[:-1]}
            rows['system_config'] = [tuple(r) for r in db.execute(
                "SELECT key, value FROM system_config WHERE key LIKE 'dd%' OR key LIKE 'dns%' ORDER BY key")]
            out.append((path, rows))
        for path in reads:
            get(path)
        return out, log_rows(db, mark)

    python, python_log = run(PY)
    rust, rust_log = run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('beda', a, b)
    assert python_log == rust_log, ('log', python_log, rust_log)
    restore(original)
    print(f'OK sama Down Detector ({len(reads) * 2 + len(writes)} permintaan)')


def dd_poller_tests(db, env, source, binary):
    """Satu putaran pemantau Down Detector: Rust dan Python menulis status yang sama."""
    import socket
    import struct
    import threading

    def reply(address):
        if address == 'mati.test':
            return [['=seq=0', '=status=timeout', '=sent=1', '=received=0', '=packet-loss=100'],
                    ['=seq=1', '=status=timeout', '=sent=2', '=received=0', '=packet-loss=100']]
        rtt = '2s100ms' if address == 'lambat.test' else '3ms250us'
        return [['=seq=0', f'=time={rtt}', '=sent=1', '=received=1', '=packet-loss=0', f'=avg-rtt={rtt}'],
                ['=seq=1', f'=time={rtt}', '=sent=2', '=received=2', '=packet-loss=0', f'=avg-rtt={rtt}']]

    def serve(conn):
        stream = conn.makefile('rb')

        def read():
            sentence = []
            while True:
                head = stream.read(1)
                if not head:
                    return None
                n = head[0]
                if n >= 0x80:
                    n = ((n & 0x3f) << 8) | stream.read(1)[0]
                if not n:
                    return sentence
                sentence.append(stream.read(n).decode())

        def send(*sentences):
            for words in sentences:
                for word in [*words, '']:
                    raw = word.encode()
                    conn.sendall((bytes([len(raw)]) if len(raw) < 128 else struct.pack('>H', len(raw) | 0x8000)) + raw)

        while True:
            try:
                words = read()
            except ConnectionResetError:
                break
            if words is None:
                break
            args = dict(w[1:].split('=', 1) for w in words[1:])
            if words[0] == '/login':
                if args['name'] == 'salah':
                    send(['!trap', '=message=invalid user name or password'], ['!done'])
                else:
                    assert args['password'] == 'sandi-' + 'uji', 'sandi router tidak terbuka'
                    send(['!done'])
            elif words[0] == '/ping':
                send(*[['!re', *row] for row in reply(args['address'])], ['!done'])
            else:  # pemantau link Python ikut tersambung ke router tiruan
                send(['!done'])
        conn.close()

    server = socket.create_server(('127.0.0.1', 0))
    port = server.getsockname()[1]

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()

    class Rest(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers['content-length'])))
            assert self.path == '/rest/ping' and self.headers['authorization'].startswith('Basic ')
            rows = [dict(w[1:].split('=', 1) for w in row) for row in reply(asked['address'])]
            body = json.dumps(rows).encode()
            self.send_response(200)
            self.send_header('content-type', 'application/json')
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    rest = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Rest)
    threading.Thread(target=rest.serve_forever, daemon=True).start()
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    dead_port = closed.getsockname()[1]

    tables = ('dd_targets', 'dd_checks', 'dd_state', 'dns_resolvers', 'dns_domains', 'dns_checks',
              'mikrotik_devices', 'system_config')
    original = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def add(table, **values):
        for _, name, kind, notnull, default, _pk in db.execute(f'PRAGMA table_info({table})').fetchall():
            if notnull and default is None and name != 'id' and name not in values:
                values[name] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    # Sandi router dienkripsi oleh Python supaya Rust harus membukanya.
    encrypted = subprocess.run(
        [sys.executable, '-c', "from app import app\nfrom models import encrypt_field\nimport downdetector\n"
         "with app.app_context():\n downdetector.ensure_seed()\n"
         " print('HASIL=' + encrypt_field('sandi-' + 'uji'))"],
        cwd=source, env=env, capture_output=True, text=True, check=True).stdout.split('HASIL=')[1].strip()
    db.execute("INSERT OR REPLACE INTO system_config(key, value) VALUES ('dd_enabled', '0')")
    for n in ('dd_checks', 'dd_state', 'dns_checks', 'mikrotik_devices'):
        db.execute(f'DELETE FROM {n}')
    db.execute('UPDATE dd_targets SET enabled = 0')
    db.execute('UPDATE dns_resolvers SET enabled = 0')
    for i, (host, web) in enumerate((('cepat.test', 0), ('lambat.test', 0), ('mati.test', 0),
                                      ('localhost', 1), ('tidak-ada.invalid', 1))):
        add('dd_targets', id=8900 + i, key=f'uji-{i}', name=host, host=host, category='custom',
            check_http=web, check_icmp=0 if web else 1, enabled=1, builtin=0, sort=200 + i)
    for i, (user, to) in enumerate((('admin', port), ('salah', port), ('admin', dead_port))):
        add('mikrotik_devices', id=8900 + i, name=f'R{i}', host='127.0.0.1', api_mode='api', api_port=to,
            api_ssl=0, api_user=user, api_password=encrypted, enabled=1)
    add('mikrotik_devices', id=8903, name='R3', host='127.0.0.1', api_mode='rest',
        api_port=rest.server_address[1], api_ssl=0, api_user='admin', api_password=encrypted, enabled=1)
    db.commit()
    start = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def results():
        checks = db.execute('SELECT target_id, source, ok, latency_ms IS NULL, detail FROM dd_checks').fetchall()
        states = db.execute('SELECT target_id, source, status, fails, since IS NULL, detail,'
                            ' since = updated_at FROM dd_state').fetchall()
        fixed = lambda text: 'router tidak terjangkau' if (text or '').startswith('router tidak') else text
        # Hanya target uji: pemantau milik server Python bisa masih menyelesaikan
        # satu putaran atas target bawaan dan menulisnya di tengah uji.
        return (sorted((*r[:4], fixed(r[4])) for r in checks if r[0] >= 8900),
                sorted((*r[:5], fixed(r[5]), r[6]) for r in states if r[0] >= 8900))

    python_cycle = [sys.executable, '-c', 'from app import app\nimport downdetector\n'
                    'with app.app_context(): downdetector.run_cycle(app)']
    outcomes = []
    for command, cwd in ((python_cycle, source), ([str(binary), '--dd-cycle'], None)):
        restore(start)
        rounds = []
        for _ in range(4):  # ambang gagal 3: degraded lalu down
            subprocess.run(command, cwd=cwd, env=env, capture_output=True, check=True, timeout=120)
            rounds.append(results())
        outcomes.append(rounds)
    for number, (a, b) in enumerate(zip(*outcomes), 1):
        assert a == b, ('putaran', number, a, b)
    last = outcomes[0][-1][1]
    assert {'up', 'slow', 'down', 'unknown'} <= {r[2] for r in last}, last
    print('OK pemantau down detector:', len(outcomes[0][-1][0]), 'hasil cek sama setelah 4 putaran')
    server.close()
    rest.shutdown()
    closed.close()
    restore(original)


def rx_history_tests(db, env, source, binary):
    """Perapian riwayat redaman: hasil Rust sama dengan Python."""
    tables = ('onu_rx_samples', 'onu_rx_hourly')
    original = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    for n in tables:
        db.execute(f'DELETE FROM {n}')
    now = datetime.now(timezone.utc).replace(tzinfo=None, minute=30, second=0, microsecond=0)
    stamp = lambda t: t.strftime('%Y-%m-%d %H:%M:%S.000000')
    for onu in (1, 2, 3):
        for i in range(400):  # tiap 17 menit, sekitar 4,7 hari
            # Jam di batas simpan dilewati: di situ Python lama (sebelum nms-ztec320 #303) berbeda.
            if abs(17 * i - 48 * 60) < 120:
                continue
            rx = None if i % 11 == 0 or onu == 3 else -18 - onu - (i % 7) * 0.3337
            db.execute('INSERT INTO onu_rx_samples (onu_id, olt_id, rx_dbm, tx_dbm, onu_rx_dbm, polled_at)'
                       ' VALUES (?, ?, ?, ?, ?, ?)', (onu, 1, rx, 2.0005 + i % 3, None if i % 2 else -20.125,
                                                  stamp(now - timedelta(minutes=17 * i))))
    for days, onu in ((200, 1), (91, 2), (10, 3)):
        db.execute('INSERT INTO onu_rx_hourly (onu_id, olt_id, hour, samples) VALUES (?, 1, ?, 1)',
                   (onu, stamp(now.replace(minute=0) - timedelta(days=days))))
    db.commit()
    start = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def results():
        return (db.execute('SELECT onu_id, polled_at FROM onu_rx_samples ORDER BY 1, 2').fetchall(),
                db.execute('SELECT onu_id, olt_id, hour, rx_min, rx_avg, rx_max, tx_avg, onu_rx_avg,'
                           ' samples FROM onu_rx_hourly ORDER BY 1, 3').fetchall())

    python_run = [sys.executable, '-c', 'from app import app\nimport rx_history\n'
                  'with app.app_context():\n rx_history.aggregate_rx_hourly()\n rx_history.prune_rx_history()']
    outcomes = []
    for command, cwd in ((python_run, source), ([str(binary), '--rx-maint'], None)):
        restore(start)
        done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, (command[0], done.stdout[-500:], done.stderr[-1500:])
        outcomes.append(results())
    python, rust = outcomes
    assert python == rust, ([r for r in python[1] if r not in rust[1]][:3],
                            [r for r in rust[1] if r not in python[1]][:3], len(python[0]), len(rust[0]))
    assert len(python[1]) > 100 and python[0], len(python[1])
    print('OK perapian riwayat redaman:', len(python[1]), 'baris per jam sama')
    restore(original)


def pppoe_poller_tests(db, env, source, binary):
    """Pemantau PPPoE: Rust dan Python menulis status jalur, riwayat, dan data router yang sama.
    Dijalankan setelah server Python berhenti supaya pemantaunya tidak ikut menulis."""
    import socket
    import struct
    import threading

    phase = {'n': 0}
    broadcasts = []

    def sessions():
        row = lambda name, ip, up, caller: {'name': name, 'address': ip, 'uptime': up, 'caller-id': caller}
        full = [row('budi@uji', '10.0.0.1', '1d2h3m4s', 'AA:00:00:00:00:01'),
                row('sari@uji-1', '10.0.0.2', '05:00:00', 'AA:00:00:00:00:02'),
                row('tanpanama', '10.0.0.3', '10m', 'DE:AD:BE:EF:00:03'),
                row('mati@uji', '10.0.0.4', '1w', 'AA:00:00:00:00:04')]
        if phase['n'] == 1:  # budi putus-nyambung, sari hilang
            full[0]['uptime'] = '30s'
            del full[1]
        if phase['n'] == 3:  # semua sesi budi hilang
            del full[0]
        return full

    def ping(address):
        if address == '10.0.0.4':
            return [{'seq': '0', 'status': 'timeout', 'sent': '1', 'received': '0', 'packet-loss': '100'}]
        rtt = '300ms' if address == '10.0.0.3' else '4ms500us'
        return [{'seq': '0', 'time': rtt, 'sent': '1', 'received': '1', 'packet-loss': '0', 'avg-rtt': rtt}]

    def answer(path, args):
        if path == 'ppp/active':
            return sessions()
        if path == 'system/resource':
            return [{'cpu-load': '17', 'free-memory': '250000', 'total-memory': '1000000',
                     'uptime': '3d4h', 'version': '7.15 (stable)', 'board-name': 'CCR-uji'}]
        if path == 'system/health':
            return [{'name': 'cpu-temperature', 'value': '48'}, {'name': 'voltage', 'value': '24.1'}]
        return ping(args['address'])

    def serve(conn):
        stream = conn.makefile('rb')

        def length():
            head = stream.read(1)
            if not head:
                raise ConnectionError
            n = head[0]
            return ((n & 0x3f) << 8) | stream.read(1)[0] if n >= 0x80 else n

        def send(words):
            for word in [*words, '']:
                raw = word.encode()
                conn.sendall((bytes([len(raw)]) if len(raw) < 128 else struct.pack('>H', len(raw) | 0x8000)) + raw)

        try:
            while True:
                words = []
                while n := length():
                    words.append(stream.read(n).decode())
                args = dict(w[1:].split('=', 1) for w in words[1:] if w.startswith('='))
                if words[0] != '/login':
                    path = words[0].strip('/').removesuffix('/print')
                    for row in answer(path, args):
                        send(['!re', *(f'={k}={v}' for k, v in row.items())])
                send(['!done'])
        except (ConnectionError, OSError):
            conn.close()

    server = socket.create_server(('127.0.0.1', 0))

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()

    class Web(http.server.BaseHTTPRequestHandler):
        def reply(self, data):
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('content-type', 'application/json')
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # REST router
            rows = answer(self.path.removeprefix('/rest/'), {})
            self.reply(rows[0] if self.path.endswith('resource') else rows)

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers['content-length'])))
            if self.path == '/broadcast':
                broadcasts.append((self.headers['x-internal-key'], asked['event'], asked['data']['onu_id'],
                                   asked['data']['link_state']))
                self.reply({})
            else:
                self.reply(answer(self.path.removeprefix('/rest/'), asked))

        def log_message(self, *args):
            pass

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Web)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    env = dict(env, NMS_WS_BACKEND=f'127.0.0.1:{web.server_address[1]}', INTERNAL_API_KEY='-'.join(('kunci', 'uji')))

    def add(table, **values):
        for _, name, kind, notnull, default, _pk in db.execute(f'PRAGMA table_info({table})').fetchall():
            if notnull and default is None and name != 'id' and name not in values:
                values[name] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    encrypted = subprocess.run(
        [sys.executable, '-c', "from app import app\nfrom models import encrypt_field\n"
         "with app.app_context(): print('HASIL=' + encrypt_field('sandi-' + 'uji'))"],
        cwd=source, env=env, capture_output=True, text=True, check=True).stdout.split('HASIL=')[1].strip()

    db.execute('PRAGMA foreign_keys = OFF')
    for n in ('onus', 'onu_link_states', 'pppoe_session_events', 'mikrotik_devices'):
        db.execute(f'DELETE FROM {n}')
    db.execute("INSERT OR REPLACE INTO system_config(key, value) VALUES ('mt_sec_enabled', '0')")
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    for i, (name, pppoe, serial) in enumerate((
            ('Budi', 'budi@uji', 'ZTEG00000001'), ('sari@uji', '', 'ZTEG00000002'), ('NA', '', 'DEADBEEF0003'),
            ('mati', 'mati@uji', 'ZTEG00000004'), ('lain@uji', '', 'ZTEG00000005'), ('NA', '', 'ZTEG00000006'),
            ('', 'hilang@uji', 'ZTEG00000007')), 1):
        add('onus', id=i, olt_id=olt, name=name, pppoe=pppoe, serial_number=serial, onu_id=i)
    add('onu_link_states', onu_id=6, link_state='no_session', session_up=0, pppoe_user='', fail_count=0)
    tables = ('onus', 'onu_link_states', 'pppoe_session_events', 'mikrotik_devices')

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def results():
        return (db.execute('SELECT id, name, pppoe FROM onus ORDER BY id').fetchall(),
                db.execute('SELECT onu_id, mikrotik_id, pppoe_user, pppoe_ip, session_up, session_uptime,'
                           ' caller_id, rtt_ms, loss_pct, fail_count, link_state, checked_at IS NULL,'
                           ' ping_checked_at IS NULL FROM onu_link_states ORDER BY onu_id').fetchall(),
                db.execute('SELECT onu_id, mikrotik_id, pppoe_user, event, ip, caller_id, prev_uptime'
                           ' FROM pppoe_session_events ORDER BY id').fetchall(),
                db.execute('SELECT last_ok, cpu_load, mem_used_pct, ros_uptime, ros_version, board,'
                           ' temperature, last_ok_at IS NULL, last_error = "" FROM mikrotik_devices'
                           ' ORDER BY id').fetchall())

    python_cycle = [sys.executable, '-c', 'from app import app\nimport link_state_poller as p\n'
                    'from models import MikrotikDevice\nwith app.app_context():\n'
                    ' users, ok = set(), set()\n'
                    ' for d in MikrotikDevice.query.filter_by(enabled=True).all():\n'
                    '  u = p.poll_device(d)\n'
                    '  if u is not None: users |= u; ok.add(d.id)\n'
                    ' p.reconcile_no_session(users, ok)']
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    for mode, port in (('api', server.getsockname()[1]), ('rest', web.server_address[1])):
        db.execute('DELETE FROM mikrotik_devices')
        for i, to in enumerate((port, closed.getsockname()[1]), 1):
            add('mikrotik_devices', id=i, name=f'R{i}', host='127.0.0.1', api_mode=mode, api_port=to, api_ssl=0,
                api_user='admin', api_password=encrypted, enabled=1, ping_enabled=1, ping_batch=25,
                ping_source='mikrotik', last_error='', ros_uptime='', ros_version='', board='')
        db.commit()
        start = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
        outcomes = []
        for command, cwd in ((python_cycle, source), ([str(binary), '--pppoe-cycle'], None)):
            restore(start)
            rounds = []
            for n in range(4):
                phase['n'] = n
                done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
                assert done.returncode == 0, (mode, done.stdout[-500:], done.stderr[-1500:])
                rounds.append(results())
            outcomes.append(rounds)
        for number, (a, b) in enumerate(zip(*outcomes), 1):
            for part, x, y in zip(('onu', 'jalur', 'riwayat', 'router'), a, b):
                assert sorted(x, key=repr) == sorted(y, key=repr), (
                    mode, number, part, 'python', [r for r in x if r not in y], 'rust', [r for r in y if r not in x])
        kinds = {r[3] for r in outcomes[0][-1][2]}
        states = {r[10] for rounds in outcomes[0] for r in rounds[1]}
        assert kinds == {'up', 'down', 'reconnect'} and {'ok', 'slow', 'down', 'no_session'} <= states, (kinds, states)
        print('OK pemantau PPPoE', mode, ':', len(outcomes[0][-1][1]), 'jalur,', len(outcomes[0][-1][2]),
              'riwayat sama setelah 4 putaran')
    assert broadcasts and {b[:2] for b in broadcasts} >= {('-'.join(('kunci', 'uji')), 'onu_link_state')}, broadcasts[:3]
    server.close()
    web.shutdown()
    closed.close()


def rx_anomaly_tests(db, env, source, binary):
    """Deteksi anomali redaman: baris anomali Rust sama dengan Python."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    stamp = lambda t: t.strftime('%Y-%m-%d %H:%M:%S.000000')
    db.execute('PRAGMA foreign_keys = OFF')
    for n in ('onus', 'onu_rx_samples', 'onu_rx_hourly', 'onu_anomaly'):
        db.execute(f'DELETE FROM {n}')
    db.execute("DELETE FROM system_config WHERE key LIKE 'rx_anomaly%' OR key = 'job_beat_rx-anomaly'")
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    # id: (status, redaman sekarang, pakai onu_rx, sudah punya baris terbuka)
    cases = {1: ('online', -26.0, True, False), 2: ('online', -20.3, True, False),
             3: ('online', -20.2, True, True), 4: ('online', -22.0, True, True),
             5: ('online', -27.0, False, True), 6: ('offline', -26.0, True, True),
             7: ('online', -28.0, False, False), 8: ('online', None, True, True)}
    for onu, (status, current, both, opened) in cases.items():
        db.execute('INSERT INTO onus (id, olt_id, onu_id, serial_number, name, status) VALUES (?, ?, ?, ?, ?, ?)',
                   (onu, olt, onu, f'ZTEG{onu:08d}', f'uji{onu}', status))
        for hour in range(3, 130):
            value = -20.0 - (hour % 5) * 0.137 - onu * 0.01
            db.execute('INSERT INTO onu_rx_hourly (onu_id, olt_id, hour, rx_avg, onu_rx_avg, samples)'
                       ' VALUES (?, ?, ?, ?, ?, 4)',
                       (onu, olt, stamp((now - timedelta(hours=hour)).replace(minute=0, second=0)),
                        value - 1, value if both else None))
        for i, minutes in enumerate((5, 10, 15) if current is not None else ()):
            db.execute('INSERT INTO onu_rx_samples (onu_id, olt_id, rx_dbm, onu_rx_dbm, polled_at)'
                       ' VALUES (?, ?, ?, ?, ?)', (onu, olt, current - 1 - i * 0.005,
                                               current - i * 0.005 if both else None,
                                               stamp(now - timedelta(minutes=minutes))))
        if opened:
            db.execute("INSERT INTO onu_anomaly (onu_id, olt_id, metric, baseline, mad, current, delta,"
                       " detected_at) VALUES (?, ?, 'onu_rx', -20, 0, -26, 6, ?)",
                       (onu, olt, stamp(now - timedelta(days=1))))
    db.execute("INSERT INTO onu_anomaly (onu_id, olt_id, metric, baseline, current, delta, detected_at,"
               " resolved_at) VALUES (2, ?, 'rx', -20, -26, 6, ?, ?)",
               (olt, stamp(now - timedelta(days=200)), stamp(now - timedelta(days=100))))
    db.commit()
    start = db.execute('SELECT * FROM onu_anomaly').fetchall()

    def results():
        rows = db.execute('SELECT onu_id, olt_id, metric, baseline, mad, current, delta, resolved_at IS NULL,'
                          ' updated_at IS NULL, notified_at IS NULL FROM onu_anomaly ORDER BY onu_id, id').fetchall()
        beat = db.execute("SELECT count(*) FROM system_config WHERE key = 'job_beat_rx-anomaly'").fetchone()[0]
        return rows, beat

    python_run = [sys.executable, '-c', 'from app import app\nimport rx_anomaly\nrx_anomaly.run_cycle(app)']
    outcomes = []
    for command, cwd in ((python_run, source), ([str(binary), '--rx-anomaly'], None)):
        db.execute('DELETE FROM onu_anomaly')
        for row in start:
            db.execute(f"INSERT INTO onu_anomaly VALUES ({', '.join('?' * len(row))})", row)
        db.execute("DELETE FROM system_config WHERE key = 'job_beat_rx-anomaly'")
        db.commit()
        done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, (done.stdout[-500:], done.stderr[-1500:])
        outcomes.append(results())
    (python, rust) = outcomes
    assert python == rust, ('python', [r for r in python[0] if r not in rust[0]], 'rust',
                            [r for r in rust[0] if r not in python[0]], python[1], rust[1])
    opened = [r for r in python[0] if r[7]]
    assert python[1] == 1 and {r[0] for r in opened} >= {1, 7} and {r[2] for r in opened} == {'onu_rx', 'rx'} \
        and any(not r[7] for r in python[0]), python
    print('OK deteksi anomali redaman:', len(python[0]), 'baris sama,', len(opened), 'masih terbuka')


def write_tests(db, env):
    """Simpan/ubah/hapus: jawaban, isi tabel, dan log harus sama di Python dan Rust."""
    from cryptography.fernet import Fernet
    key = next(line.split('=', 1)[1].strip() for line in (Path(env['NMS_DATA_DIR']) / '.env').read_text().splitlines()
               if line.startswith('SECRET_KEY='))
    box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))
    tables = ('technician_areas', 'templates', 'tr069_profiles', 'alert_rules', 'maintenance_windows', 'system_config',
              'onu_custom_columns', 'ftth_fiber_path', 'ftth_pon_port', 'ftth_jc', 'ftth_otb_port', 'onus',
              'incident_logs', 'push_subscriptions', 'olt_config_backups', 'dns_domains')
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    admin = db.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
    other = db.execute('SELECT id FROM users WHERE id != ? ORDER BY id LIMIT 1', (admin,)).fetchone()[0]
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    odp = db.execute('SELECT id FROM ftth_odp ORDER BY id LIMIT 1').fetchone()[0]

    def snapshot():
        return {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def restore(state):
        for n, saved in state.items():
            db.execute(f'DELETE FROM {n}')
            for row in saved:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def comparable():
        out = {}
        for n in tables:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info({n})')]
            rows = []
            for row in db.execute(f'SELECT * FROM {n} ORDER BY id'):
                values = dict(zip(columns, row))
                for stamp in ('created_at', 'updated_at', 'last_seen_at'):
                    if stamp in values:
                        values[stamp] = values[stamp] is not None
                if values.get('acs_password'):
                    values['acs_password'] = box.decrypt(values['acs_password'].encode()).decode()
                rows.append(values)
            out[n] = rows
        return out

    state = snapshot()
    top = {n: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {n}').fetchone()[0] for n in tables}
    area, template, profile, window = (top[n] + 1 for n in
                                       ('technician_areas', 'templates', 'tr069_profiles', 'maintenance_windows'))
    rule = db.execute('SELECT id FROM alert_rules ORDER BY id LIMIT 1').fetchone()
    secret = '-'.join(['uji', 'acs'])
    native, proxied = True, False
    calls = [
        (native, 'POST', '/api/technician-areas', {'user_id': other, 'node_type': 'olt', 'node_id': olt}),
        (native, 'POST', '/api/technician-areas', {'user_id': other, 'node_type': 'olt', 'node_id': olt, 'role': 'backup'}),
        (proxied, 'POST', '/api/technician-areas', {'user_id': 999999, 'node_type': 'olt', 'node_id': olt}),
        (native, 'POST', '/api/technician-areas/bulk',
         {'user_ids': [other, admin, other], 'role': 'primary',
          'nodes': [{'node_type': 'odp', 'node_id': odp}, {'node_type': 'olt', 'node_id': olt}]}),
        (proxied, 'POST', '/api/technician-areas/bulk', {'user_ids': [], 'nodes': []}),
        (native, 'PUT', '/api/technician-areas/scope', {'scope': 'area'}),
        (native, 'PUT', '/api/technician-areas/scope', {'scope': 'lain'}),
        (native, 'DELETE', f'/api/technician-areas/{area}', None),
        (proxied, 'DELETE', '/api/technician-areas/999999', None),
        (native, 'POST', '/api/template', {'name': 'Satu', 'vendor': 'zte', 'vlan': 200, 'config': '{}'}),
        (native, 'POST', '/api/template', {}),
        (native, 'PUT', f'/api/template/{template}', {'name': 'Dua', 'description': 'd'}),
        (native, 'PUT', f'/api/template/{template}', {}),
        (native, 'DELETE', f'/api/template/{template}', None),
        (proxied, 'DELETE', '/api/template/999999', None),
        (native, 'POST', '/api/tr069', {'name': 'ACS', 'acs_url': 'http://acs', 'acs_password': secret,
                                        'default_olt_id': olt, 'vlan': 30}),
        (native, 'POST', '/api/tr069', {'name': 'Polos'}),
        (native, 'PUT', f'/api/tr069/{profile}', {'acs_password': '***', 'vlan_mode': 'untag', 'default_olt_id': None}),
        (native, 'PUT', f'/api/tr069/{profile}', {'acs_password': secret + '2', 'name': 'ACS2'}),
        (native, 'DELETE', f'/api/tr069/{profile}', None),
        (proxied, 'PUT', '/api/tr069/999999', {'name': 'x'}),
        (native, 'POST', '/api/maintenance', {'start_time': '2026-12-01T10:00:00.000Z', 'reason': 'kabel',
                                              'end_time': '2026-12-01T19:30:00+07:00', 'olt_id': olt}),
        (native, 'POST', '/api/maintenance', {'start_time': '2026-12-02T10:00:00.250Z', 'node_type': 'odp',
                                              'node_id': odp, 'end_time': '2026-12-03T10:00:00Z', 'olt_id': olt}),
        (proxied, 'POST', '/api/maintenance', {'start_time': '2026-12-02T10:00:00Z', 'end_time': '2026-12-01T10:00:00Z'}),
        (native, 'DELETE', f'/api/maintenance/{window}', None),
        (proxied, 'PUT', '/api/alert-rules/999999', {'name': 'x'}),
    ]
    if rule:
        calls += [(native, 'PUT', f'/api/alert-rules/{rule[0]}',
                   {'name': 'Aturan', 'enabled': False, 'rx_threshold': -25, 'olt_cpu_threshold': 70.5,
                    'notify_push': True, 'target_roles': '1,2'})]

    def add(table, **v):
        for _, name, _, required, default, key in db.execute(f'PRAGMA table_info({table})').fetchall():
            if required and not key and default is None and name not in v:
                v[name] = 0
        return db.execute(f"INSERT INTO {table} ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                          list(v.values())).lastrowid

    restore(state)
    otb_port = db.execute('SELECT id FROM ftth_otb_port ORDER BY id LIMIT 1').fetchone()
    otb_port = otb_port[0] if otb_port else add('ftth_otb_port', otb_id=1, port_number=1)
    pon = add('ftth_pon_port', olt_id=olt, frame=1, slot=9, port=9, pon_name='uji')
    add('ftth_jc', name='JC-pon', parent_type='pon', parent_id=pon)
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    incident = db.execute('SELECT id FROM incidents ORDER BY id LIMIT 1').fetchone()[0]
    backup = add('olt_config_backups', olt_id=olt, config_text='x', config_size=1)
    domain = add('dns_domains', domain='uji.example', enabled=1, builtin=0)
    db.commit()
    state = snapshot()
    path = db.execute('SELECT COALESCE(MAX(id), 0) + 1 FROM ftth_fiber_path').fetchone()[0]
    push = {'endpoint': ' https://push.example/abc ', 'keys': {'p256dh': 'k' * 250, 'auth': 'a'}}
    calls += [
        (native, 'POST', '/api/customization/column',
         {'columns': [{'name': 'Nama', 'key': 'name'}, {'name': 'SN', 'key': 'serial_number', 'desktop': False,
                                                        'mobile': True}]}),
        (native, 'POST', '/api/customization/reset', None),
        (native, 'POST', '/api/customization/signal-filter', {'critical_threshold': -29, 'good_threshold': -24.45}),
        (proxied, 'POST', '/api/customization/signal-filter', {'critical_threshold': -20, 'good_threshold': -25}),
        (native, 'POST', '/api/customization/rx-colors',
         {'ranges': [{'min': -40, 'max': -27.5, 'color': '#f00', 'label': 'Buruk é 📶 "x"'},
                     {'min': -27.5, 'max': 0, 'color': 'green'}]}),
        (native, 'PUT', '/api/system-config', {'timezone': 'Asia/Makassar', 'escalation_ttr_hours': 5,
                                               'escalation_enabled': False, 'nms_name': 'Uji'}),
        (native, 'POST', '/api/ztp-config', {'ztp_enabled': True, 'ztp_vlans': [10, 20], 'ztp_vlan_mode': 'untag',
                                             'ztp_profile': 'p', 'ztp_allowed_olts': [olt]}),
        (proxied, 'POST', '/api/ztp-config', {'ztp_profile': 'a\nb'}),
        (native, 'POST', '/api/ftth/paths', {'from_type': 'otb', 'from_id': 1, 'to_type': 'odp', 'to_id': 2,
                                             'coordinates': [[-6.2000001234, 106.8], [-7, 110.5]]}),
        (native, 'PUT', f'/api/ftth/paths/{path}', {'path_type': 'manual'}),
        (native, 'PUT', f'/api/ftth/paths/{path}', {'coordinates': [[1.5, 2.25]], 'path_type': 'auto'}),
        (native, 'DELETE', f'/api/ftth/paths/{path}', None),
        (proxied, 'DELETE', '/api/ftth/paths/999999', None),
        (native, 'PUT', f'/api/ftth/otb-port/{otb_port}', {'label': 'Ruko', 'description': 'd'}),
        (native, 'DELETE', f'/api/ftth/pon/{pon}', None),
        (native, 'POST', f'/api/onu/{onu}/map-lock', {}),
        (native, 'POST', f'/api/onu/{onu}/map-lock', {'locked': False}),
        (native, 'POST', f'/api/incidents/{incident}/notes', {'note': '  dicek lapangan  '}),
        (native, 'POST', '/api/push/subscribe', push),
        (native, 'POST', '/api/push/subscribe', push),
        (native, 'POST', '/api/push/unsubscribe', {'endpoint': 'https://push.example/abc'}),
        (native, 'DELETE', f'/api/olt/{olt}/backup/{backup}', None),
        (proxied, 'DELETE', f'/api/olt/999999/backup/{backup}', None),
        (native, 'PUT', f'/api/dnsmon/domains/{domain}', {'enabled': False}),
    ]

    def run(port):
        restore(state)
        mark = last_log(db)
        out = []
        for is_native, method, path, body in calls:
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == is_native, (method, path, body, status, data)
            out.append((method, path, status, json.loads(data)))
            out.append(comparable())
        out.append(log_rows(db, mark))
        return out

    python, rust = run(PY), run(RS)
    for a, b in zip(python, rust):
        assert a == b, ('tulis beda', a, b)
    restore(state)
    print(f'OK sama simpan/ubah/hapus ({len(calls)} permintaan)')


def admin_tests(db):
    """User, role, dan profil: Python dan Rust mulai dari database yang sama."""
    first = '-'.join(['uji', 'sandi', 'satu'])
    second = '-'.join(['uji', 'sandi', 'dua'])
    admin_pw = '-'.join(['uji', 'admin', 'baru'])
    csrf = {'X-Requested-With': 'uji'}
    short, wrong = 'pen' + 'dek', 'sa' + 'lah'  # nilai uji, bukan kredensial

    def run(port):
        mark = last_log(db)
        out = []
        native = []

        def login(user, password):
            status, headers, data = request(port, 'POST', '/api/auth/login',
                                            body={'username': user, 'password': password})
            assert status == 200, (port, user, status, data)
            return headers['set-cookie'].split(';')[0]

        def call(cookie, method, path, body=None, extra=csrf, engine=True):
            status, headers, data = request(port, method, path, cookie, body, extra)
            data = json.loads(data)
            out.append((method, path, status, data))
            if port == RS and engine:
                native.append(headers.get('x-nms-engine'))
                assert native[-1] == 'rust', (method, path, status, data, 'tidak dilayani Rust')
            return data

        boss = login('admin', 'admin' + '123')
        db.execute("UPDATE users SET must_change_password = 0 WHERE username = 'admin'")
        db.commit()
        call(boss, 'GET', '/api/permissions')
        role = call(boss, 'POST', '/api/role', {'name': 'Pengelola', 'description': 'd',
                                                'permissions': ['manage_users', 'view_onus', 'ngawur']})['id']
        big = call(boss, 'POST', '/api/role', {'name': 'Penuh', 'permissions': ['all_olt']})['id']
        new = {'username': 'kelola', 'full_name': 'Si Kelola', 'role_id': role, 'password': first}
        manager = call(boss, 'POST', '/api/user', new)['id']
        call(boss, 'POST', '/api/user', new)
        call(boss, 'POST', '/api/user', dict(new, username='lemah', password=short))
        call(boss, 'POST', '/api/user', dict(new, username='umum', password='PASS' + 'WORD1'))
        other = call(boss, 'POST', '/api/user', {'username': 'biasa', 'password': first, 'role_id': None})['id']
        call(boss, 'GET', '/api/users')
        call(boss, 'GET', f'/api/user/{manager}')
        call(boss, 'GET', '/api/user/999')
        call(boss, 'PUT', f'/api/user/{other}', {'phone': '0812', 'full_name': 'Ganti', 'password': second})
        call(boss, 'PUT', f'/api/user/{other}', {'password': short})
        call(boss, 'PUT', '/api/user/999', {'phone': '1'})
        call(boss, 'DELETE', '/api/user/1')
        call(boss, 'DELETE', '/api/user/999')
        call(boss, 'PUT', f'/api/role/{role}', {'description': 'baru'})
        call(boss, 'PUT', '/api/role/999', {'name': 'x'})
        call(boss, 'DELETE', '/api/role/999')
        call(boss, 'DELETE', '/api/role/1')

        limited = login('kelola', first)
        call(limited, 'GET', '/api/users')
        call(limited, 'POST', '/api/role', {'name': 'Lebih', 'permissions': ['delete_onu']})
        call(limited, 'POST', '/api/user', dict(new, username='naik', role_id=big))
        call(limited, 'PUT', '/api/user/1', {'password': second})
        call(limited, 'PUT', f'/api/user/{manager}', {'role_id': big})
        call(limited, 'DELETE', f'/api/role/{big}')

        plain = login('biasa', second)
        call(plain, 'GET', '/api/users', engine=False)  # tanpa izin: Python menolak dan mencatat
        call(boss, 'POST', '/api/role', {'name': 'tanpa header'}, extra={}, engine=False)

        db.execute('INSERT INTO technician_areas(user_id, node_type, node_id, role) VALUES (?, ?, 1, ?)',
                   (other, 'olt', 'primary'))
        db.commit()
        call(boss, 'DELETE', f'/api/user/{other}')
        call(boss, 'DELETE', f'/api/role/{role}')

        call(boss, 'POST', '/api/profile', {'full_name': 'Admin Uji', 'theme': 'dark', 'language': 'en',
                                            'sidebar_name': 'NMS Uji'})
        call(boss, 'POST', '/api/profile', {'theme': 'ungu'}, engine=False)
        call(boss, 'POST', '/api/profile', {'password': admin_pw, 'current_password': wrong}, engine=False)
        call(boss, 'POST', '/api/profile', {'password': admin_pw, 'current_password': 'admin' + '123'})
        # hash buatan server ini harus diterima Python
        attempt = dict(zip(('username', 'password'), ('admin', admin_pw)))
        status, _, data = request(PY, 'POST', '/api/auth/login', body=attempt)
        assert status == 200, ('Python menolak sandi baru', port, status, data)
        rows = log_rows(db, mark)
        return out, rows, state(db)

    start = snapshot(db)
    python = run(PY)
    start.backup(db)
    rust = run(RS)
    for a, b in zip(python[0], rust[0]):
        assert a == b, ('jawaban beda', a, b)
    assert len(python[0]) == len(rust[0])
    assert python[1] == rust[1], ('log beda', [p for p in zip(python[1], rust[1]) if p[0] != p[1]][:5])
    assert python[2] == rust[2], ('isi database beda', python[2], rust[2])
    print(f'OK user/role/profil sama ({len(rust[0])} jawaban, {len(rust[1])} baris log, isi database)')


def seed_olts(db):
    """OLT, ONU, kartu, fan, uplink, dan riwayat status untuk halaman baca."""
    def insert(table, **values):
        for column, kind, notnull, default in [(r[1], r[2].upper(), r[3], r[4])
                                               for r in db.execute(f'PRAGMA table_info({table})')]:
            if notnull and default is None and column not in values and column != 'id':
                values[column] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        names = ', '.join(values)
        marks = ', '.join('?' * len(values))
        return db.execute(f'INSERT INTO {table} ({names}) VALUES ({marks})', list(values.values())).lastrowid

    ago = lambda **kw: (datetime.now(timezone.utc) - timedelta(**kw)).strftime('%Y-%m-%d %H:%M:%S.%f')
    first = insert('olts', id=901, name='OLT A', ip_address='10.0.0.1', vendor='zte', model='ZXA10 C320',
                   is_online=1, temperature=41.5, last_sync='2026-12-01 10:00:00.000000', uptime=99,
                   polling_interval=0, connection_status='connected', snmp_status='connected')
    insert('olts', id=902, name='OLT B', ip_address='10.0.0.2', vendor='', model='', is_online=0)
    states = ['online'] * 5 + ['los', 'los', 'dyinggasp', 'offline', 'aneh']
    for i, status in enumerate(states, 1):
        onu = insert('onus', olt_id=first, name=f'onu{i}', status=status, frame=1, slot=1, port=1, onu_id=i)
        if i <= 4:
            insert('onu_status_history', onu_id=onu, olt_id=first, created_at=ago(hours=i, minutes=20),
                   old_status='online' if i % 2 else 'los', new_status='los' if i % 2 else 'online')
    insert('fans', olt_id=first, fan_number=1, status='online', rpm=3000, speed_level='Standard')
    insert('olt_cards', olt_id=first, slot=1, card_type='GTGH', status='InService', total_ports=16,
           ports_up=3, temperature=38.0)
    insert('olt_uplinks', olt_id=first)
    seed_onu_details(db, insert, ago, first)
    insert('roles', id=950, name='Teknisi uji', permissions='view_onus, receive_alerts')
    db.execute("UPDATE users SET role_id = 950, is_super_admin = 0, must_change_password = 0 "
               "WHERE username = 'kelola'")
    insert('users', full_name='Tek', username='tek-uji', password_hash='-', role_id=950,
           is_super_admin=0, phone='08')
    db.commit()


def seed_onu_details(db, insert, ago, olt):
    """Sinyal, serial, teknisi, ODP, anomali, kartu dan port untuk daftar Semua ONU."""
    onus = [r[0] for r in db.execute('SELECT id FROM onus WHERE olt_id = ? ORDER BY id', (olt,))]
    signals = [-18.5, -21.0, -26.2, -27.9, -30.1, None, -101.0, -24.99, -25.0, None]
    serials = ['ZTEG0001', 'zteg0002', 'FHTT0003', 'HWTC0004', 'ALCL0005', 'ABCD0006',
               'ZTEG0007', 'HWTC0008', '', 'XPON0010']
    for n, (onu, rx, sn) in enumerate(zip(onus, signals, serials)):
        db.execute('UPDATE onus SET onu_rx_power = ?, rx_power = ?, serial_number = ?, description = ?, '
                   'pppoe = ?, actual_type = ?, distance = ?, port = ?, last_seen = ?, last_online = ? '
                   'WHERE id = ?', (rx, None if rx is None else rx - 1.5, sn, f'rumah {10 - n}',
                                    f'user{n:02d}@net', f'F60{n}', 100 + n * 7, 1 + n % 3,
                                    ago(minutes=n), '2026-12-01 10:00:00.000000', onu))
    tech = db.execute("SELECT id FROM users WHERE username = 'kelola'").fetchone()[0]
    db.execute('UPDATE onus SET technician_id = ? WHERE id = ?', (tech, onus[0]))
    odp = insert('ftth_odp', name='ODP Uji')
    insert('ftth_odp_port', odp_id=odp, port_number=3, onu_id=onus[1], customer_name='Budi',
           customer_phone='0800')
    insert('onu_anomaly', onu_id=onus[2], olt_id=olt, metric='onu_rx', baseline=-20.0,
           current=-26.0, delta=6.0, detected_at='2026-12-01 10:00:00.000000')
    insert('olt_pon_ports', olt_id=olt, port_number=1, port_name='gpon-olt_1/1/1')
    insert('olt_cards', olt_id=olt, slot=3, card_type='SMXA', status='InService', total_ports=0)


ONU_QUERIES = [
    '', 'page=2&page_size=3', 'page=99', 'page_size=500', 'olt=901', 'olt=902', 'olt=12345',
    'olt=901&pon=1/1/2', 'olt=901&pon=slot/1', 'olt=901&pon=ngawur', 'pon=1/1/2',
    'status=online', 'status=problem', 'status=aneh',
    'signal=green', 'signal=yellow', 'signal=red', 'signal=na', 'signal=los_na', 'signal=anomaly',
    'signal=ungu', 'vendor=zte', 'vendor=huawei', 'vendor=other',
    'search=ONU1', 'search=rumah+3', 'search=olt+a', 'search=user0', 'search=tidak-ada', 'search=%25',
    'sort_by=name', 'sort_by=name&sort_dir=desc', 'sort_by=rx_onu', 'sort_by=rx_onu&sort_dir=desc',
    'sort_by=distance&sort_dir=desc&page_size=4', 'sort_by=description', 'sort_by=status',
    'sort_by=status&sort_dir=desc', 'sort_by=sn', 'sort_by=ngawur',
    'olt=901&status=los&vendor=zte&signal=red&search=onu',
]


ENV_FILE = None


def seed_olt_detail(db, env):
    global ENV_FILE
    ENV_FILE = Path(env['NMS_DATA_DIR']) / '.env'
    """Data halaman detail OLT, termasuk kredensial terenkripsi seperti buatan Python."""
    import hashlib
    from cryptography.fernet import Fernet
    secret = next(line.split('=', 1)[1] for line in (Path(env['NMS_DATA_DIR']) / '.env').read_text().splitlines()
                  if line.startswith('SECRET_KEY='))
    box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.strip().encode()).digest()))
    seal = lambda text: box.encrypt(text.encode()).decode()
    community = '-'.join(['uji', 'komunitas'])
    db.execute('UPDATE olts SET snmp_community = ?, snmp_community_write = ?, cli_password = ?, '
               'cli_username = ?, web_port = 0 WHERE id = 901',
               (seal(community), community + '-tulis', seal(community), 'operator'))
    insert = lambda table, **v: db.execute(
        f"INSERT INTO {table} ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})", list(v.values()))
    insert('onu_types', olt_id=901, type_name='F660', pon_type='', max_tcont=8)
    insert('onu_types', olt_id=901, type_name='F601', pon_type='gpon', interfaces='eth_0/1')
    insert('onu_vlans', olt_id=901, vlan_id=200, vlan_name='', vlan_type='')
    insert('onu_vlans', olt_id=901, vlan_id=100, vlan_name='inet', vlan_type='L3')
    insert('wan_ip_profiles', olt_id=901, name='b', ip_address='DHCP', dns1='cvlan:100', dns2='pri:3')
    insert('wan_ip_profiles', olt_id=901, name='a', ip_address='10.1.1.2', netmask='255.255.255.0', dns2='8.8.8.8')
    for i, state in enumerate(('completed', 'error'), 1):
        insert('sync_jobs', job_id=f'kerja-{i}', olt_id=901, status=state, onu_count=i * 3, duration_seconds=1.5,
               started_at=f'2026-12-0{i} 10:00:00.000000', created_at=f'2026-12-0{i} 10:00:00.123456')
    db.commit()


OLT_PATHS = ('', '/pon-structure', '/onu-types-full', '/uplinks', '/vlans/db', '/wan-ip-profiles',
             '/sync-history', '/onu-status-history', '/onu-status-history?status=los&limit=1',
             '/onu-status-history?status=all&limit=0')


def olt_tests(db, env):
    seed_olt_detail(db, env)

    def session(user, password):
        status, headers, data = request(PY, 'POST', '/api/auth/login', body={'username': user, 'password': password})
        assert status == 200, (user, data)
        return headers['set-cookie'].split(';')[0]

    from werkzeug.security import generate_password_hash
    viewer_password = '-'.join(['uji', 'lihat', 'saja'])
    db.execute("UPDATE users SET password_hash = ? WHERE username = 'kelola'",
               (generate_password_hash(viewer_password),))
    db.commit()
    cookies = [session('admin', '-'.join(['uji', 'admin', 'baru'])), session('kelola', viewer_password)]
    checked = 0
    for cookie in cookies:
        for olt in (901, 902, 999):
            for tail in OLT_PATHS:
                path = f'/api/olt/{olt}{tail}'
                ps, _, pb = request(PY, 'GET', path, cookie)
                rs, rh, rb = request(RS, 'GET', path, cookie)
                assert (ps, json.loads(pb)) == (rs, json.loads(rb)), (path, ps, rs, pb[:600], rb[:600])
                assert rh.get('x-nms-engine') == 'rust', (path, 'tidak dilayani Rust')
                checked += 1
    print(f'OK sama detail OLT ({checked} permintaan, dengan dan tanpa izin kelola)')


def ftth_tests(db):
    from cryptography.fernet import Fernet

    """Topologi kecil bertingkat (OTB → ODC/JC → ODP → ODP) plus alert dan pemeliharaan."""
    def insert(table, **v):
        columns = {r[1]: r for r in db.execute(f'PRAGMA table_info({table})')}
        for name, (_, _, kind, required, default, key) in columns.items():
            if required and not key and default is None and name not in v:
                v[name] = 0
        return db.execute(f"INSERT INTO {table} ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                          list(v.values())).lastrowid

    at = '2026-12-01 10:00:00.000000'
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    pon = insert('ftth_pon_port', olt_id=901, frame=1, slot=2, port=3, pon_name='', created_at=at)
    otb = insert('ftth_otb', name='OTB A', olt_id=901, total_cores=24, feed_source='pon')
    joint = insert('ftth_jc', name='JC A', parent_type='otb', parent_id=otb, closure_type='')
    insert('ftth_jc', name='JC PON', parent_type='pon', parent_id=pon)
    odc = insert('ftth_odc', name='ODC B', otb_id=otb, feed_source='otb', total_cores=12,
                 cable_length_meters=1234.5, cable_attenuation_per_km=None, installed_at='2026-01-02')
    insert('ftth_odc', name='ODC JC', feed_source='jc', jc_id=joint, total_cores=0)
    odp = insert('ftth_odp', name='ODP C', odc_id=odc, feed_source='odc', total_ports=8)
    insert('ftth_odp', name='ODP JC', feed_source='jc', jc_id=joint, total_ports=4)
    first = insert('ftth_odp_port', odp_id=odp, port_number=1, onu_id=onu, status='used', feed_source='direct',
                   cable_length_meters=80)
    second = insert('ftth_odp_port', odp_id=odp, port_number=2, status='available', feed_source='jc', jc_id=joint)
    for name, parent in (('ODP Z', first), ('ODP D', second)):
        insert('ftth_odp', name=name, feed_source='odp', parent_odp_port_id=parent, total_ports=8)
    insert('ftth_jc', name='JC dari port', parent_type='odp_port', parent_id=first)
    insert('ftth_jc', name='JC di ODC', parent_type='odc', parent_id=odc)
    insert('ftth_jc_splice', jc_id=joint, core_in=1, core_out=2, label='biru', created_at=at)
    core = insert('ftth_fiber_core', owner_type='otb', owner_id=otb, core_number=1, status='used', updated_at=at)
    insert('ftth_core_assignment_history', core_id=core, action='assigned', new_status='used', created_at=at)
    insert('ftth_fiber_path', from_type='otb', from_id=otb, to_type='odc', to_id=odc,
           coordinates='[[-6.2, 106.8], [-6.3, 106.9]]', path_type='manual')
    for i, (kind, olt, one) in enumerate((('offline', 901, onu), ('los', None, onu), ('rx_power', 902, None))):
        insert('alert_history', alert_type=kind, olt_id=olt, onu_id=one, last_value=str(i),
               last_alert_at=f'2026-12-0{i + 1} 10:00:00.000000')
    for olt, kind, node, start, end in ((901, '', None, '2020-01-01', '2099-01-01'),
                                        (None, 'odc', odc, '2020-01-02', '2020-01-03'),
                                        (None, 'odp', 99999, '2019-01-01', '2019-01-02')):
        insert('maintenance_windows', olt_id=olt, node_type=kind, node_id=node, start_time=start + ' 00:00:00.000000',
               end_time=end + ' 00:00:00.000000', reason='uji', created_by='admin', created_at=at)
    incident = insert('incidents', node_type='odp', node_id=odp, status='open')
    assert incident
    for category, read, resolved, roles, target in (
            ('los', 0, 0, '', None), ('down_detector', 1, 0, '950', None), ('unconfig', 0, 0, '12', None),
            ('status', 0, 1, '', None), ('odp_outage', 0, 0, '', odp)):
        insert('notifications', category=category, title=category, message='uji', is_read=read, resolved=resolved,
               target_roles=roles, target_type='odp' if target else '', target_id=target, olt_id=901,
               acknowledged=0, created_at=f'2026-12-0{len(category) % 9 + 1} 1{read}:00:00.00000{roles[-1:] or 1}',
               severity='info')
    from datetime import datetime, timedelta, timezone
    ago = lambda **kw: (datetime.now(timezone.utc) - timedelta(**kw)).strftime('%Y-%m-%d %H:%M:%S.%f')
    for olt, one, state, when in ((901, None, 'offline', ago(days=3)), (901, None, 'online', ago(days=2, hours=20)),
                                  (901, None, 'offline', ago(days=1)), (901, None, 'online', ago(hours=23)),
                                  (902, None, 'offline', ago(days=40)), (901, onu, 'los', ago(days=2)),
                                  (901, onu, 'online', ago(days=1))):
        insert('uptime_log', olt_id=olt, onu_id=one, new_status=state, changed_at=when)
    # ONU yang masih mati, sejak sebelum rentang dan tanpa catatan pulih.
    dead = db.execute('SELECT id FROM onus WHERE id != ? ORDER BY id LIMIT 1', (onu,)).fetchone()[0]
    db.execute("UPDATE onus SET status = 'los' WHERE id = ?", (dead,))
    insert('uptime_log', olt_id=901, onu_id=dead, new_status='los', changed_at=ago(days=5))
    odp_port_onu = db.execute('SELECT onu_id FROM ftth_odp_port WHERE onu_id IS NOT NULL').fetchone()[0]
    db.execute('UPDATE ftth_odp SET latitude = -6.21, longitude = 106.8125 WHERE id = ?', (odp,))
    tech = db.execute("SELECT id FROM users WHERE username = 'tek-uji'").fetchone()[0]
    for kind, node in (('olt', 901), ('odp', odp), ('jc', 99999)):
        insert('technician_areas', user_id=tech, node_type=kind, node_id=node, role='primary', created_at=at)
    for i, state in enumerate(('open', 'resolved', 'merged', 'on_site'), 1):
        one = insert('incidents', node_type='odp', node_id=odp, node_name='ODP C', status=state, olt_id=901,
                     title=f'uji {i}', affected_onu_ids=json.dumps([odp_port_onu, onu, 999999]),
                     assigned_user_ids=f'{tech}, x,999999', opened_at=f'2026-12-0{i} 08:00:00.000000',
                     resolved_at=f'2026-12-0{i} 09:00:00.500000' if state == 'resolved' else None)
    insert('incident_logs', incident_id=one, username='', action='system', status='open', note='dibuat', photo='',
           created_at=at)
    full = db.execute('SELECT id, olt_id, frame, slot, port, onu_id FROM onus WHERE id = ?', (onu,)).fetchone()
    for minutes in (5, 90, 3000):
        insert('onu_rx_samples', onu_id=onu, olt_id=full[1], rx_dbm=-21.5, tx_dbm=2.1, onu_rx_dbm=None,
               polled_at=ago(minutes=minutes))
    for days in (1, 20, 60, 200):
        insert('onu_rx_hourly', onu_id=onu, olt_id=full[1], hour=ago(days=days), rx_min=-23, rx_avg=-22.25,
               rx_max=-21, samples=4)
    insert('onu_anomaly', onu_id=onu, olt_id=full[1], metric='rx', baseline=-20, current=-24, delta=-4,
           detected_at=at)
    insert('olt_pon_ports', id=7001, olt_id=full[1], port_number=1, port_name=f'gpon-olt_{full[2]}/{full[3]}/{full[4]}')
    db.commit()
    where = f'{full[1]}/{full[2]}/{full[4]}/{full[5]}'
    name = f'gpon-olt_{full[2]}/{full[3]}/{full[4]}'
    views = [f'/api/onu/{onu}/detail', '/api/onu/999999/detail', f'/api/onu/{onu}/rx-history',
             f'/api/onu/{onu}/rx-history?range=7D', f'/api/onu/{onu}/rx-history?range=30d',
             f'/api/onu/{onu}/rx-history?range=lain', '/api/onu/999999/rx-history', f'/api/onu/lookup/{where}',
             '/api/onu/lookup/901/1/99/99', f'/api/olt/{full[1]}/pon-port/7001/onus', '/api/olt/999/pon-port/7001/onus',
             f'/api/olt/{full[1]}/pon-port-by-name/{name}/onus', '/api/olt/901/pon-port-by-name/x/onus',
             '/api/customization/signal-filter', '/api/customization/rx-colors']
    key = next(line.split('=', 1)[1] for line in ENV_FILE.read_text().splitlines() if line.startswith('SECRET_KEY='))
    sealed = Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.strip().encode()).digest())).encrypt(b'uji').decode()
    core = insert('snmp_devices', name='Core', host='10.0.0.1', port=161, snmp_version='2c', community=sealed,
                  enabled=1, status='down', discovered_at=at, group_name='POP')
    child = insert('snmp_devices', name='Akses', host='10.0.0.2', enabled=1, status='', parent_id=core,
                   v3_auth_pass=sealed)
    insert('snmp_devices', name='Mati', host='10.0.0.3', enabled=0, status='up')
    uplink = insert('snmp_ports', device_id=core, if_index=2, name='sfp1', admin_status='up', oper_status='down',
                    speed_mbps=1000, in_bps=123456789, out_bps=5, counter_at=at, sfp_info='{"type": "SFP+"}',
                    watched=1, ignored=0, deleted=0, dom_rx_dbm=-3.5, dom_rx_loss=0, status_changed_at=at)
    other = insert('snmp_ports', device_id=core, if_index=1, name='ether1', admin_status='up', oper_status='up',
                   sfp_info='{"type": ""}', ignored=0, deleted=0)
    insert('snmp_ports', device_id=core, if_index=3, name='hilang', deleted=1, admin_status='up', ignored=0)
    far = insert('snmp_ports', device_id=child, if_index=9, name='uplink-far', deleted=0, ignored=1)
    insert('snmp_sensors', device_id=core, kind='temperature', key='1', name='', value=40.5, unit='C', updated_at=at)
    insert('snmp_sensors', device_id=core, kind='cpu', key='0', name='CPU', value=12, unit='%')
    insert('snmp_events', device_id=core, kind='port_down', severity='warning', message='turun', port_id=uplink,
           created_at=at)
    insert('snmp_neighbors', device_id=core, port_id=uplink, local_if_index=2, protocol='lldp', remote_name='akses',
           remote_port='', remote_port_descr='deskripsi', remote_port_id=far, remote_device_id=child, last_seen=at)
    insert('snmp_neighbors', device_id=core, port_id=other, local_if_index=1, protocol='cdp', remote_name='luar',
           remote_port='', remote_port_descr='deskripsi')
    for metric in ('cpu:0', 'memory:1'):
        insert('snmp_samples_hourly', device_id=core, metric=metric, hour=at, total=1, count=1)
    for enabled in (1, 0):
        insert('snmp_sensor_rules', device_id=core, metric='cpu:0', name='panas', op='gt', warn=70, crit=90,
               minutes=10, enabled=enabled, status='ok', status_since=at)
    for device, start, end in ((core, ago(days=1), '2099-01-01 00:00:00.000000'),
                               (None, ago(days=9), ago(days=8)), (None, ago(hours=30), ago(hours=2)),
                               (424242, '2098-01-01 00:00:00.000000', '2099-01-01 00:00:00.000000')):
        insert('snmp_maintenance', device_id=device, start_time=start, end_time=end, reason='uji', created_by='admin')
    db.commit()
    views += [f'/api/snmp/devices{tail}' for tail in ('', f'/{core}', f'/{child}', '/999999', f'/{core}/metrics',
                                                       f'/{core}/rules', '/999999/rules')]
    views += ['/api/snmp/maintenance', f'/api/snmp/maintenance?device_id={core}']
    insert('system_config', key='wa_api_key', value='rahasia-uji')
    insert('system_config', key='smtp_password', value='')
    insert('system_config', key='gmaps_api_key_enc', value=sealed)
    mk = insert('mikrotik_devices', name='BRAS', host='10.0.0.9', api_password=sealed, api_ssl=0, enabled=1,
                health_at=at, last_polled_at=at, mem_used_pct=40, cpu_load=3)
    insert('mikrotik_devices', name='Cadangan', host='10.0.0.8', api_password='', enabled=0)
    insert('onu_link_states', onu_id=onu, mikrotik_id=mk, pppoe_user='pelanggan', session_up=1, rtt_ms=3,
           link_state='up', checked_at=at)
    for hours, event in ((2, 'down'), (1, 'up'), (24 * 20, 'down')):
        insert('pppoe_session_events', onu_id=onu, event=event, ip='10.1.1.1', pppoe_user='pelanggan', at=ago(hours=hours))
    insert('olt_config_backups', olt_id=full[1], config_text='x', config_size=1, backup_type='auto',
           status='success', created_at=at)
    db.execute('UPDATE onus SET latitude = -6.2, longitude = 106.8, map_locked = 1 WHERE id = ?', (onu,))
    db.commit()
    views += ['/api/system-config', '/api/action-logs/verify', '/api/mikrotik', '/api/mikrotik/link-state',
              f'/api/onu/{onu}/link-state', '/api/onu/999999/link-state', f'/api/onu/{onu}/pppoe-events',
              f'/api/onu/{onu}/pppoe-events?days=30', f'/api/olt/{full[1]}/backups', '/api/olt/999999/backups',
              '/api/ftth/map-config', '/api/ftth/map/onu-pins']
    db.execute("UPDATE olts SET cli_username = 'admin' WHERE id = ?", (full[1],))
    insert('olt_uplinks', olt_id=full[1], port_number=1, port_name='xgei_1/3/1', admin_status='up')
    insert('olt_uplinks', olt_id=full[1], port_number=2, port_name='', admin_status='up')
    for minutes, rx in ((10, 100.1234), (11, 50.5), (90, 7.25), (60 * 24 * 2, 1.5)):
        insert('traffic_logs', olt_id=full[1], port_type='pon', port_name='gpon-olt_1/1/1', rx_mbps=rx, tx_mbps=2,
               recorded_at=ago(minutes=minutes))
    for days in (1, 10):
        insert('traffic_log_hourly', olt_id=full[1], port_type='pon', port_name='gpon-olt_1/1/1', rx_mbps_avg=12.34567,
               tx_mbps_avg=1, hour_start=ago(days=days))
    for hours in (1, 5, 40):
        insert('metric_history', olt_id=full[1], onu_id=onu, metric_type='rx_power', value=-20.5,
               recorded_at=ago(hours=hours))
    insert('templates', name='Rumah', vendor='zte', model='F609', vlan=100, config='', created_at=at)
    insert('tr069_profiles', name='ACS', acs_url='http://acs', acs_username='u', acs_password=sealed,
           default_olt_id=full[1], vlan=10, vlan_mode='')
    insert('tr069_profiles', name='Kosong', acs_password='')
    for key, value in (('ztp_enabled', 'true'), ('ztp_vlans', '10, 20,x'), ('ztp_allowed_olts', str(full[1]))):
        insert('system_config', key=key, value=value)
    for tech, opened, acked, resolved, cause, status in (
            ('Budi', ago(days=3), ago(days=3, minutes=-12), ago(days=3, minutes=-95), 'fiber', 'resolved'),
            ('Budi', ago(days=2), None, ago(days=2, minutes=-31), 'power', 'resolved'),
            ('', ago(days=2), None, ago(days=1), '', 'resolved'), ('', ago(hours=9), None, None, 'aneh', 'open')):
        insert('incidents', node_type='odp', node_id=5, node_name='ODP-5', title='uji', status=status, cause=cause,
               opened_at=opened, acknowledged_at=acked, resolved_at=resolved, resolved_by=tech, peak_affected=4)
    db.commit()
    for n in range(1, 25):
        insert('ftth_otb_port', otb_id=otb, port_number=n, label='' if n % 2 else f'P{n}')
    for n, port_name in ((1, f'gpon-olt_{full[2]}/{full[3]}/{full[4]}'), (2, ''), (3, 'xgei_1/3/1')):
        insert('olt_pon_ports', olt_id=full[1], port_number=n, port_name=port_name, onu_count=n, onu_online=1)
    insert('ftth_pon_port', olt_id=full[1], frame=1, slot=1, port=9, pon_name=f'gpon-olt_{full[2]}/{full[3]}/{full[4]}')
    for vlan, label in ((200, 'dua'), (100, ''), (200, 'kembar')):
        insert('onu_vlans', olt_id=full[1], vlan_id=vlan, vlan_name=label)
    for kind, label in (('tcont', 'b'), ('tcont', 'A'), ('traffic', 't'), ('sla', 's'), ('lain', 'x')):
        insert('speed_profiles', olt_id=full[1], profile_type=kind, name=label)
    insert('olt_sync_status', olt_id=full[1], status='completed', progress=100, message='ok', onu_count=3,
           started_at=at, completed_at=at, duration_seconds=12.5, sync_type='full', triggered_by='admin')
    db.commit()
    port = 'olt_id=%d&port_name=gpon-olt_1/1/1' % full[1]
    views += ['/api/traffic/meta', '/api/metrics/history', f'/api/metrics/history?hours=72&onu_id={onu}',
              '/api/metrics/history?type=lain', '/api/template', '/api/tr069', '/api/ztp-config',
              '/api/incidents/report', '/api/incidents/report?days=2']
    views += [f'/api/traffic/history?{port}&period={p}' for p in ('1h', '1d', '7d', '30d', 'x')]
    paths = ['otb', 'odc', f'odc?otb_id={otb}', 'odp', f'odp?odc_id={odc}', f'odp/{odp}/ports', 'jc',
             f'cores/otb/{otb}', 'cores/salah/1', f'cores/{core}/history', 'cores/99999/history', 'paths',
             'available-onus', 'available-onus?olt_id=901', 'tree',
             'stats', 'pon']
    views += ['/api/search?q=', '/api/search?q=a']
    views += [f'/api/ftth/otb/{otb}/ports', f'/api/ftth/pon/real/{full[1]}', '/api/ftth/pon/real/901',
              f'/api/olt/{full[1]}/sync-status', '/api/olt/999999/sync-status', '/api/customization/columns',
              '/api/ztp-options', '/api/ftth/budget-settings', '/api/technician-areas/scope',
              '/api/alerts/history?page=99', '/api/alerts/history?type=%20offline%20&olt_id=0']
    return views + [f'/api/ftth/{p}' for p in paths] + [
        '/api/technician-areas', '/api/technician-areas/nodes', '/api/incidents', '/api/incidents?status=closed',
        '/api/incidents?status=all&limit=2', '/api/incidents?limit=0', f'/api/incidents/{one}',
        '/api/incidents/999999',
        '/api/alerts/history', '/api/alerts/history?page=2&per_page=1', '/api/alerts/history?type=los',
        '/api/alerts/history?olt_id=902', '/api/alert-rules', '/api/maintenance',
        '/api/notifications', '/api/notifications?unread=true&limit=2', '/api/notifications?type=alarm',
        '/api/notifications?type=unregister', '/api/notifications?type=general',
        f'/api/uptime/onu/{onu}', f'/api/uptime/onu/{onu}?range=1', '/api/uptime/olt/901',
        '/api/uptime/olt/901?range=2', '/api/uptime/olt/902', '/api/uptime/olt/903', f'/api/uptime/onu/{dead}', f'/api/uptime/onu/{dead}?range=3']


def search_tests(db):
    """Pencarian global: hasil Rust harus sama dengan Python (sejak perbaikan di nms-ztec320 PR #299)."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]

    def results(query):
        status, headers, data = request(RS, 'GET', '/api/search?q=' + query, cookie)
        assert status == 200 and headers.get('x-nms-engine') == 'rust', (query, status, data)
        status, _, old = request(PY, 'GET', '/api/search?q=' + query, cookie)
        assert status == 200 and json.loads(old) == json.loads(data), (query, old, data)
        return json.loads(data)['results']

    assert [o['name'] for o in results('odp%20c')['odps']] == ['ODP C']
    frame, slot, port, number = db.execute('SELECT frame, slot, port, onu_id FROM onus ORDER BY id LIMIT 1').fetchone()
    found = results(f'{frame}/{slot}/{port}:{number}')['onus']
    assert found and found[0]['type'] == 'onu', found
    assert results('tidakada') == {}
    assert results('ADMIN')['users'][0]['username'] == 'admin'
    print('OK pencarian global sama')


def api_tests(db):
    """REST API v1 (token), branding publik, daftar token, dan halaman SNMP tambahan."""
    import secrets
    from datetime import datetime, timedelta, timezone

    def add(table, **v):
        for _, name, _, required, default, key in db.execute(f'PRAGMA table_info({table})').fetchall():
            if required and not key and default is None and name not in v:
                v[name] = 0
        return db.execute(f"INSERT INTO {table} ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                          list(v.values())).lastrowid

    at = '2026-12-01 10:00:00.000000'
    admin = db.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]
    other = db.execute("SELECT id FROM users WHERE username = 'kelola'").fetchone()[0]
    tokens = {}
    for label, user, abilities, extra in (
            ('penuh', admin, '*', {}), ('teknisi', other, 'onus:read,olts:read,alerts:read', {}),
            ('olt', admin, 'olts:read', {}), ('cabut', admin, '*', {'revoked': 1}),
            ('lewat', admin, '*', {'expires_at': '2020-01-01 00:00:00.000000'})):
        tokens[label] = secrets.token_urlsafe(24)
        add('api_tokens', name=label, token_hash=hashlib.sha256(tokens[label].encode()).hexdigest(),
            prefix=tokens[label][:12], user_id=user, abilities=abilities, created_at=at,
            **{'revoked': 0, **extra})
    olt = db.execute('SELECT id FROM olts ORDER BY id LIMIT 1').fetchone()[0]
    onu = db.execute('SELECT id FROM onus WHERE olt_id = ? LIMIT 1', (olt,)).fetchone()[0]
    db.execute('UPDATE onus SET last_seen = ?, rx_power = -21.25 WHERE id = ?', (at, onu))
    db.execute("DELETE FROM system_config WHERE key = 'nms_logo_url'")
    add('system_config', key='nms_logo_url', value='/logo.png')

    device = add('snmp_devices', name='Sw', host='10.9.9.9', enabled=1, status='up')
    ports = [add('snmp_ports', device_id=device, if_index=i, name=f'ether{i}', deleted=0, ignored=0,
                 admin_status='up', oper_status='up', pvid=10 if i == 3 else None) for i in (3, 1, 2)]
    add('snmp_vlans', device_id=device, vlan=10, name='mgmt', egress='[1, 2, 7]', untagged='[2]')
    add('snmp_vlans', device_id=device, vlan=5, name='', egress='', untagged='')
    for vlan in (30, 20, 30):
        add('snmp_fdb', device_id=device, port_id=ports[0], vlan=vlan, mac=f'AA:BB:CC:00:00:{vlan}')
    add('snmp_wifi_radios', device_id=device, if_index=1, ssid='Net', freq=2412, clients=None, noise=-100, ccq=80)
    add('snmp_wifi_radios', device_id=device, if_index=8, ssid='', clients=4)
    link = db.execute('SELECT caller_id, onu_id FROM onu_link_states LIMIT 1').fetchone()
    db.execute("UPDATE onu_link_states SET caller_id = 'AA:11:22:33:44:55', checked_at = ?", (at,))
    assert link
    for mac, signal in (('aa:11:22:33:44:55', -60), ('FF:FF:FF:00:00:01', -75), ('FF:FF:FF:00:00:02', None)):
        add('snmp_wifi_clients', device_id=device, if_index=1, mac=mac, signal=signal, snr=20, tx_bps=1, rx_bps=2)
    now = datetime.now(timezone.utc)
    for minutes, metric, value in ((5, 'in', 100.0), (6, 'in', 101.3), (200, 'out', 2.25), (1430, 'in', 7.0)):
        add('snmp_samples', device_id=device, port_id=ports[1], metric=metric, value=value,
            ts=(now - timedelta(minutes=minutes)).strftime('%Y-%m-%d %H:%M:%S.%f'))
    db.commit()

    def get(port, path, token=None):
        headers = {'Authorization': 'Bearer ' + token} if token else None
        return request(port, 'GET', path, headers=headers)

    paths = ['/api/v1/onus', '/api/v1/onus?page=2&per_page=1', f'/api/v1/onus?olt_id={olt}&status=online',
             '/api/v1/onus?search=a&per_page=500', f'/api/v1/onus/{onu}', '/api/v1/olts', '/api/v1/alerts',
             '/api/v1/alerts?limit=1', '/api/v1/link-states']
    count = 0
    for label in ('penuh', 'teknisi'):  # teknisi: bukan super admin, tetap melihat semua OLT
        for path in paths:
            ps, _, pb = get(PY, path, tokens[label])
            rs, rh, rb = get(RS, path, tokens[label])
            assert (ps, json.loads(pb)) == (rs, json.loads(rb)), (label, path, ps, rs, pb[:600], rb[:600])
            assert rh.get('x-nms-engine') == 'rust', (label, path, ps)
            count += 1
    # Sejak nms-ztec320 PR #299 kedua rute ini tidak galat lagi di Python: harus sama.
    for path in (f'/api/v1/link-states?olt_id={olt}', f'/api/v1/olts/{olt}'):
        ps, _, pb = get(PY, path, tokens['penuh'])
        rs, rh, rb = get(RS, path, tokens['penuh'])
        assert (ps, json.loads(pb)) == (rs, json.loads(rb)) and rs == 200, (path, ps, rs, pb[:600], rb[:600])
        assert rh.get('x-nms-engine') == 'rust', path
    for label, path, status in (('cabut', '/api/v1/olts', 401), ('lewat', '/api/v1/olts', 401),
                                ('olt', '/api/v1/onus', 403), (None, '/api/v1/olts', 401),
                                ('penuh', '/api/v1/onus/999999', 404)):
        rs, rh, _ = get(RS, path, tokens.get(label))
        assert rs == status and rh.get('x-nms-engine') != 'rust', (label, path, rs)
    codes = [get(RS, '/api/v1/olts', tokens['olt'])[0] for _ in range(101)]
    assert codes[:100] == [200] * 100 and codes[100] == 429, codes[-3:]
    used = db.execute("SELECT last_used_at, last_used_ip FROM api_tokens WHERE name = 'olt'").fetchone()
    assert used[0] and used[1] == '127.0.0.1', used

    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    for path, use in [('/api/public/branding', None), ('/api/v1/tokens', cookie),
                      (f'/api/snmp/devices/{device}/vlans', cookie),
                      (f'/api/snmp/devices/{device}/wireless', cookie),
                      (f'/api/snmp/devices/{device}/sparks', cookie)]:
        ps, _, pb = request(PY, 'GET', path, use)
        rs, rh, rb = request(RS, 'GET', path, use)
        assert (ps, json.loads(pb)) == (rs, json.loads(rb)), (path, ps, rs, pb[:900], rb[:900])
        assert rh.get('x-nms-engine') == 'rust', path
        count += 1

    # Buat dan cabut token: token buatan Rust harus diterima Python.
    status, headers, body = request(RS, 'POST', '/api/v1/tokens', cookie,
                                    {'name': ' baru ', 'abilities': 'olts:read', 'expires_days': 3},
                                    {'X-Requested-With': 'XMLHttpRequest'})
    assert status == 200 and headers.get('x-nms-engine') == 'rust', (status, headers, body)
    made = json.loads(body)['data']
    assert status == 200 and headers.get('x-nms-engine') == 'rust' and made['name'] == 'baru', body
    assert len(made['token']) == 48 and made['expires_at'].endswith('Z'), made
    assert get(PY, '/api/v1/olts', made['token'])[0] == 200
    assert last_log(db)
    status, headers, body = request(RS, 'POST', f"/api/v1/tokens/{made['id']}/revoke", cookie, {},
                                    {'X-Requested-With': 'XMLHttpRequest'})
    assert status == 200 and headers.get('x-nms-engine') == 'rust', body
    assert get(PY, '/api/v1/olts', made['token'])[0] == 401
    print(f'OK API v1, branding, token, SNMP tambahan ({count} permintaan sama)')


def same_pages(db, paths, user='admin', secret=('uji', 'admin', 'baru')):
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': user, 'password': '-'.join(secret)})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    for path in paths:
        ps, _, pb = request(PY, 'GET', path, cookie)
        rs, rh, rb = request(RS, 'GET', path, cookie)
        assert (ps, json.loads(pb)) == (rs, json.loads(rb)), (path, ps, rs, pb[:900], rb[:900])
        assert rh.get('x-nms-engine') == 'rust', (path, 'tidak dilayani Rust')
    print(f'OK sama FTTH, alert, notifikasi, uptime, insiden, ONU, SNMP, sistem, trafik ({len(paths)} permintaan)')


def page_tests(db, source):
    """Halaman baca: isi jawaban harus sama persis."""
    seed_olts(db)
    images = source / 'instance'
    made = []
    for path in (images / 'olt_images' / '902.jpg', images / 'olt_model_images' / 'zte--zxa10-c320.png'):
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(b'uji')
            made.append(path)
    try:
        status, headers, data = request(PY, 'POST', '/api/auth/login',
                                        body={'username': 'admin', 'password': '-'.join(['uji', 'admin', 'baru'])})
        assert status == 200, data
        cookie = headers['set-cookie'].split(';')[0]
        def onu_same(query):
            path = '/api/all-onus?' + query
            ps, _, pb = request(PY, 'GET', path, cookie)
            rs, rh, rb = request(RS, 'GET', path, cookie)
            assert ps == rs == 200, (path, ps, rs, pb[:300])
            assert rh.get('x-nms-engine') == 'rust', (path, 'tidak dilayani Rust')
            a, b = json.loads(pb), json.loads(rb)
            for key in a:
                assert a[key] == b[key], (path, key, a[key], b[key])
            assert a.keys() == b.keys(), path

        for query in ONU_QUERIES:
            onu_same(query)
        db.execute("INSERT INTO system_config(key, value) VALUES ('rx_color_ranges', ?)", (json.dumps(
            [{'min': -22.5, 'max': 0, 'color': 'hijau'}, {'min': -27, 'max': -22.5, 'label': 'Tengah'}]),))
        db.commit()
        for query in ('', 'signal=hijau', 'signal=gray', 'olt=901&signal=hijau'):
            onu_same(query)
        db.execute("DELETE FROM system_config WHERE key = 'rx_color_ranges'")
        db.commit()
        print(f'OK sama /api/all-onus ({len(ONU_QUERIES) + 4} variasi)')
        time_keys = ('start', 'buckets')
        for path in ('/api/dashboard?nocache=1', '/api/technicians', '/api/dashboard/pulse',
                     '/api/dashboard/pulse?hours=3', '/api/dashboard/pulse?hours=500'):
            ps, _, pb = request(PY, 'GET', path, cookie)
            rs, rh, rb = request(RS, 'GET', path, cookie)
            assert ps == rs == 200, (path, ps, rs, pb[:300])
            assert rh.get('x-nms-engine') == 'rust', (path, 'tidak dilayani Rust')
            a, b = json.loads(pb), json.loads(rb)
            if 'buckets' in a:
                assert len(a['buckets']) == len(b['buckets']), path
                assert abs(datetime.fromisoformat(a['start']) - datetime.fromisoformat(b['start'])) < timedelta(minutes=2)
                for key in time_keys:
                    a.pop(key), b.pop(key)
            assert a == b, (path, a, b)
            print('OK sama', path)
    finally:
        for path in made:
            path.unlink()


def verify_chain(source, env):
    check = ('from app import app\nfrom audit_chain import verify_chain\n'
             'with app.app_context():\n    r = verify_chain()\n    print("CHAIN", r["verified"], r["detail"])')
    done = subprocess.run([sys.executable, '-c', check], cwd=source, env=env,
                          capture_output=True, text=True, timeout=120)
    assert 'CHAIN True' in done.stdout, (done.stdout, done.stderr[-2000:])
    print('OK rantai hash log aktivitas diverifikasi Python')

def ensure_alert_rule(source, env):
    """Pemantau alert Python membuat aturan bawaan di latar belakang. Bila itu terjadi di sela
    permintaan Python dan Rust, jawabannya berbeda; jadi aturan dibuat dulu di sini."""
    make = ('from app import app\nfrom models import db, AlertRule\n'
            'with app.app_context():\n    if not AlertRule.query.first():\n'
            "        db.session.add(AlertRule(name='Default Alert Rule'))\n        db.session.commit()")
    done = subprocess.run([sys.executable, '-c', make], cwd=source, env=env,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]


def traffic_tests(db, env):
    """Grafik trafik: riwayat sama persis; laju live dari agen SNMP tiruan sama (toleransi waktu)."""
    def item(data):
        size, start = data[1], 2
        if size & 0x80:
            start = 2 + (size & 0x7f)
            size = int.from_bytes(data[2:start], 'big')
        return data[:start + size], data[start:start + size], data[start + size:]

    def tlv(tag, body):
        size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, 'big')
        return bytes([tag]) + size + body

    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(('127.0.0.1', 0))
    # Soket kedua: jawaban harus berasal dari alamat yang ditanya.
    second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    second.bind(('127.0.0.2', agent.getsockname()[1]))
    moving, began = [False], time.time()

    def serve(agent):
        while True:
            try:
                packet, peer = agent.recvfrom(1500)
            except OSError:
                return
            version, _, rest = item(item(packet)[1])
            community, _, rest = item(rest)
            request_id, _, rest = item(item(rest)[1])
            rest = item(item(rest)[2])[2]
            name = item(item(item(rest)[1])[1])[0]
            # Bergerak: 1,25 juta byte/detik = 10 Mbps, apa pun jeda antar bacaan.
            count = 1000 + (int((time.time() - began) * 1_250_000) if moving[0] else 0)
            value = tlv(0x41, count.to_bytes(5, 'big'))
            pdu = tlv(0xa2, request_id + tlv(2, b'\0') + tlv(2, b'\0') + tlv(0x30, tlv(0x30, name + value)))
            agent.sendto(tlv(0x30, version + community + pdu), peer)

    for sock in (agent, second):
        threading.Thread(target=serve, args=(sock,), daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    olt, *old = db.execute('SELECT id, ip_address, snmp_port FROM olts ORDER BY id LIMIT 1').fetchone()
    db.execute("UPDATE olts SET ip_address = '127.0.0.1', snmp_port = ? WHERE id = ?",
               (agent.getsockname()[1], olt))
    logs = db.execute('SELECT COALESCE(MAX(id), 0) FROM traffic_logs').fetchone()[0]
    for table in ('olt_uplinks', 'olt_pon_ports'):
        db.execute(f'DELETE FROM {table} WHERE olt_id = ?', (olt,))
    db.execute("INSERT INTO olt_uplinks (olt_id, port_number, port_name) VALUES (?, 1, 'xgei_1/3/1')", (olt,))
    db.execute("INSERT INTO olt_pon_ports (olt_id, port_number, port_name) VALUES (?, 1, 'gpon-olt_1/1/1')", (olt,))
    at = lambda **ago: (datetime.now(timezone.utc) - timedelta(**ago)).strftime(
        '%Y-%m-%d %H:%M:%S.%f')
    for kind, name in (('pon', 'gpon-olt_1/1/1'), ('uplink', 'xgei_1/3/1')):
        for minutes, rx in ((5, 12.3456), (200, 3), (60 * 40, 8)):
            db.execute('INSERT INTO traffic_logs (olt_id, port_type, port_name, rx_mbps, tx_mbps, recorded_at)'
                       ' VALUES (?, ?, ?, ?, 2.5, ?)', (olt, kind, name, rx, at(minutes=minutes)))
    db.commit()
    base = db.execute('SELECT MAX(id) FROM traffic_logs').fetchone()[0]

    def get(port, path):
        status, headers, data = request(port, 'GET', path, cookie)
        assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, path, data[:300])
        return json.loads(data)

    for kind in ('pon', 'uplink'):
        for period in ('1h', '6h', '1d', '3d', '7d', '30d', 'aneh'):
            path = f'/api/traffic/grid?olt_id={olt}&port_type={kind}&period={period}'
            got = [get(port, path) for port in (PY, RS)]
            assert got[0] == got[1], (path, got)
    # Counter diam -> laju nol -> nilai terakhir dari database.
    for kind, name in (('pon', 'gpon-olt_1/1/1'), ('uplink', 'xgei_1/3/1')):
        path = f'/api/traffic/live?olt_id={olt}&port_type={kind}&port_name={name}'
        got = [get(port, path) for port in (PY, RS)]
        for answer in got:
            answer.pop('ts')
        # Python menyimpan sampelnya dulu; Rust membaca sampel itu sebagai "terakhir".
        assert got[0] == got[1] and got[0]['rx_mbps'] > 0, (path, got)
    db.execute('DELETE FROM traffic_logs WHERE id > ?', (base,))
    db.commit()
    # Counter naik tiap dibaca -> laju dihitung, bukan dari database.
    # Alamat lain = cache counter baru, sehingga keduanya membaca dua kali.
    moving[0] = True
    db.execute("UPDATE olts SET ip_address = '127.0.0.2' WHERE id = ?", (olt,))
    db.commit()
    time.sleep(11)  # lewati cache hasil (5 dan 10 detik)
    for kind in ('pon', 'uplink'):
        path = f'/api/traffic/grid?olt_id={olt}&port_type={kind}&period=live'
        got = []
        for port in (PY, RS):
            got.append(get(port, path))
            time.sleep(11)
        cards = [g['cards'][0] for g in got]
        for card in cards:
            now = card['points'].pop()
            assert (now['rx'], now['tx']) == (card['current_rx'], card['current_tx']), card
        assert cards[0]['points'] == cards[1]['points'], (path, got)
        for key in ('current_rx', 'current_tx'):
            assert all(8 <= card[key] <= 12 for card in cards), (path, got)
    saved = db.execute('SELECT COUNT(*) FROM traffic_logs WHERE id > ?', (base,)).fetchone()[0]
    assert saved == 0, saved
    for table in ('olt_uplinks', 'olt_pon_ports'):
        db.execute(f'DELETE FROM {table} WHERE olt_id = ?', (olt,))
    db.execute('DELETE FROM traffic_logs WHERE id > ?', (logs,))
    db.execute('UPDATE olts SET ip_address = ?, snmp_port = ? WHERE id = ?', (*old, olt))
    db.commit()
    agent.close()
    second.close()
    print('OK sama grafik trafik')


def upload_tests(db, env):
    """Unggah foto FTTH/insiden dan arsip log: jawaban, berkas, dan baris sama dengan Python."""
    import gzip
    instance = Path(env['NMS_INSTANCE_DIR'])
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    status, _, data = request(PY, 'POST', '/api/ftth/odp', cookie, body={'name': 'Foto Uji'}, headers={'X-Requested-With': 'x'})
    node = db.execute("SELECT id FROM ftth_odp WHERE name = 'Foto Uji'").fetchone()[0]
    db.execute("INSERT INTO incidents (id, title, status, cause, category, node_type, node_id, node_name, "
               "affected_count, peak_affected, affected_onu_ids, assigned_user_ids, acknowledged_by, "
               "resolved_by, resolution_note, escalation_level, opened_at) VALUES (9101, 'uji', 'open', 'x', 'x', "
               "'odp', 1, 'ODP', 1, 1, '[]', '', '', '', '', 0, '2026-01-02 03:04:05.000000')")
    db.commit()
    png, jpg = b'\x89PNG\r\n\x1a\nuji', b'\xff\xd8\xffuji'

    def post(port, path, field='photo', filename='a.png', content=png, note=None):
        parts = []
        if field:
            parts.append(f'--B\r\nContent-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
                         'Content-Type: application/octet-stream\r\n\r\n'.encode() + content + b'\r\n')
        if note is not None:
            parts.append(f'--B\r\nContent-Disposition: form-data; name="note"\r\n\r\n{note}\r\n'.encode())
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
        conn.request('POST', path, body=b''.join(parts) + b'--B--\r\n', headers={
            'Cookie': cookie, 'X-Requested-With': 'x', 'Content-Type': 'multipart/form-data; boundary=B'})
        res = conn.getresponse()
        body = res.read()
        assert port == PY or res.headers.get('x-nms-engine') == 'rust', (path, res.status, body[:300])
        conn.close()
        return res.status, json.loads(body)

    cases = [
        (f'/api/ftth/photos/odp/{node}', {}), (f'/api/ftth/photos/odp/{node}', {'content': jpg}),
        (f'/api/ftth/photos/odp/{node}', {'content': b'teks'}), (f'/api/ftth/photos/odp/{node}', {'field': None}),
        ('/api/ftth/photos/odp/999999', {}),
        ('/api/incidents/9101/photos', {'note': ' tiang miring '}),
        ('/api/incidents/9101/photos', {'filename': 'x.JPEG', 'content': jpg}),
        ('/api/incidents/9101/photos', {'filename': 'x.gif'}), ('/api/incidents/9101/photos', {'filename': 'x.jpg'}),
        ('/api/incidents/9101/photos', {'field': None, 'note': 'a'}), ('/api/incidents/999999/photos', {}),
    ]
    folders = [instance / 'ftth_photos' / 'odp' / str(node), instance / 'incident_photos' / '9101']
    mark = db.execute('SELECT COALESCE(MAX(id), 0) FROM action_logs').fetchone()[0]
    got = []
    for port in (PY, RS):
        for folder in folders:
            shutil.rmtree(folder, ignore_errors=True)
        db.execute('DELETE FROM incident_logs WHERE incident_id = 9101')
        db.execute('DELETE FROM action_logs WHERE id > ?', (mark,))
        db.commit()
        answers = []
        for path, options in cases:
            status, body = post(port, path, **options)
            for photo in body.get('photos', []):
                assert photo['url'].endswith(photo['name']) and photo['mtime'] > 0, photo
            if 'photos' in body:
                body['photos'] = sorted(p['size'] for p in body['photos'])
            if body.get('photo'):
                body['photo'] = re.sub('[0-9a-f]{32}', 'N', body['photo'])
            answers.append((status, body))
        files = [sorted((len(f.name), f.suffix, f.read_bytes()) for f in folder.iterdir()) for folder in folders]
        logs = [(r[0], r[1], r[2], re.sub('[0-9a-f]{32}', 'N', r[3])) for r in db.execute(
            'SELECT username, action, note, photo FROM incident_logs WHERE incident_id = 9101 ORDER BY id')]
        notes = [(r[0], r[1], r[2], len(r[3])) for r in db.execute(
            'SELECT action, category, target, detail FROM action_logs WHERE id > ? ORDER BY id', (mark,))]
        db.commit()
        got.append((answers, files, logs, notes))
    assert got[0] == got[1], got
    assert [a[0] for a in got[1][0]] == [200, 200, 400, 400, 404, 200, 200, 400, 400, 400, 404], got[1][0]
    for folder in folders:
        shutil.rmtree(folder, ignore_errors=True)
    db.execute('DELETE FROM incident_logs WHERE incident_id = 9101')
    db.execute('DELETE FROM incidents WHERE id = 9101')
    db.execute('DELETE FROM ftth_odp WHERE id = ?', (node,))
    db.execute('DELETE FROM action_logs WHERE id > ?', (mark,))
    db.commit()

    # Arsip log: isi berkas, baris tersisa, dan ujung rantai.
    keep = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in ('action_logs', 'system_config')}
    for number in (1, 2):
        db.execute("INSERT INTO action_logs (username, action, category, target, detail, created_at, hash, prev_hash)"
                   " VALUES ('lama', 'uji', 'user', 't', 'é \"x\"', ?, ?, 'p')",
                   (f'2000-01-0{number} 00:00:00.000000', f'ujung{number}'))
    db.commit()
    seeded = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in keep}
    folder = Path(sys.argv[1]).resolve() / 'backend' / 'instance' / 'backups' / 'audit-log'

    def restore(state):
        for table, rows in state.items():
            db.execute(f'DELETE FROM {table}')
            for row in rows:
                db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(row))})', row)
        db.commit()

    got = []
    for port in (PY, RS):
        restore(seeded)
        shutil.rmtree(folder, ignore_errors=True)
        answers = []
        for _ in range(2):  # kedua kali: tidak ada yang lama lagi
            time.sleep(1.1)
            status, headers, data = request(port, 'POST', '/api/action-logs/archive', cookie,
                                            body={'days': 3000}, headers={'X-Requested-With': 'x'})
            assert status == 200 and (port == PY or headers.get('x-nms-engine') == 'rust'), (port, data[:300])
            answers.append(json.loads(re.sub(r'action_logs_[0-9-]+', 'A', data.decode())))
        archived = [json.loads(line) for f in folder.iterdir() for line in gzip.open(f, 'rt', encoding='utf-8')]
        tip = db.execute("SELECT value FROM system_config WHERE key = 'action_log_archive_tip'").fetchone()[0]
        old = db.execute("SELECT COUNT(*) FROM action_logs WHERE username = 'lama'").fetchone()[0]
        db.commit()
        got.append((answers, archived, tip, old))
    assert got[0] == got[1], got
    assert got[1][0][0]['archived'] == 2 and got[1][2] == 'ujung2' and got[1][3] == 0, got[1]
    restore(keep)
    shutil.rmtree(folder, ignore_errors=True)
    print('OK sama unggah foto dan arsip log')


def notify_tests(db, env):
    """Tes notifikasi: permintaan ke gateway tiruan dan jawabannya sama dengan Python."""
    import threading
    state = {'calls': [], 'status': 200, 'body': b''}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_any(self):
            raw = self.rfile.read(int(self.headers.get('content-length') or 0)).decode()
            kind = self.headers.get('content-type')
            if kind == 'application/json':
                raw = json.loads(raw)
            elif kind:
                raw = urllib.parse.parse_qsl(raw, keep_blank_values=True)
            heads = {h: self.headers.get(h) for h in (
                'authorization', 'apikey', 'x-api-key', 'd360-api-key', 'content-type', 'user-agent')}
            state['calls'].append((self.command, self.path, heads, raw))
            self.send_response(state['status'])
            self.send_header('Content-Length', str(len(state['body'])))
            self.end_headers()
            self.wfile.write(state['body'])

        do_GET = do_POST = handle_any

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{web.server_port}/x'
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    saved = [tuple(r) for r in db.execute('SELECT * FROM bot_config')]
    db.execute('DELETE FROM bot_config')
    db.commit()

    def both(path, body, engine=True):
        got = []
        for port in (PY, RS):
            state['calls'].clear()
            status, headers, data = request(port, 'POST', path, cookie, body, {'X-Requested-With': 'x'})
            if port == RS and engine:
                assert headers.get('x-nms-engine') == 'rust', (body, status, data[:300])
            got.append((status, json.loads(data), list(state['calls'])))
        assert got[0] == got[1], (body, got)
        return got[1]

    wa = '/api/bot-config/whatsapp/test'
    telegram = '/api/bot-config/telegram/test'
    both(telegram, None)
    db.execute("INSERT INTO bot_config (bot_type, enabled, chat_id) VALUES ('telegram', 1, '')")
    db.commit()
    both(telegram, None)
    both(wa, {})
    for name in ('fonnte', 'wablas', 'mpwa', 'starsender', 'onesender', 'ruangwa', 'whacenter', 'dripsender',
                 'woowa', 'kirimi', 'zenziva', 'waha', 'gowa', 'callmebot', 'greenapi', 'meta', '360dialog',
                 'wati', 'twilio', 'ultramsg', 'custom'):
        for key, sender, phone in (('kunci', '', '0812 3456'), ('u:p', '+62:dev 1', '+628999'), ('', 's', '12@g.us')):
            answer = both(wa, {'api_url': base, 'provider': name, 'api_key': key, 'sender': sender,
                               'phone_number': phone})
            assert len(answer[2]) == 1, (name, answer)
    body = {'api_url': base, 'provider': 'custom', 'api_key': 'kunci', 'phone_number': '0811, 0822'}
    assert len(both(wa, body)[2]) == 2
    assert len(both(wa, dict(body, provider='fonnte'))[2]) == 1
    both(wa, dict(body, phone_number=' , '))
    for status, reply in ((200, {'status': False, 'reason': 'kuota'}), (200, {'success': False, 'error': 'e'}),
                          (200, {'error': {'message': 'salah'}}), (201, {'detail': 'antre'}), (200, 'teks biasa'),
                          (401, {'message': 'ditolak'}), (500, '')):
        state['status'], state['body'] = status, (reply if isinstance(reply, str) else json.dumps(reply)).encode()
        both(wa, dict(body, phone_number='0811'))
    web.shutdown()
    web.server_close()
    db.execute('DELETE FROM bot_config')
    for row in saved:
        db.execute(f'INSERT INTO bot_config VALUES ({", ".join("?" * len(row))})', row)
    db.commit()


def import_tests(db, env):
    """Import CSV FTTH dan pratinjau bulk GenieACS: jawaban dan baris sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('ftth_pon_port', 'ftth_otb', 'ftth_odc', 'ftth_odp', 'ftth_odp_port')
    marks = {t: db.execute(f'SELECT COALESCE(MAX(id), 0) FROM {t}').fetchone()[0] for t in tables}
    text = '\r\n'.join((
        '=== PON PORTS ===', 'id,olt,f,s,p,pon,otb,core,desc', '1,OLT A,1,2,3,gpon-olt_1/2/3,Imp OTB,,ket', '',
        '=== OTB/ODF ===', 'h', '1,Imp OTB,,M,"Jl, A",-7.5,None,,"dua\nbaris"', '',
        '=== ODC ===', 'h', '1,Imp ODC,M,L,,112.25,Imp OTB,2,16,1:8,', 'pendek,saja', '',
        '=== ODP ===', 'h', '1,Imp ODP,M,L,-7,112,Imp ODC,3,4,1:4,d', '',
        '=== ODP PORTS ===', 'h', f'1,{marks["ftth_odp"] + 1},9,,Budi,0812,x,x,drop', '2,abc,1,,a,b,c,d,e',
        '3,0,1,,a,b,c,d,e')) + '\r\n'

    def upload(port, field, content):
        body = (f'--B\r\nContent-Disposition: form-data; name="{field}"; filename="a.csv"\r\n'
                'Content-Type: text/csv\r\n\r\n').encode() + content + b'\r\n--B--\r\n'
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
        conn.request('POST', '/api/ftth/import', body=body, headers={
            'Cookie': cookie, 'X-Requested-With': 'x', 'Content-Type': 'multipart/form-data; boundary=B'})
        res = conn.getresponse()
        answer = res.read()
        assert port == PY or res.headers.get('x-nms-engine') == 'rust', (res.status, answer[:300])
        conn.close()
        return res.status, json.loads(answer)

    got = []
    for port in (PY, RS):
        answers = [upload(port, 'file', text.encode()), upload(port, 'lain', b'x')]
        rows = {}
        for table in tables:
            names = [c[1] for c in db.execute(f'PRAGMA table_info({table})') if c[1] != 'created_at']
            rows[table] = [tuple(r) for r in db.execute(
                f'SELECT {", ".join(names)} FROM {table} WHERE id > ? ORDER BY id', (marks[table],))]
        got.append((answers, rows))
        for table in reversed(tables):
            db.execute(f'DELETE FROM {table} WHERE id > ?', (marks[table],))
        db.commit()
    assert got[0] == got[1], got
    assert got[1][0][0][1]['imported'] == {'pon_ports': 1, 'otbs': 1, 'odcs': 1, 'odps': 1, 'odp_ports': 1}, got[1][0]

    onus = [r[0] for r in db.execute('SELECT id FROM onus ORDER BY id LIMIT 3')]
    assert onus, 'perlu ONU uji'
    mark = db.execute('SELECT COALESCE(MAX(id), 0) FROM genieacs_device_map').fetchone()[0]
    for number, (onu, inform) in enumerate(zip(onus, ('2000-01-02 03:04:05.000000', '2999-01-02 03:04:05.120000', None))):
        db.execute("INSERT INTO genieacs_device_map (onu_id, device_id, match_method, pinned, last_inform) "
                   "VALUES (?, ?, 'serial', 0, ?)", (onu, f'uji-{number}', inform))
    db.commit()
    olt, model = db.execute('SELECT olt_id, COALESCE(NULLIF(actual_type, \'\'), onu_type) FROM onus WHERE id = ?',
                            (onus[0],)).fetchone()
    for body in ({}, {'filters': {}}, {'filters': {'status': 'all'}}, {'filters': {'status': ''}},
                 {'filters': {'onu_ids': onus[:2], 'status': 'all'}}, {'filters': {'olt_id': str(olt), 'status': 'all'}},
                 {'filters': {'model': model or 'x', 'status': 'all'}}, {'filters': {'status': 'offline'}}):
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'POST', '/api/genieacs/bulk/preview', cookie, body,
                                            {'X-Requested-With': 'x'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (body, status, data[:300])
            answers.append((status, json.loads(data)))
        assert answers[0] == answers[1], (body, answers)
    db.execute('DELETE FROM genieacs_device_map WHERE id > ?', (mark,))
    db.commit()


def mt_security_tests(db, env):
    """Ringkasan Keamanan MikroTik sama dengan Python untuk peristiwa, daftar firewall, dan alert."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('mikrotik_devices', 'mt_sec_events', 'mt_sec_alerts', 'mt_sec_audits', 'mt_sec_fw_seen',
              'mt_sec_state', 'onu_link_states', 'ip_info')
    saved = {t: [tuple(r) for r in db.execute(f'SELECT * FROM {t}')] for t in tables}
    provider = db.execute("SELECT value FROM system_config WHERE key = 'ip_lookup_provider'").fetchall()
    for table in tables:
        db.execute(f'DELETE FROM {table}')
    db.execute("DELETE FROM system_config WHERE key = 'ip_lookup_provider'")
    db.execute("INSERT INTO system_config (key, value) VALUES ('ip_lookup_provider', 'off')")

    def ago(hours):
        return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime('%Y-%m-%d %H:%M:%S.%f')

    def add(table, **row):
        names = ', '.join(f'"{k}"' for k in row)
        db.execute(f'INSERT INTO {table} ({names}) VALUES ({", ".join("?" * len(row))})', tuple(row.values()))

    for ident, name, ok in ((901, 'B-router', 1), (902, 'A-router', 0)):
        add('mikrotik_devices', id=ident, name=name, host=f'10.9.0.{ident - 900}', enabled=1, last_ok=ok,
            ping_enabled=0, api_user='x', api_password='', api_mode='api', api_port=8728, api_ssl=0)
    add('mt_sec_state', device_id=901, baseline_at=ago(48), last_read_at=ago(2), last_error='')
    for number in range(30):
        ip = ('8.8.8.8', '1.1.1.1', '192.168.1.5', '', '100.64.0.7')[number % 5 if number < 20 else 0]
        add('mt_sec_events', device_id=901 + number % 2, kind=('login_fail', 'login_ok', 'user_change')[number % 7 % 3],
            user=f'u{number % 11}', ip=ip, via='ssh' if number % 3 else '', by='', new_ip=number % 2,
            message=f'm{number}', created_at=ago(number), alerted=0)
    for number in range(40):
        add('mt_sec_fw_seen', device_id=901 + number % 2, list=('nms-portscan', 'nms-portscan-lan')[number % 3 % 2],
            address=('9.9.9.9', '192.168.1.5', '10.0.0.2', '8.8.4.4')[number % 4] + ('' if number < 4 else f'/{number}'), comment='' if number % 2 else 'c',
            first_seen=ago(50), last_seen=ago(number / 3), times=number % 3)
    add('onu_link_states', onu_id=db.execute('SELECT id FROM onus LIMIT 1').fetchone()[0], pppoe_ip='192.168.1.5',
        pppoe_user='budi@x', session_up=1, fail_count=0, link_state='up')
    for number, closed in enumerate((None, ago(1), None)):
        add('mt_sec_alerts', device_id=901 + number % 2, kind='bruteforce', key='8.8.8.8', severity='warning',
            count=number, detail='d', opened_at=ago(number * 30), last_seen_at=ago(1), closed_at=closed, ai_text=None)
    add('mt_sec_audits', device_id=902, at=ago(3), score=70, version='7.1', findings='[{"id": "a"}]', error=None)
    add('ip_info', ip='8.8.8.8', asn='AS15169', as_name='Google', as_domain='google.com', country_code='US',
        country='United States', region='', city='', error='', fetched_at=ago(1))
    db.commit()
    for query in ('', '?hours=720', '?hours=1', '?hours=0', '?device_id=901', '?device_id=902&hours=48'):
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', '/api/mikrotik/security' + query, cookie)
            assert port == PY or headers.get('x-nms-engine') == 'rust', (query, status, data[:300])
            answers.append((status, json.loads(data)))
        assert answers[0] == answers[1], (query, answers)
    body = answers[1][1]
    assert body['events'] and body['attackers'] and body['fw_lists'] and body['alerts'], body
    for table in tables:
        db.execute(f'DELETE FROM {table}')
        for row in saved[table]:
            db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(row))})', row)
    db.execute("DELETE FROM system_config WHERE key = 'ip_lookup_provider'")
    for (value,) in provider:
        db.execute("INSERT INTO system_config (key, value) VALUES ('ip_lookup_provider', ?)", (value,))
    db.commit()


def spa_tests(env):
    """Berkas frontend: status, isi, dan header sama dengan Python."""
    dist = Path(env['NMS_FRONTEND_DIST'])
    files = [str(f.relative_to(dist)) for f in sorted(dist.rglob('*')) if f.is_file()]
    assert len(files) > 20, 'frontend/dist kosong'
    names = ('content-type', 'content-length', 'content-disposition', 'cache-control', 'pragma', 'expires',
             'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy',
             'content-security-policy', 'strict-transport-security')
    wanted = ['/', '/dashboard', '/olt/3/onus', '/login?next=1']
    wanted += [f'/{f}' for f in files if f != 'manifest.webmanifest']
    for path in wanted:
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path, None, None, {'X-Forwarded-Proto': 'https'})
            assert port == PY or headers.get('x-nms-engine') == 'rust', (path, status)
            answers.append((status, data, {n: headers.get(n) for n in names}))
        assert answers[0] == answers[1], (path, answers[0][0], answers[1][0], answers[0][2], answers[1][2])
    # Tetap Python: berkas hilang, naik folder, dan rute Flask lain.
    for path in ('/assets/tidak-ada.js', '/assets/..%2F..%2Fbackend%2Fapp.py', '/assets',
                 '/static/tidak-ada.png', '/metrics', '/api/tidak-ada'):
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path)
            assert headers.get('x-nms-engine') != 'rust', path
            answers.append(status)
        assert answers[0] == answers[1], (path, answers)
    # Manifest dan healthcheck: isi sama, dijawab Rust.
    for path in ('/manifest.webmanifest', '/api/public/health'):
        answers = []
        for port in (PY, RS):
            status, headers, data = request(port, 'GET', path)
            assert port == PY or headers.get('x-nms-engine') == 'rust', (path, status, data[:300])
            answers.append((status, json.loads(data)))
        assert answers[0] == answers[1], (path, answers)


def acs_remote_tests(db, env, source):
    """Halaman ACS yang memanggil Native ACS (server tiruan): permintaan, jawaban, dan log sama."""
    import threading
    from datetime import datetime, timedelta, timezone
    state = {'calls': [], 'code': 200, 'body': None}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, body=None):
            if not self.path.startswith('/api/v1/sync/'):
                state['calls'].append((self.command, self.path, self.headers.get('authorization'), body))
            if self.path == '/api/v1/enrolment':
                good = {'policy': 'approve', 'pending': [{'device_key': 'X-1'}]}
            elif self.path == '/api/v1/status':
                good = {'version': '1.0', 'devices': 2}
            else:
                good = {'ok': True}
            data = json.dumps(good).encode() if state['body'] is None else state['body']
            self.send_response(404 if self.path.startswith('/api/v1/sync/') else state['code'])
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.answer()

        def do_POST(self):
            self.answer(json.loads(self.rfile.read(int(self.headers['content-length']))))

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    token = '-'.join(('token', 'acs', 'uji', 'yang', 'cukup', 'panjang'))
    encrypted = subprocess.run(
        [sys.executable, '-c', "from app import app\nfrom models import encrypt_field\n"
         f"with app.app_context(): print('HASIL=' + encrypt_field({token!r}))"],
        cwd=source, env=env, capture_output=True, text=True, check=True).stdout.split('HASIL=')[1].strip()
    tables = ('acs_devices', 'acs_tasks', 'acs_device_map', 'acs_config_change', 'system_config')
    saved = {n: db.execute(f'SELECT * FROM {n} ORDER BY id').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, notnull, default, _pk in db.execute(f'PRAGMA table_info({table})').fetchall():
            if notnull and default is None and name != 'id' and name not in values:
                values[name] = 0 if any(k in kind for k in ('INT', 'BOOL', 'FLOAT')) else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ago = lambda **k: (now - timedelta(**k)).strftime('%Y-%m-%d %H:%M:%S.%f')
    for n in tables[:-1]:
        db.execute(f'DELETE FROM {n}')
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    for i, (hours, maker) in enumerate(((0.2, 'ZTE'), (5, 'ZTE'), (300, 'HW'), (None, 'HW')), 1):
        add('acs_devices', id=i, device_key=f'K-{i}', manufacturer=maker, product_class='P',
            profile_key='' if i == 1 else 'zte', profile_status='ok',
            last_inform_at=None if hours is None else ago(hours=hours))
    add('acs_device_map', device_id=1, onu_id=onu, stale=1)
    for i, kind in enumerate(('failed', 'unknown', 'completed', 'queued', 'failed'), 1):
        add('acs_tasks', id=i, device_key='K-1', rpc='Reboot', status=kind, created_by='admin',
            created_at=ago(hours=1 if i < 5 else 24 * 8), finished_at=ago(hours=1) if i % 2 else None)
    add('acs_config_change', device_id=1, status='pending', created_at=ago(hours=1))
    db.commit()

    def configure(url, secret):
        db.execute("DELETE FROM system_config WHERE key IN ('acs_remote_url', 'acs_remote_token', 'acs_map_minutes')")
        for key, value in (('acs_remote_url', url), ('acs_remote_token', secret)):
            if value:
                add('system_config', key=key, value=value)
        db.commit()

    def both(method, path, body=None):
        out = []
        for port in (PY, RS):
            state['calls'] = []
            after = last_log(db)
            status, headers, data = request(port, method, path, cookie, body, {'X-Requested-With': 'x'} if method != 'GET' else None)
            log = log_rows(db, after)
            out.append((status, json.loads(data), state['calls'], log, headers.get('x-nms-engine')))
        assert out[0][:4] == out[1][:4], (method, path, body, out[0][:4], out[1][:4])
        return out[1][4]

    reads = ('/api/acs/overview', '/api/acs/settings', '/api/acs/enrolment')
    url = f'http://127.0.0.1:{web.server_address[1]}'
    configure('', '')
    for path in reads:
        assert both('GET', path) == 'rust', path
    configure(url, encrypted)
    for code, body in ((200, None), (500, None), (401, b'{}'), (403, b'{"error": "dilarang"}'), (404, b'bukan json')):
        state['code'], state['body'] = code, body
        for path in reads:
            assert both('GET', path) == 'rust', (path, code)
    for code, body in ((200, None), (409, b'{"error": "sudah ada"}'), (500, b'{}')):
        state['code'], state['body'] = code, body
        for action in ('approve', 'dismiss'):
            assert both('POST', f'/api/acs/enrolment/{action}', {'device_key': ' X-1 '}) == 'rust', (action, code)
    state['code'], state['body'] = 200, None
    both('POST', '/api/acs/enrolment/approve', {'device_key': ''})
    both('POST', '/api/acs/enrolment/hapus', {'device_key': 'X'})
    for value in (15, '20', 99999, -3, 'abc'):
        both('PUT', '/api/acs/settings', {'map_minutes': value})
    for table, rows_ in saved.items():
        db.execute(f'DELETE FROM {table}')
        for row in rows_:
            db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    web.shutdown()


def topology_tests(db):
    """Peta topologi: node, garis, jalur, dan penanda sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('snmp_devices', 'snmp_ports', 'snmp_arp', 'snmp_fdb', 'snmp_neighbors', 'snmp_olt_links',
              'snmp_sensor_rules', 'snmp_maintenance', 'olts')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    db.execute('PRAGMA foreign_keys = OFF')
    for name in tables:
        db.execute(f'DELETE FROM {name}')
    now = '2026-03-04 05:06:07.000000'
    for i, extra in enumerate((dict(name='Core', host='10.7.0.1', status='up', enabled=1, vendor='mikrotik'),
                               dict(name='Dist', host='10.7.0.2', status='down', enabled=1, parent_id=9601),
                               dict(name='Akses', host='10.7.0.3', status='up', enabled=0),
                               dict(name='Sendiri', host='10.7.0.4', status='up', enabled=1),
                               dict(name='Anak', host='10.7.0.5', status='up', enabled=1, parent_id=9604),
                               dict(name='Lepas', host='10.7.0.6', status='up', enabled=1)), 9601):
        add('snmp_devices', id=i, **extra)
    add('snmp_ports', id=9701, device_id=9601, if_index=1, name='sfp1', alias='ke dist', speed_mbps=1000,
        in_bps=123456789, out_bps=5, oper_status='up')
    add('snmp_ports', id=9702, device_id=9602, if_index=2, name='ether2', speed_mbps=0, oper_status='down')
    add('snmp_ports', id=9703, device_id=9602, if_index=3, name='ether3', speed_mbps=10000, in_bps=1,
        out_bps=2500000000, oper_status='up')
    nb = lambda i, dev, **kw: add('snmp_neighbors', id=i, device_id=dev, first_seen=now, last_seen=now, **kw)
    nb(1, 9601, protocol='lldp', local_if_index=1, port_id=9701, remote_name='Dist', remote_device_id=9602,
       remote_port_id=9702, remote_port='ether2')
    nb(2, 9602, protocol='mndp', local_if_index=2, port_id=9702, remote_name='Core', remote_device_id=9601,
       remote_port_id=9701)
    nb(3, 9602, protocol='cdp', local_if_index=2, port_id=9702, remote_name='Core', remote_device_id=9601,
       remote_port='sfp1')
    nb(4, 9602, protocol='lldp', local_if_index=3, port_id=9703, remote_name='  Tetangga ',
       remote_chassis='aa:bb:cc:dd:ee:01', remote_port='ge-0', remote_ip='10.7.9.9', remote_platform='X 1')
    nb(5, 9603, protocol='lldp', local_if_index=None, remote_name='', remote_chassis='',
       remote_ip='10.7.9.10', remote_port_descr='uplink')
    nb(6, 9999, protocol='lldp', local_if_index=1, remote_name='hantu')
    olts = [row[0] for row in db.execute('SELECT id FROM olts')]
    for i, (oid, online, ip) in enumerate(((9801, 1, '10.8.0.1'), (9802, 0, '10.8.0.2'), (9803, 1, '10.8.0.3'))):
        add('olts', id=oid, name=f'OLT {i}', ip_address=ip, is_online=online, vendor='zte',
            model='C320' if i else None, online_onu=3, total_onu=None)
    add('snmp_olt_links', id=9901, olt_id=9801, device_id=9601, port_id=9701)
    add('snmp_olt_links', id=9902, olt_id=9801, device_id=9602, port_id=None)
    add('snmp_olt_links', id=9903, olt_id=9802, device_id=4040, port_id=None)
    add('snmp_arp', id=1, device_id=9601, ip='10.8.0.3', mac='AA:00:00:00:00:03', last_seen=now)
    add('snmp_fdb', id=1, device_id=9604, port_id=9702, if_index=2, mac='aa:00:00:00:00:03',
        first_seen=now, last_seen=now)
    for i, (dev, kind, on) in enumerate(((9601, 'warning', 1), (9601, 'down', 1), (9601, 'down', 0),
                                         (9602, 'ok', 1)), 1):
        add('snmp_sensor_rules', id=i, device_id=dev, status=kind, enabled=on, name='r', metric='cpu:cpu')
    add('snmp_maintenance', id=1, device_id=9602, start_time='2000-01-01 00:00:00.000000',
        end_time='2999-01-01 00:00:00.000000')
    db.commit()
    paths = ['/api/snmp/topology'] + [f'/api/snmp/topology?device_id={i}' for i in (0, 9601, 9604, 9606, 12345)]
    size = 0
    for path in paths:
        a = request(PY, 'GET', path, cookie)
        b = request(RS, 'GET', path, cookie)
        assert b[1].get('x-nms-engine') == 'rust', (path, b[0], b[2][:500])
        x, y = json.loads(a[2]), json.loads(b[2])
        assert a[0] == b[0] == 200 and x == y, (path, json.dumps(x, sort_keys=True)[:900],
                                                json.dumps(y, sort_keys=True)[:900])
        size += len(x['nodes']) + len(x['links'])
    assert size > 30, size
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama topologi SNMP ({len(paths)} permintaan)')


def cloudflare_tests(db):
    """Cloudflare Tunnel: status, log, start/stop, dan penolakan konfigurasi sama.

    Pasang dan konfigurasi yang berhasil tidak diuji: keduanya mengubah sistem."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]

    def logs():
        return [tuple(r) for r in db.execute(
            "SELECT action, category, target, detail FROM action_logs WHERE action LIKE 'cf_%' ORDER BY id")]

    cases = [('GET', '/api/cloudflare/status', None), ('GET', '/api/cloudflare/logs', None),
             ('POST', '/api/cloudflare/start', {}), ('POST', '/api/cloudflare/stop', {}),
             ('POST', '/api/cloudflare/configure', {}),
             ('POST', '/api/cloudflare/configure', {'tunnel_token': 'x', 'domain': '  '})]
    for method, path, body in cases:
        seen = []
        for base in (PY, RS):
            before = len(logs())
            status, headers, raw = request(base, method, path, cookie, body=body, headers={'X-Requested-With': 'XMLHttpRequest'})
            answer = json.loads(raw)
            answer.pop('logs', None)
            seen.append((status, answer, logs()[before:]))
        assert headers.get('x-nms-engine') == 'rust', (path, headers)
        assert seen[0] == seen[1], (path, seen)
    print(f'OK sama Cloudflare Tunnel ({len(cases)} permintaan)')


def update_check_tests(env, source):
    """Cek update: dua aplikasi melihat repo git yang sama."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    # Python menjalankan git di folder kodenya; di server itu juga folder data Rust.
    gitdir = subprocess.run(['git', 'rev-parse', '--absolute-git-dir'], cwd=source,
                            capture_output=True, text=True, check=True).stdout.strip()
    link = Path(env['NMS_DATA_DIR']) / '.git'
    link.write_text(f'gitdir: {gitdir}\n')
    try:
        seen = []
        for base in (PY, RS):
            status, headers, raw = request(base, 'GET', '/api/system/update/check', cookie)
            seen.append((status, json.loads(raw)))
        assert headers.get('x-nms-engine') == 'rust', headers
        assert seen[0] == seen[1], seen
    finally:
        link.unlink()
    print(f"OK sama cek update (success={seen[0][1].get('success')})")


def genieacs_sync_tests(db):
    """Sinkron tautan ONU-GenieACS: jawaban, tabel tautan, dan log sama."""
    import threading
    state = {'docs': []}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            raw = json.dumps(state['docs']).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    config = db.execute("SELECT * FROM system_config WHERE key LIKE 'genieacs%'").fetchall()
    maps = db.execute('SELECT * FROM genieacs_device_map').fetchall()
    serials = [tuple(r) for r in db.execute('SELECT id, serial_number FROM onus ORDER BY id LIMIT 4')]
    ids = [r[0] for r in serials]
    assert len(ids) >= 1
    new = ['ZTEGSYNC0001', 'AABBCCDDEE10', 'HWTC90D5ADAA', 'ZTEGSYNC0004']
    for onu, serial in zip(ids, new):
        db.execute('UPDATE onus SET serial_number = ? WHERE id = ?', (serial, onu))
    db.execute("DELETE FROM system_config WHERE key LIKE 'genieacs%'")
    db.execute("INSERT INTO system_config (key, value) VALUES ('genieacs_nbi_url', ?)",
               (f'http://127.0.0.1:{web.server_address[1]}',))
    docs = [{'_id': 'A-1', '_props': {'SerialNumber': 'ztegsync0001', 'LastInform': '2026-01-02T03:04:05.123Z'}},
            {'_id': 'B-2-lain', 'MACAddress': 'aa:bb:cc:dd:ee:11', '_lastInform': '2026-01-02T10:00:00+07:00'},
            {'_id': '00-F670-4857544390D5ADAA', 'Device': {}}]

    def scenario(port, found, pinned):
        state['docs'] = found
        db.execute('DELETE FROM genieacs_device_map')
        # Baris lama: dipin, atau tautan otomatis yang sudah tidak cocok.
        db.execute("INSERT INTO genieacs_device_map (onu_id, device_id, match_method, pinned) VALUES (?, ?, 'manual', ?)",
                   (ids[-1], 'A-1', pinned))
        db.commit()
        mark = last_log(db)
        status, headers, data = request(port, 'POST', '/api/genieacs/sync', cookie, {}, {'X-Requested-With': 'uji'})
        if port == RS:
            assert headers.get('x-nms-engine') == 'rust', (status, data[:300])
        rows = [tuple(r) for r in db.execute(
            'SELECT onu_id, device_id, match_method, pinned, last_synced_at IS NULL, last_inform'
            ' FROM genieacs_device_map ORDER BY onu_id')]
        return status, json.loads(data), rows, log_rows(db, mark)

    for found, pinned in ((docs, 1), (docs, 0), ([], 0)):
        python, rust = scenario(PY, found, pinned), scenario(RS, found, pinned)
        assert python == rust, (python, rust)
    web.shutdown()
    web.server_close()
    for onu, serial in serials:
        db.execute('UPDATE onus SET serial_number = ? WHERE id = ?', (serial, onu))
    db.execute("DELETE FROM system_config WHERE key LIKE 'genieacs%'")
    db.execute('DELETE FROM genieacs_device_map')
    for table, rows in (('system_config', config), ('genieacs_device_map', maps)):
        for row in rows:
            db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print('OK sama sinkron GenieACS')


def logo_tests(db, env, source):
    """Unggah logo: berkas, ikon turunan (ukuran), setelan, dan log sama."""
    import shutil
    import struct
    import zlib

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))

    rows = b''.join(b'\0' + b'\x10\x60\xa0\xff' * 60 for _ in range(30))
    png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 60, 30, 8, 6, 0, 0, 0))
           + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    rust_static = env.get('NMS_STATIC_DIR') or Path(env['NMS_DATA_DIR']) / 'static'
    folders = {PY: Path(source) / 'static' / 'uploads', RS: Path(rust_static) / 'uploads'}
    backup = Path(tempfile.mkdtemp()) / 'uploads'
    existed = folders[PY].exists()
    if existed:
        shutil.copytree(folders[PY], backup)

    def send(port):
        # Folder bisa sama: kosongkan agar hasil sisi sebelumnya tidak ikut terhitung.
        shutil.rmtree(folders[port], ignore_errors=True)
        boundary = 'batas-uji'
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="logo"; filename="Logo.PNG"\r\n'
                'Content-Type: image/png\r\n\r\n').encode() + png + f'\r\n--{boundary}--\r\n'.encode()
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
        mark = last_log(db)
        conn.request('POST', '/api/profile/logo', body=body, headers={
            'Cookie': cookie, 'X-Requested-With': 'x', 'Content-Type': f'multipart/form-data; boundary={boundary}'})
        res = conn.getresponse()
        answer = json.loads(res.read())
        if port == RS:
            assert res.getheader('x-nms-engine') == 'rust', answer
        conn.close()
        answer['logo_url'] = answer.get('logo_url', '').split('?')[0]
        sizes = {}
        for path in sorted((folders[port] / 'pwa').glob('*.png')):
            sizes[path.name] = struct.unpack('>II', path.read_bytes()[16:24])
        icons = (folders[port] / 'pwa' / 'favicon.ico').read_bytes()
        count = struct.unpack('<H', icons[4:6])[0]
        saved = (folders[port] / 'company-logo.png').read_bytes() == png
        return res.status, answer, sizes, count, saved, log_rows(db, mark)

    python, rust = send(PY), send(RS)
    assert python == rust, (python, rust)
    shutil.rmtree(folders[RS], ignore_errors=True)
    shutil.rmtree(folders[PY], ignore_errors=True)
    if existed:
        shutil.copytree(backup, folders[PY])
    db.execute("DELETE FROM system_config WHERE key = 'nms_logo_url'")
    db.commit()
    print('OK sama unggah logo')


def acs_action_tests(db, env, source):
    """Perintah modem & pembatalan tugas (server ACS tiruan): permintaan, jawaban, salinan, dan log sama."""
    import threading
    from datetime import datetime, timedelta, timezone
    state = {'calls': [], 'task_code': 200, 'cr': 'sent'}

    def task(number, status):
        return {'id': number, 'device_key': 'K-1', 'rpc': 'Reboot', 'status': status, 'attempts': 0,
                'max_attempts': 3, 'priority': 0, 'payload': '{}', 'payload_encrypted': False,
                'idempotency_key': f'i-{number}', 'created_at': '2026-01-02 03:04:05', 'asing': 1}

    class Fake(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, code, data):
            raw = json.dumps(data).encode()
            self.send_response(code)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def note(self, body=None):
            state['calls'].append((self.command, self.path.split('&since=')[0], self.headers.get('authorization'), body))

        def do_GET(self):
            self.note()
            if self.path.startswith('/api/v1/sync/tasks'):
                return self.send(200, {'rows': [task(70, 'queued'), task(71, 'completed'), task(72, 'cancelled')],
                                       'server_time': '2026-01-02 03:04:05'})
            if self.path == '/api/v1/profiles/zte':
                return self.send(200, {'refresh': ['InternetGatewayDevice.DeviceInfo.', 'Device.X.', 5]})
            self.send(404, {'error': 'tidak ada'})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['content-length'])))
            if isinstance(body.get('idempotency_key'), str):
                body['idempotency_key'] = body['idempotency_key'].rsplit('-', 1)[0]
            for name in ('command_key', 'parameter_key'):
                command = body.get('request', {}).get(name)
                if command:
                    body['request'][name] = command.rsplit('-', 1)[0]
            self.note(body)
            if self.path.endswith('/connection-request'):
                return self.send(200, {'status': state['cr'], 'detail': 'ok'})
            if state['task_code'] != 200:
                return self.send(state['task_code'], {'error': 'ditolak uji'})
            self.send(200, {'id': 55, 'status': 'queued'})

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fake)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    token = '-'.join(('token', 'acs', 'uji', 'yang', 'cukup', 'panjang'))
    encrypted = subprocess.run(
        [sys.executable, '-c', "from app import app\nfrom models import encrypt_field\n"
         f"with app.app_context(): print('HASIL=' + encrypt_field({token!r}))"],
        cwd=source, env=env, capture_output=True, text=True, check=True).stdout.split('HASIL=')[1].strip()
    tables = ('acs_devices', 'acs_tasks', 'acs_device_map', 'acs_device_cr', 'acs_config_change',
              'onu_config_lock', 'acs_parameters', 'onu_config_owner', 'system_config')
    saved = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def restore(state_):
        for n, rows_ in state_.items():
            db.execute(f'DELETE FROM {n}')
            for row in rows_:
                db.execute(f"INSERT INTO {n} VALUES ({', '.join('?' * len(row))})", tuple(row))
        db.commit()

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})').fetchall():
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    stamp = (now - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S.%f')
    for n in tables[:-1]:
        db.execute(f'DELETE FROM {n}')
    db.execute("DELETE FROM system_config WHERE key LIKE 'acs_%'")
    for key, value in (('acs_remote_url', f'http://127.0.0.1:{web.server_address[1]}'), ('acs_remote_token', encrypted),
                       ('acs_sync_cursor', json.dumps({'tasks': {'since': '2026-01-01 00:00:00'}}))):
        add('system_config', key=key, value=value)
    onu = db.execute('SELECT id FROM onus ORDER BY id LIMIT 1').fetchone()[0]
    add('acs_devices', id=1, device_key='K-1', data_model='tr098', profile_key='zte')
    add('acs_devices', id=2, device_key='K-2')
    add('acs_device_map', device_id=1, onu_id=onu, confidence='exact', linked_at=stamp)
    add('acs_device_cr', device_id=1, username='cpe', password_enc=encrypted, updated_at=stamp)
    add('acs_tasks', id=9, device_key='K-1', rpc='Reboot', status='queued', idempotency_key='i-70', created_at=stamp)
    add('acs_tasks', id=8, device_key='K-1', rpc='Reboot', status='queued', created_at=stamp)
    lan = 'InternetGatewayDevice.LANDevice.1.'
    wan = 'InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.'
    ssid, phrase = lan + 'WLANConfiguration.1.SSID', lan + 'WLANConfiguration.1.' + ''.join(('Key', 'Pass', 'phrase'))
    for path, value, kind in ((ssid, 'lama', 'xsd:string'), (phrase, '', 'xsd:string'),
                              (lan + 'WLANConfiguration.1.Enable', '1', 'xsd:boolean'),
                              (lan + 'WLANConfiguration.1.Channel', '6', 'xsd:unsignedInt'),
                              (wan + '1.Username', 'u@uji', 'xsd:string'), (wan + '1.Enable', '1', 'xsd:boolean')):
        add('acs_parameters', device_id=1, path=path, value=value, xsd_type=kind, writable=1, updated_at=stamp)
    db.commit()
    seeded = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
    one, two = '/api/acs/devices/1', f'/api/onu/{onu}/acs'
    steps = [(True, f'{one}/action', {'action': 'refresh'}), (True, f'{one}/action', {'action': 'reboot'}),
             (True, f'{two}/action', {'action': 'factory_reset', 'confirm': 'FACTORY RESET'}),
             (False, f'{one}/action', {'action': 'factory_reset'}), (False, f'{one}/action', {'action': 'x'}),
             (False, '/api/acs/devices/9/action', {'action': 'reboot'}),
             (False, '/api/acs/devices/2/action', {'action': 'refresh'}),
             (True, f'{one}/tasks/8/cancel', None), (True, f'{two}/tasks/70/cancel', None),
             (False, '/api/acs/devices/2/tasks/8/cancel', None), (False, f'{two}/tasks/999/cancel', None)]

    def run(port):
        restore(seeded)
        out = []

        def go(native, path, body):
            mark = last_log(db)
            state['calls'].clear()
            status, headers, data = request(port, 'POST', path, cookie, body, {'X-Requested-With': 'x'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (path, body, status, data[:500])
            rows = db.execute('SELECT id, device_key, rpc, status, idempotency_key, created_at, payload_encrypted '
                              'FROM acs_tasks ORDER BY id').fetchall()
            out.append((path, body, status, json.loads(data), list(state['calls']), [tuple(r) for r in rows],
                        log_rows(db, mark)))

        for native, path, body in steps:
            go(native, path, body)
        yes, config = 'UBAH KONFIGURASI', f'{one}/config'
        change = [{'name': ssid, 'value': 'baru'}, {'name': phrase, 'value': '-'.join(('sandi', 'wifi', 'uji'))},
                  {'name': lan + 'WLANConfiguration.1.Enable', 'value': False},
                  {'name': lan + 'WLANConfiguration.1.Channel', 'value': ' 11 '}]
        go(True, config, {'confirm': yes, 'set': change})
        go(True, config, {'confirm': yes, 'add': [wan], 'delete': [wan + '1.'], 'confirm_delete': 'HAPUS OBJEK'})
        for bad in ({}, {'confirm': yes}, {'confirm': yes, 'set': 'x'},
                    {'confirm': yes, 'set': [{'name': 'Lain.X', 'value': '1'}]},
                    {'confirm': yes, 'set': [{'name': lan + 'WLANConfiguration.1.Channel', 'value': 999}]},
                    {'confirm': yes, 'add': ['Lain.X.']}, {'confirm': yes, 'delete': [wan + '1.']},
                    {'confirm': yes, 'delete': [wan + '7.'], 'confirm_delete': 'HAPUS OBJEK'}):
            go(False, config, bad)
        for code in (400, 500):
            state['task_code'] = code
            go(True, config, {'confirm': yes, 'set': change[:1]})
        state['task_code'] = 200

        # Panel halaman ONU dan ubah WiFi/PPPoE per pelanggan.
        def panel(native=True):
            state['calls'].clear()
            status, headers, data = request(port, 'GET', two, cookie)
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (status, data[:300])
            body = json.loads(data)
            for item in (body.get('config') or {}).get('changes', []):
                item.pop('created_at'), item.pop('finished_at')
            body.get('state', {}).pop('now', None)
            out.append(('panel', None, status, body, [], [], []))

        mine, secret = f'{two}/config', '-'.join(('sandi', 'wifi', 'uji'))

        def apply(native, body):
            go(native, mine, body)
            # Waktu pembuatan berbeda antar-proses.
            if 'change' in out[-1][3]:
                out[-1][3]['change'].pop('created_at')
            for name in ('acquired_at', 'expires_at'):
                out[-1][3].get('lock', {}).pop(name, None)

        def unlock():
            db.execute('DELETE FROM onu_config_lock')
            db.execute('DELETE FROM acs_config_change')
            db.commit()

        panel()
        for bad in ({}, {'domain': 'wifi', 'key': ssid}, {'domain': 'wifi', 'key': 'x', 'ssid': 'a'},
                    {'domain': 'wifi', 'key': ssid, 'ssid': 'lama'}, {'domain': 'wan', 'username': 'a'},
                    {'domain': 'wan', 'confirm': 'UBAH PPPOE', 'username': 'a b'}):
            apply(False, bad)
        for good in ({'domain': 'wifi', 'key': ssid, 'ssid': 'Rumah "é"', 'password': secret},
                     {'domain': 'wifi', 'key': ssid, 'password': secret},
                     {'domain': 'wan', 'confirm': 'UBAH PPPOE', 'username': 'baru@uji', 'password': secret}):
            apply(True, good)
            lock = db.execute('SELECT onu_id, method, operation, holder, ref FROM onu_config_lock').fetchall()
            out.append(('kunci', None, 0, [tuple(r)[:4] for r in lock], [], [], []))
            # Selagi tertunda: ubah lagi dan panel dijawab Python.
            apply(False, good)
            unlock()
        for code in (400, 500):
            state['task_code'] = code
            apply(True, {'domain': 'wifi', 'key': ssid, 'ssid': 'gagal'})
            left = db.execute('SELECT (SELECT COUNT(*) FROM onu_config_lock), (SELECT COUNT(*) FROM acs_config_change)')
            out.append(('sisa', None, 0, list(left.fetchone()), [], [], []))
        state['task_code'] = 200
        for code in (400, 409, 500):
            state['task_code'] = code
            go(True, f'{one}/action', {'action': 'reboot'})
            go(True, f'{one}/tasks/70/cancel', None)
        state['task_code'], state['cr'] = 200, 'failed'
        go(True, f'{one}/action', {'action': 'reboot'})
        state['cr'] = 'sent'
        return out

    results = run(PY), run(RS)
    for a, b in zip(*results):
        assert a == b, ('perintah ACS', a, b)
    restore(saved)
    web.shutdown()
    print(f'OK sama perintah ACS ({len(results[0])} permintaan)')


def acs_tag_tests(db):
    """Tag modem (tanpa server ACS terpisah) dan kredensial Connection Request sama dengan Python."""
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('acs_devices', 'acs_device_tag', 'acs_device_cr', 'system_config')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    db.execute("DELETE FROM system_config WHERE key IN ('acs_remote_url', 'acs_remote_token')")
    for name in tables[:-1]:
        db.execute(f'DELETE FROM {name}')
    for i in (1, 2, 3):
        add('acs_devices', id=i, device_key=f'K-{i}')
    add('acs_device_cr', device_id=1, username='cpe', password_enc='x', updated_at='2026-01-02 03:04:05.000000')
    db.commit()
    seeded = db.execute('SELECT * FROM acs_device_tag').fetchall()
    full = [f't{i}' for i in range(19)]
    steps = [('PUT', '/api/acs/devices/1/tags', {'tags': ['  Lantai   DUA ', 'vip', 'vip', '']}),
             ('PUT', '/api/acs/devices/2/tags', {'tags': full}),
             ('PUT', '/api/acs/devices/9/tags', {'tags': ['a']}),
             ('PUT', '/api/acs/devices/1/tags', {'tags': ['-salah']}),
             ('PUT', '/api/acs/devices/1/tags', {'tags': 'vip'}),
             ('POST', '/api/acs/tags/bulk', {'device_ids': [1, 2, 3, 3, 99], 'add': ['baru', 'lagi'], 'remove': ['vip']}),
             ('POST', '/api/acs/tags/bulk', {'device_ids': [2], 'remove': ['t1', 'tidak-ada']}),
             ('POST', '/api/acs/tags/bulk', {'device_ids': [], 'add': ['a']}),
             ('POST', '/api/acs/tags/bulk', {'device_ids': [1]}),
             ('PUT', '/api/acs/devices/1/tags', {'tags': []}),
             ('GET', '/api/acs/devices/1/cr', None), ('GET', '/api/acs/devices/2/cr', None),
             ('GET', '/api/acs/devices/9/cr', None)]
    results = []
    for port in (PY, RS):
        db.execute('DELETE FROM acs_device_tag')
        db.commit()
        out = []
        for method, path, body in steps:
            mark = last_log(db)
            status, headers, data = request(port, method, path, cookie, body,
                                            {'X-Requested-With': 'x'} if method != 'GET' else None)
            rows = db.execute('SELECT device_id, tag, created_by FROM acs_device_tag ORDER BY device_id, tag').fetchall()
            out.append((status, json.loads(data), rows, log_rows(db, mark)))
            if port == RS and status == 200:
                assert headers.get('x-nms-engine') == 'rust', (path, data[:200])
        results.append(out)
    for step, a, b in zip(steps, *results):
        assert a == b, (step, a, b)
    assert not seeded
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama tag modem ACS ({len(steps)} permintaan)')


def backup_create_tests(db, env):
    """Buat backup: isi salinan, retensi, jawaban, dan log sama dengan Python."""
    import time
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    folder = Path(env['NMS_DATA_DIR']) / 'instance' / 'backups'
    folder.mkdir(parents=True, exist_ok=True)
    got = []
    for port in (PY, RS):
        for old in folder.iterdir():
            old.unlink()
        base = time.time()
        # 30 backup lama: beberapa hari, beberapa per hari, plus sisa yang gagal.
        for i in range(30):
            name = folder / f'nms_db_backup_lama_{i:02d}.db'
            name.write_bytes(b'x')
            os.utime(name, (base - 3600 - i * 30000, base - 3600 - i * 30000))
        for name, age in (('nms_db_backup_rusak.db-journal', 1000), ('nms_db_backup_baru.db-wal', 5), ('lain.txt', 99)):
            (folder / name).write_bytes(b'x')
            os.utime(folder / name, (base - age, base - age))
        db.commit()
        mark = last_log(db)
        status, headers, data = request(port, 'POST', '/api/system/backup-db', cookie, {}, {'X-Requested-With': 'x'})
        answer = json.loads(data)
        assert status == 200, (port, answer)
        assert port == PY or headers.get('x-nms-engine') == 'rust', answer
        made = folder / answer.pop('filename')
        assert made.stat().st_size == answer.pop('size_bytes')
        assert made.stat().st_mode & 0o777 == 0o600
        copy = sqlite3.connect(made)
        tables = [r[0] for r in copy.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        counts = {t: copy.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                  for t in tables if t not in ('action_logs',)}
        copy.close()
        kept = sorted(f.name for f in folder.iterdir() if f != made)
        log = [(r[0], r[1], r[2], r[3].split()[0:2], r[4]) for r in log_rows(db, mark)]
        got.append((answer, counts, kept, log))
    assert got[0] == got[1], got
    for old in folder.iterdir():
        old.unlink()
    print(f'OK sama buat backup database ({len(got[0][2])} berkas lama disimpan)')


def snmp_live_tests(db, env, source):
    """Uji SNMP v2c dan counter port Live terhadap agen tiruan: jawaban sama dengan Python."""
    import socket
    import time
    import threading
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    secret = '-'.join(('komunitas', 'uji'))
    mib = {}

    def tlv(tag, body):
        n = len(body)
        head = bytes([n]) if n < 128 else bytes([0x82, n >> 8, n & 255])
        return bytes([tag]) + head + body

    def take(d):
        tag, n, i = d[0], d[1], 2
        if n & 0x80:
            count = n & 0x7f
            n = int.from_bytes(d[2:2 + count], 'big')
            i = 2 + count
        return tag, d[i:i + n], d[i + n:]

    def arcs(body):
        out, v = [body[0] // 40, body[0] % 40], 0
        for b in body[1:]:
            v = v << 7 | (b & 0x7f)
            if not b & 0x80:
                out.append(v)
                v = 0
        return '.'.join(map(str, out))

    def encode_oid(text):
        parts = [int(x) for x in text.split('.')]
        out = bytearray([parts[0] * 40 + parts[1]])
        for p in parts[2:]:
            chunk = [p & 0x7f]
            p >>= 7
            while p:
                chunk.append(p & 0x7f | 0x80)
                p >>= 7
            out += bytes(reversed(chunk))
        return bytes(out)

    def encode(v):
        if isinstance(v, bytes):
            return tlv(0x04, v)
        if isinstance(v, str):
            return tlv(0x06, encode_oid(v))
        tag, n = v
        return tlv(tag, n.to_bytes(n.bit_length() // 8 + 1, 'big'))

    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(('127.0.0.1', 0))

    def serve():
        while True:
            try:
                packet, peer = agent.recvfrom(4096)
            except OSError:
                return
            _, message, _ = take(packet)
            _, version, rest = take(message)
            _, community, rest = take(rest)
            if community.decode() != secret:
                continue
            _, pdu, _ = take(rest)
            _, rid, rest = take(pdu)
            _, _, rest = take(rest)
            _, _, rest = take(rest)
            _, binds, _ = take(rest)
            out = b''
            while binds:
                _, bind, binds = take(binds)
                _, oid, _ = take(bind)
                value = mib.get(arcs(oid))
                out += tlv(0x30, tlv(0x06, oid) + (tlv(0x80, b'') if value is None else encode(value)))
            reply = tlv(0x02, rid) + tlv(0x02, b'\x00') + tlv(0x02, b'\x00') + tlv(0x30, out)
            agent.sendto(tlv(0x30, tlv(0x02, version) + tlv(0x04, community) + tlv(0xa2, reply)), peer)

    threading.Thread(target=serve, daemon=True).start()
    port = agent.getsockname()[1]
    encrypted = subprocess.run(
        [sys.executable, '-c', "from app import app\nfrom models import encrypt_field\n"
         f"with app.app_context(): print('HASIL=' + encrypt_field({secret!r}))"],
        cwd=source, env=env, capture_output=True, text=True, check=True).stdout.split('HASIL=')[1].strip()
    tables = ('snmp_devices', 'snmp_ports')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}

    def add(table, **values):
        for _, name, kind, required, default, key in db.execute(f'PRAGMA table_info({table})'):
            if required and default is None and not key and name not in values:
                values[name] = 0 if 'INT' in kind.upper() or 'BOOL' in kind.upper() else ''
        db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                   tuple(values.values()))

    for name in tables:
        db.execute(f'DELETE FROM {name}')
    add('snmp_devices', id=9501, name='Rt', host='127.0.0.1', port=port, snmp_version='2c',
        community=encrypted, enabled=1)
    for pid, index in ((9551, 3), (9552, 7), (9553, 9)):
        add('snmp_ports', id=pid, device_id=9501, if_index=index, name=f'p{index}', speed_mbps=1000, deleted=0)
    db.commit()
    base, x = '1.3.6.1.2.1.2.2.1', '1.3.6.1.2.1.31.1.1.1'
    mib.update({f'{x}.6.3': (0x46, 2 ** 63 + 5), f'{x}.10.3': (0x46, 12345678901), f'{x}.7.3': (0x46, 0),
                f'{x}.11.3': (0x46, 200), f'{base}.8.3': (0x02, 1), f'{base}.14.3': (0x41, 4294967295),
                f'{base}.10.7': (0x41, 111), f'{base}.16.7': (0x41, 222), f'{base}.11.7': (0x41, 3),
                f'{base}.8.7': (0x02, 2)})

    def system(descr, oid, name=b'router-uji'):
        mib.update({'1.3.6.1.2.1.1.5.0': name, '1.3.6.1.2.1.1.1.0': descr, '1.3.6.1.2.1.1.2.0': oid})

    def both(method, path, body=None, native=True):
        out = []
        for p in (PY, RS):
            if p == RS and not native and path.endswith('/live'):
                time.sleep(1.1)  # diteruskan ke Python yang sama: lewati pembatasnya
            status, headers, data = request(p, method, path, cookie, body,
                                            {'X-Requested-With': 'x'} if method != 'GET' else None)
            answer = json.loads(data)
            answer.pop('ts', None)
            answer.pop('ms', None)
            if p == RS and native:
                assert headers.get('x-nms-engine') == 'rust', (path, body, answer)
            out.append((status, answer))
        assert out[0] == out[1], (path, body, out)
        return out[1]

    for pid in (9551, 9552):
        status, answer = both('GET', f'/api/snmp/ports/{pid}/live')
        assert status == 200, answer
    assert both('GET', '/api/snmp/ports/9551/live')[0] == 429
    both('GET', '/api/snmp/ports/9553/live', native=False)
    both('GET', '/api/snmp/ports/4040/live', native=False)
    count = 5
    for descr, oid in ((b'RouterOS CCR1072', '1.3.6.1.4.1.14988.1'), (b'Linux host 5.15 x', '1.3.6.1.4.1.9999'),
                       (b'Cisco IOS Software, Version 15.1', '1.3.6.1.4.1.9.1'),
                       (b'ZXA10 C320 \x00 V2.1 ' + b'p' * 400, '1.3.6.1.4.1.3902.1012'),
                       (b'Hardware: Windows', '1.3.6.1.4.1.311.1'), (b'', '1.3.6.1.4.1.5875.800')):
        system(descr, oid)
        assert both('POST', '/api/snmp/test', {'device_id': 9501})[1]['ok'] is True
        both('POST', '/api/snmp/test', {'host': '127.0.0.1', 'port': port, 'community': f' {secret} '})
        count += 2
    both('POST', '/api/snmp/test', {'device_id': 9501, 'port': str(port), 'snmp_version': '2c'})
    both('POST', '/api/snmp/test', {'host': '', 'community': secret}, native=False)
    both('POST', '/api/snmp/test', {'host': '127.0.0.1', 'port': port, 'community': 'salah'}, native=False)
    both('POST', '/api/snmp/test', {'host': '127.0.0.1', 'port': 70000}, native=False)
    mib.clear()
    both('POST', '/api/snmp/test', {'device_id': 9501}, native=False)
    agent.close()
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama uji SNMP dan port live ({count + 5} permintaan)')


def mt_audit_tests(db):
    """Audit keamanan router tiruan (REST): temuan, skor, peristiwa, dan log sama dengan Python."""
    import threading
    state = {'menus': {}, 'broken': None}

    class Router(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.removeprefix('/rest/').split('?')[0]
            body = json.dumps(state['menus'].get(path, [])).encode()
            self.send_response(400 if path == state['broken'] else 200)
            self.send_header('content-type', 'application/json')
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    web = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Router)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    status, headers, data = request(PY, 'POST', '/api/auth/login',
                                    body={'username': 'admin', 'password': '-'.join(('uji', 'admin', 'baru'))})
    assert status == 200, data
    cookie = headers['set-cookie'].split(';')[0]
    tables = ('mikrotik_devices', 'mt_sec_audits', 'mt_sec_events')
    before = {n: db.execute(f'SELECT * FROM {n}').fetchall() for n in tables}
    for name in tables:
        db.execute(f'DELETE FROM {name}')
    db.commit()
    status, _, data = request(PY, 'POST', '/api/mikrotik', cookie,
                              {'name': 'Audit', 'host': '127.0.0.1', 'api_mode': 'rest',
                               'api_port': web.server_address[1], 'api_user': 'uji',
                               'api_password': '-'.join(('sandi', 'router'))}, {'X-Requested-With': 'uji'})
    assert status == 200, data
    dev = json.loads(data)['device']['id']

    bad = {
        'system/resource': {'version': '6.40.3 (stable)', 'board-name': 'x'},
        'ip/service': [{'name': n, 'port': str(p), 'address': '', 'disabled': d} for n, p, d in
                       (('telnet', 23, 'false'), ('winbox', 8291, 'false'), ('ssh', 22, 'true'), ('lain', 1, 'false'))],
        'user': [{'name': 'admin', 'group': 'full', 'disabled': 'false'},
                 {'name': 'ops', 'group': 'full', 'address': '10.0.0.0/8', 'disabled': 'false'}],
        'ip/dns': {'allow-remote-requests': 'true'},
        'ip/proxy': {'enabled': 'true', 'port': '8080'},
        'ip/socks': {'enabled': True},
        'tool/bandwidth-server': {'enabled': 'true', 'authenticate': 'false'},
        'ip/upnp': {'enabled': 'yes'},
        'system/scheduler': [{'name': 'jahat', 'on-event': '/tool fetch url=http://x', 'disabled': 'false'},
                             {'name': 'mati', 'on-event': 'import a.rsc', 'disabled': 'true'}],
        'system/script': [{'name': 's1', 'source': '/user add name=x'}, {'name': 's2', 'source': ':log info a'}],
        'ip/firewall/filter': [{'chain': 'input', 'action': 'drop', 'disabled': 'true'}],
    }
    good = {
        'system/resource': {'version': '7.16'},
        'ip/service': [{'name': 'winbox', 'port': '8291', 'address': '10.0.0.0/8', 'disabled': 'false'}],
        'ip/firewall/filter': [{'chain': 'input', 'action': 'drop', 'dst-port': '53'}],
        'ip/dns': {'allow-remote-requests': 'true'},
    }
    middle = dict(good, **{'system/resource': {'version': '6.48.6'},
                           'ip/service': [{'name': 'www', 'port': '80', 'disabled': 'false'}]})

    def run(port):
        db.execute('DELETE FROM mt_sec_audits')
        db.execute('DELETE FROM mt_sec_events')
        db.commit()
        out = []
        for menus, broken, native in ((bad, None, True), (bad, None, True), (good, None, True),
                                      (middle, None, True), (bad, None, True), (good, 'ip/upnp', False)):
            state.update(menus=menus, broken=broken)
            mark = last_log(db)
            status, headers, data = request(port, 'POST', f'/api/mikrotik/security/audit/{dev}', cookie, None,
                                            {'X-Requested-With': 'uji'})
            if port == RS:
                assert (headers.get('x-nms-engine') == 'rust') == native, (status, data[:500])
            answer = json.loads(data)
            stamp = answer['audit'].pop('at')
            assert stamp.endswith('Z') and stamp[10] == 'T', stamp
            row = db.execute('SELECT score, version, error, findings FROM mt_sec_audits').fetchone()
            events = db.execute('SELECT device_id, kind, "user", ip, via, "by", new_ip, message, log_time, alerted'
                                ' FROM mt_sec_events ORDER BY id').fetchall()
            out.append((status, answer, row[:3], json.loads(row[3]), events, log_rows(db, mark)))
        return out

    python, rust = run(PY), run(RS)
    for i, (a, b) in enumerate(zip(python, rust)):
        assert a == b, ('audit', i, a, b)
    assert python[0][1]['audit']['score'] == 0 and python[2][1]['audit']['score'] == 100, python[2][1]
    web.shutdown()
    for name, rows_ in before.items():
        db.execute(f'DELETE FROM {name}')
        for row in rows_:
            db.execute(f"INSERT INTO {name} VALUES ({', '.join('?' * len(row))})", tuple(row))
    db.commit()
    print(f'OK sama audit MikroTik ({len(python)} audit)')


def main():
    source = Path(sys.argv[1]).resolve() / 'backend'
    binary = Path(sys.argv[2]).resolve()
    data = Path(tempfile.mkdtemp(prefix='nms-compat-'))
    (data / 'instance').mkdir()
    env = dict(os.environ, NMS_DATA_DIR=str(data), SESSION_COOKIE_SECURE='0',
               INTERNAL_API_KEY='-'.join(('kunci', 'uji')), NMS_RUST_TELNET='1',
               FLASK_ENV='development', NMS_RUST_LISTEN=f'127.0.0.1:{RS}',
               NMS_PYTHON_BACKEND=f'127.0.0.1:{PY}', NMS_WS_PORT=str(WS), SYNC_LOG_PATH=str(data / 'sync.log'), NMS_STATIC_DIR=str(source / 'static'), NMS_INSTANCE_DIR=str(source / 'instance'),
               NMS_FRONTEND_DIST=str(source.parent / 'frontend' / 'dist'))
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

        ensure_alert_rule(source, env)
        login_tests(db, source, env)
        admin_tests(db)
        page_tests(db, source)
        olt_tests(db, env)
        paths = ftth_tests(db)
        same_pages(db, paths)
        search_tests(db)
        api_tests(db)
        # Pengguna tanpa all_olt: notifikasi disaring menurut peran.
        same_pages(db, [p for p in paths if 'notifications' in p or '/detail' in p or '/snmp/devices' in p or '/system-config' in p or 'link-state' in p or 'search' in p or 'scope' in p], 'kelola', ('uji', 'lihat', 'saja'))
        action_tests(db)
        write_tests(db, env)
        ftth_write_tests(db, env)
        incident_status_tests(db)
        collector_settings_tests(db)
        flow_tests(db)
        snmp_write_tests(db)
        snmp_table_tests(db)
        ftth_map_tests(db, env)
        onu_export_tests(db, env)
        snmp_search_tests(db, env)
        misc_write_tests(db, env)
        file_route_tests(db, env, source)
        mikrotik_write_tests(db, env)
        security_settings_tests(db, env, source)
        router_ops_tests(db, env)
        diagnosis_tests(db, env)
        download_tests(db, env)
        image_pin_tests(db, env)
        genieacs_tests(db, env)
        genieacs_sync_tests(db)
        chassis_tests(db, env)
        whatsapp_tests(db, env)
        olt_delete_tests(db, env)
        db_backup_tests(db, env)
        telnet_tests(db, env)
        signal_tests(db, env)
        traffic_tests(db, env)
        upload_tests(db, env)
        notify_tests(db, env)
        import_tests(db, env)
        mt_security_tests(db, env)
        spa_tests(env)
        acs_remote_tests(db, env, source)
        topology_tests(db)
        acs_tag_tests(db)
        backup_create_tests(db, env)
        snmp_live_tests(db, env, source)
        mt_audit_tests(db)
        olt_connection_tests(db, env)
        olt_create_tests(db, env)
        vps_route_tests(db, env)
        branding_tests(db, env)
        snmp_report_tests(db)
        report_tests(db, env)
        ftth_trace_tests(db)
        settings_tests(db)
        settings_write_tests(db)
        snmp_settings_tests(db)
        acs_tests(db)
        acs_action_tests(db, env, source)
        cloudflare_tests(db)
        logo_tests(db, env, source)
        update_check_tests(env, source)
        dd_tests(db)
        dd_poller_tests(db, env, source, binary)
        rx_history_tests(db, env, source, binary)
        verify_chain(source, env)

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

        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        db = sqlite3.connect(data / 'instance' / 'nms.db')
        pppoe_poller_tests(db, env, source, binary)
        rx_anomaly_tests(db, env, source, binary)
        db.close()
    except Exception:
        print((data / 'python.log').read_text()[-3000:])
        raise
    finally:
        for p in procs:
            p.terminate()
        for p in reversed(procs):  # Rust dulu: harus berhenti bersih
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                if p is not procs[0]:
                    raise
                # Python menunggu utas pemantaunya sendiri selesai.
                print('catatan: server Python dihentikan paksa')
                p.kill()
                p.wait()
        log.close()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == '__main__':
    main()
