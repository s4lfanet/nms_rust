#!/usr/bin/env python3
"""Buat tests/golden/save_light.json: skema, baris awal, hasil poll karangan,
dan isi tabel sesudah `save_sync_result(light=True)` versi Python.

Pemakaian: python3 tools/golden_save.py ../nms-ztec320
"""
import json
import os
import random
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
from flask import Flask  # noqa: E402
import models  # noqa: E402
from models import db  # noqa: E402
from sync_helper import save_sync_result  # noqa: E402

TABLES = ['olts', 'onus', 'onu_status_history', 'onu_rx_samples', 'ftth_odp_port', 'onu_link_states',
          'onu_rx_hourly', 'onu_anomaly', 'genieacs_device_map', 'acs_device_map', 'onu_config_lock',
          'onu_config_owner', 'pppoe_session_events', 'olt_sync_status']
TIMES = {'created_at', 'last_seen', 'last_online', 'last_offline', 'polled_at', 'last_sync'}
OLD = '2020-01-01 00:00:00.000000'


def add(con, table, **values):
    """Isi kolom NOT NULL yang tidak disebut."""
    for _, name, kind, notnull, default, pk in con.execute(f'PRAGMA table_info({table})'):
        if notnull and not pk and default is None and name not in values:
            values[name] = OLD if 'DATE' in kind else '' if 'CHAR' in kind or 'TEXT' in kind else 0
    keys = ', '.join(f'"{k}"' for k in values)
    con.execute(f'INSERT INTO {table} ({keys}) VALUES ({", ".join("?" * len(values))})', list(values.values()))


def dump(con):
    out = {}
    for table in TABLES:
        cursor = con.execute(f'SELECT * FROM {table} ORDER BY rowid')
        names = [c[0] for c in cursor.description]
        out[table] = [{n: ('lama' if v == OLD else 'baru') if n in TIMES and v is not None else v
                       for n, v in zip(names, row)} for row in cursor]
    return out


def onu(rnd, index, serial, status, **extra):
    live = status == 'online'
    item = {'frame': 1, 'slot': 1, 'port': 1, 'onu_id': index % 100, 'onu_index': index,
            'serial_number': serial, 'name': f'pelanggan {index}', 'description': '', 'status': status,
            'oper_state': 5, 'reg_status': 0, 'rx_power': -20.5 if live else None,
            'onu_rx_power': -18.25 if live else None, 'tx_power': 2.5 if live else None,
            'distance': None, 'actual_type': '', 'last_dereg_reason': rnd.choice(['', 'LOS', 'PowerOff']),
            'pppoe': ''}
    item.update(extra)
    return item


def scenario(name, seed, build):
    rnd = random.Random(seed)
    path = tempfile.mktemp(suffix='.db')
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + path
    db.init_app(app)
    with app.app_context():
        db.create_all()
    con = sqlite3.connect(path)
    schema = [r[0] for r in con.execute('SELECT sql FROM sqlite_master WHERE sql IS NOT NULL')]
    add(con, 'olts', id=1, name='Uji', ip_address='192.0.2.1', firmware_version='', total_onu=99,
        telnet_status='connected', snmp_status='unknown', cli_username='', temperature=41)
    rows, result = build(rnd, con)
    for row in rows:
        values = dict(olt_id=1, frame=1, slot=1, port=1, status='offline', name='Unnamed', description='',
                      pppoe='', serial_number='', actual_type='', onu_type='', card='', pon='', wifi_config='',
                      last_dereg_reason='', oper_state=0, reg_status=0, map_locked=0, created_at=OLD)
        values.update(row)
        add(con, 'onus', **values)
    con.commit()
    before = dump(con)
    con.close()
    with app.app_context():
        olt = db.session.get(models.OLT, 1)
        count, stale = save_sync_result(olt, json.loads(json.dumps(result)), None, light=True)
    con = sqlite3.connect(path)
    after = dump(con)
    con.close()
    os.unlink(path)
    return {'name': name, 'schema': schema, 'before': before, 'result': result, 'after': after,
            'count': count}


def fresh(rnd, con):
    onus = [onu(rnd, 110100 + i, f'ZTEG{i:08X}', rnd.choice(['online', 'online', 'los', 'dyinggasp',
                                                             'offline', 'unknown', 'activating']))
            for i in range(1, 30)]
    onus.append(onu(rnd, 110201, '', 'online', name='', description='hanya deskripsi'))
    return [], {'system': {'description': 'C320 Version V2.1.0 Software', 'uptime': 12345}, 'onus': onus,
                'success': True, 'snmp_ok': True, 'telnet_ok': False}


def update(rnd, con):
    states = ['online', 'offline', 'los', 'dyinggasp', 'unknown']
    rows, onus = [], []
    n = 0
    for old in states:
        for new in states:
            n += 1
            rows.append(dict(id=n, onu_index=110100 + n, onu_id=n, serial_number=f'ZTEG{n:08X}', status=old,
                             name=rnd.choice(['Unnamed', 'Rumah Budi', 'NA', 'ONU_1', '']),
                             rx_power=-22.0, tx_power=1.5, onu_rx_power=-19.0, distance=700,
                             actual_type=rnd.choice(['', 'F660', 'ZTE', 'unknown']), onu_type='ZTE-F660',
                             card=rnd.choice(['', 'gpon']), pppoe='lama@isp', last_online=OLD,
                             last_offline=rnd.choice([None, OLD])))
            onus.append(onu(rnd, 110100 + n, f'ZTEG{n:08X}', new, name=rnd.choice(['NA', 'Baru', '']),
                            actual_type=rnd.choice(['', 'F670L', 'huawei']), pppoe=rnd.choice(['', 'baru@isp']),
                            distance=rnd.choice([None, 900]), rx_power=rnd.choice([None, -40, -25.5]),
                            tx_power=rnd.choice([None, 0, 2.0]), onu_type=rnd.choice(['', 'X'])))
    # Tidak terlihat pada walk ini: tetap ada dan tetap dihitung.
    rows.append(dict(id=90, onu_index=110190, serial_number='ZTEGHILANG01', status='online'))
    return rows, {'system': {'description': 'perangkat tanpa nomor versi ' * 6}, 'onus': onus,
                  'success': True, 'snmp_ok': False, 'telnet_ok': True}


def moves(rnd, con):
    rows = [
        dict(id=1, onu_index=110101, serial_number='ZTEGAAAA0001', status='online', name='pindah'),
        dict(id=2, onu_index=110102, serial_number='ZTEGAAAA0002', status='online', name='usang'),
        dict(id=3, onu_index=110202, serial_number='ZTEGBBBB0009', status='offline', name='penghuni'),
        dict(id=4, onu_index=110103, serial_number='ZTEGAAAA0003', status='los'),
        dict(id=5, onu_index=110103, serial_number='ZTEGAAAA0003', status='online', name='kembaran'),
        dict(id=6, onu_index=0, serial_number='ZTEGCCCC0006', status='offline', name='praprovisi'),
    ]
    # Baris 2 (dihapus karena serialnya pindah) sengaja tanpa data turunan: Python menghapusnya
    # tanpa membersihkan turunan dan gagal bila ada peta GenieACS (diuji terpisah di Rust).
    for onu_id in (5,):
        add(con, 'onu_status_history', onu_id=onu_id, olt_id=1)
        add(con, 'onu_rx_samples', onu_id=onu_id, olt_id=1)
        add(con, 'onu_link_states', onu_id=onu_id)
        add(con, 'genieacs_device_map', onu_id=onu_id)
        add(con, 'ftth_odp_port', odp_id=1, port_number=onu_id, onu_id=onu_id, status='used')
    onus = [
        onu(rnd, 110201, 'ZTEGAAAA0001', 'online'),
        onu(rnd, 110202, 'ZTEGAAAA0002', 'online'),
        onu(rnd, 110103, 'ZTEGAAAA0003', 'online'),
        onu(rnd, 110106, 'ZTEGCCCC0006', 'online'),
        # Serial yang sama di dua posisi: yang berstatus terbaik dipakai.
        onu(rnd, 110301, 'ZTEGDDDD0001', 'los'),
        onu(rnd, 110401, 'ZTEGDDDD0001', 'online'),
        onu(rnd, 110402, 'ZTEGEEEE0001', 'online'),
        onu(rnd, 110302, 'ZTEGEEEE0001', 'offline'),
        # Indeks sama dua kali dalam satu hasil.
        onu(rnd, 110501, 'ZTEGFFFF0001', 'online'),
        onu(rnd, 110501, 'ZTEGFFFF0002', 'los'),
    ]
    return rows, {'system': {}, 'onus': onus, 'success': True, 'snmp_ok': True, 'telnet_ok': False}


def empty(rnd, con):
    rows = [dict(id=1, onu_index=110101, serial_number='ZTEGAAAA0001', status='online')]
    return rows, {'system': {'uptime': 5}, 'onus': [], 'success': True, 'snmp_ok': True}


cases = [scenario('OLT baru', 1, fresh), scenario('pembaruan status', 2, update),
         scenario('pindah dan ganda', 3, moves), scenario('walk kosong', 4, empty)]
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'save_light.json'
out.write_text(json.dumps(cases, separators=(',', ':'), ensure_ascii=False) + '\n')
print({c['name']: (len(c['after']['onus']), len(c['after']['onu_status_history']),
                   len(c['after']['onu_rx_samples'])) for c in cases})
