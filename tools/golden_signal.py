#!/usr/bin/env python3
"""Buat tests/golden/signal.json: sinyal SNMP full sync dan penggabungannya.

Pemakaian: python3 tools/golden_signal.py ../nms-ztec320
`poll_olt` asli dijalankan dengan SNMP dan CLI palsu. Datanya karangan.
"""
import asyncio
import json
import os
import random
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
import snmp_collector  # noqa: E402
import snmp_core  # noqa: E402
from pysnmp.proto.rfc1902 import Integer32, OctetString  # noqa: E402

# Nomor tabel sama dengan `TABLES` di Rust.
OIDS = {2: snmp_core.OID_OPER_STATE, 4: snmp_core.OID_RX_POWER, 5: snmp_core.OID_TX_POWER,
        6: snmp_core.OID_OLT_RX, 1: snmp_core.OID_ONU_SERIAL}


def value(raw):
    return raw if isinstance(raw, int) else list(raw)


def scenario(name, seed, count):
    rnd = random.Random(seed)
    tables = {t: {} for t in OIDS}
    serials = []
    for n in range(count):
        pon, onu = rnd.choice([268501248, 268501504]), n + 1
        serial = b'ZTEG' + bytes(rnd.randrange(256) for _ in range(4))
        if n % 9 == 0:
            serial = rnd.choice([b'', b'ABC'])
        if n % 11 == 5 and serials:
            serial = serials[-1]  # serial ganda: yang belakangan menang
        serials.append(serial)
        tables[1][(pon, onu)] = serial
        for t in (2, 4, 5, 6):
            if rnd.random() < 0.8:
                tables[t][(pon, onu, 1)] = (rnd.choice([1, 3, 5]) if t == 2 else
                                            rnd.choice([0, 65535, rnd.randrange(1, 20000)]))
    rows = {t: sorted(v.items()) for t, v in tables.items()}

    async def walk(self, oid, *a, **k):
        table = next(t for t, o in OIDS.items() if o == oid)
        typed = [(key, Integer32(v) if isinstance(v, int) else OctetString(v))
                 for key, v in rows[table]]
        return [(oid + ''.join(f'.{p}' for p in key), v, str(v)) for key, v in typed]

    snmp_core.SNMPCollector._bulk_walk = walk
    real = snmp_core.SNMPCollector.__new__(snmp_core.SNMPCollector)
    real._truncated_walks = set()
    signal = asyncio.run(real._collect_onus_async())['by_sn']

    cli = []
    for n, serial in enumerate(serials):
        cli.append({'serial_number': snmp_core.parse_serial(OctetString(serial)),
                    'status': rnd.choice(['online', 'online', 'online', 'offline', 'los', 'Online']),
                    'rx_power': rnd.choice([None, -20.5]), 'tx_power': rnd.choice([None, 2.25]),
                    'oper_state': 0, **({'card_type': 'epon'} if n % 13 == 4 else {}),
                    **({'onu_rx_power': -19.0} if n % 4 == 1 else {})})

    class Snmp:
        def __init__(self, *a):
            pass

        def collect_system_info(self):
            return {}

        def collect_onus(self):
            return {'by_sn': signal, 'rx_list': [], 'tx_list': []}

        def close(self):
            pass

    class Cli:
        def collect_chassis_info(self):
            return {}

        def collect_all_onus(self):
            return json.loads(json.dumps(cli))

        def __getattr__(self, _):
            return lambda *a: []

    snmp_collector.SNMPCollector = Snmp
    snmp_collector.create_cli_collector = lambda olt: Cli()
    olt = SimpleNamespace(vendor='zte', model='C320', name='uji', ip_address='192.0.2.1',
                          snmp_enabled=True, snmp_community='uji', snmp_port=161,
                          telnet_enabled=True, ssh_enabled=False, telnet_port=23)
    onus = snmp_collector.poll_olt(olt)['onus']
    return {'name': name, 'signal': signal, 'cli': cli, 'onus': onus,
            'tables': {str(t): [[list(k), value(v)] for k, v in r] for t, r in rows.items()}}


cases = [scenario('campuran', 1, 60), scenario('banyak ganda', 2, 40), scenario('kosong', 3, 0)]
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'signal.json'
out.write_text(json.dumps(cases, separators=(',', ':')) + '\n')
for case in cases:
    print(case['name'], len(case['signal']), len(case['onus']))
