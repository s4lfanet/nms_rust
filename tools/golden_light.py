#!/usr/bin/env python3
"""Buat tests/golden/zte_light.json dari kode Python asli.

Pemakaian: python3 tools/golden_light.py ../nms-ztec320
Data ONU di sini karangan (acak dengan benih tetap), bukan dari OLT mana pun.
"""
import asyncio
import json
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
import snmp_core  # noqa: E402
from pysnmp.proto.rfc1902 import Integer32, OctetString  # noqa: E402

OIDS = [snmp_core.OID_ONU_NAME, snmp_core.OID_ONU_SERIAL, snmp_core.OID_OPER_STATE,
        snmp_core.OID_DEREG_REASON, snmp_core.OID_RX_POWER, snmp_core.OID_TX_POWER,
        snmp_core.OID_OLT_RX, snmp_core.OID_ONU_DESCRIPTION]
PONS = [268501248, 268501504, 268509440, 0x10020100, 0x10030200, 268500992]


def value(raw):
    return raw if isinstance(raw, int) else list(raw)


def scenario(name, seed, count, drop=None, cut=(), second=True, odd=False):
    rnd = random.Random(seed)
    tables = [dict() for _ in OIDS]
    for n in range(count):
        pon = rnd.choice(PONS)
        onu = rnd.choice([n + 1, n + 1, 100 + n])
        cfg, reg = (pon, onu), (pon, onu, 1)
        tables[0][cfg] = f'ONU-{n} caf\xe9'.encode('latin-1')
        serial = b'ZTEG' + bytes(rnd.randrange(256) for _ in range(4))
        if odd and n % 7 == 0:
            serial = rnd.choice([b'', b'ABC', b'\xffBCD\x01\x02\x03\x04'])
        tables[1][cfg] = serial
        tables[2][reg] = rnd.choice([1, 2, 3, 4, 5, 5, 5, 6, 9])
        tables[3][reg] = rnd.choice([0, 1, 2, 3, 8, 9, 13, 42])
        for t in (4, 5, 6):
            tables[t][reg] = rnd.choice([0, 65535, 2500, 5011, 7003, 14999, rnd.randrange(1, 20000)])
        if n % 3:
            tables[7][cfg] = f'pelanggan {n}'.encode()
    full = [sorted(t.items()) for t in tables]
    first = list(full)
    for table, keep in (drop or {}).items():
        first[table] = full[table][:int(len(full[table]) * keep)]

    calls = [0] * len(OIDS)

    async def walk(self, oid, *a, **k):
        i = OIDS.index(oid)
        calls[i] += 1
        rows = first[i] if calls[i] == 1 or not second else full[i]
        if calls[i] == 1 and i in cut:
            self._truncated_walks.add(oid)
        # Tipe pysnmp asli, agar str()/bytes() berperilaku seperti di lapangan.
        typed = [(key, Integer32(v) if isinstance(v, int) else OctetString(v)) for key, v in rows]
        return [(oid + ''.join(f'.{p}' for p in key), v, str(v)) for key, v in typed]

    collector = snmp_core.SNMPCollector.__new__(snmp_core.SNMPCollector)
    collector._truncated_walks = set()
    collector.ip = 'uji'
    snmp_core.SNMPCollector._bulk_walk = walk
    onus = asyncio.run(collector._collect_onus_light_async())
    dump = lambda ts: {str(i): [[list(k), value(v)] for k, v in rows] for i, rows in enumerate(ts)}
    return {'name': name, 'first': dump(first), 'second': dump(full) if second else {},
            'truncated': sorted(cut), 'onus': onus}


async def no_wait(_):
    pass


snmp_core.asyncio.sleep = no_wait
cases = [
    scenario('lengkap', 1, 60),
    scenario('serial ganjil', 2, 50, odd=True),
    scenario('oper terpotong, ulang berhasil', 3, 60, drop={2: 0.4}),
    scenario('oper tetap terpotong', 4, 60, drop={2: 0.4}, second=False),
    scenario('sinyal tetap terpotong', 5, 70, drop={4: 0.2, 6: 0.2}, second=False),
    scenario('ditandai terpotong', 6, 30, drop={0: 0.5}, cut=(0,)),
    scenario('kecil, tanpa ulang', 7, 12, drop={2: 0.5}),
    scenario('kosong', 8, 0),
]
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'zte_light.json'
out.write_text(json.dumps(cases, separators=(',', ':')) + '\n')
states = {}
for case in cases:
    for onu in case['onus']:
        states[onu['status']] = states.get(onu['status'], 0) + 1
print(len(cases), 'kasus', states)
