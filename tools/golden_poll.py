#!/usr/bin/env python3
"""Buat tests/golden/poll.json: `poll_olt` utuh dengan SNMP dan CLI palsu.

Pemakaian: python3 tools/golden_poll.py ../nms-ztec320
Keluaran CLI diambil dari fixture golden lain (karangan).
"""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
import snmp_collector  # noqa: E402
import snmp_core  # noqa: E402
from pysnmp.proto.rfc1902 import Integer32, OctetString  # noqa: E402
from telnet_client import TelnetCollector  # noqa: E402

GOLDEN = Path(__file__).resolve().parent.parent / 'tests' / 'golden'


def load(name, case=0):
    return json.loads((GOLDEN / name).read_text())[case]['outputs']


OUTPUTS = {}
OUTPUTS.update(load('olt_config.json'))
# Kartu uplink pada fixture ONU ada di slot 4, bukan 3.
OUTPUTS.update({k.replace('_1/3/', '_1/4/'): v for k, v in load('uplinks.json').items()
                if 'interface' in k and k != 'show running-config'})
OUTPUTS.update({k: v for k, v in load('chassis_pon.json').items()
                if k != 'show card' and 'interface xgei' not in k})
cli = load('cli_onus.json')
running = cli['show running-config'] + OUTPUTS['show running-config']
OUTPUTS.update(cli)
OUTPUTS['show running-config'] = running

SYSTEM = {'description': 'ZTE C320 uji', 'uptime': 90061, 'uptime_str': '1 days 1 hours 1 minutes',
          'sys_name': 'OLT-UJI'}
SIGNAL = {'ZTEG00000001': {'rx_power': -18.5, 'onu_rx_power': -17.0, 'tx_power': 2.5, 'oper_state': 4},
          'HWTC00000002': {'rx_power': -25.0, 'onu_rx_power': None, 'tx_power': None, 'oper_state': 5}}
LIGHT = [{'serial_number': 'ZTEG00000001', 'status': 'online', 'onu_index': 110101}]
BW = '1.3.6.1.4.1.3902.1012.3.26.'
WALKS = {
    snmp_core.OID_DOT1Q_VLAN_STATIC_NAME: [((1,), b'default'), ((100,), b' "PPPoE" '), ((200,), b'')],
    BW + '1.1.2': [((1,), b'default'), ((2,), b''), ((3,), b'"100M"')],
    BW + '1.1.3': [((1,), 10000), ((3,), b'512')],
    BW + '1.1.5': [((3,), 102400)],
    BW + '1.1.6': [((1,), 1), ((3,), b'x')],
    BW + '2.1.2': [((7,), b'10M')],
    BW + '2.1.3': [((7,), 10240)],
}


class Snmp(snmp_core.SNMPCollector):
    def __init__(self, *a):
        self.ip = 'uji'
        self._truncated_walks = set()

    async def _bulk_walk(self, oid, *a, **k):
        typed = [(key, Integer32(v) if isinstance(v, int) else OctetString(v))
                 for key, v in WALKS.get(oid, [])]
        return [(oid + ''.join(f'.{p}' for p in key), v, str(v)) for key, v in typed]

    def collect_system_info(self):
        return dict(SYSTEM)

    def collect_onus(self):
        return {'by_sn': SIGNAL, 'rx_list': [], 'tx_list': []}

    def collect_onus_light(self):
        return json.loads(json.dumps(LIGHT))

    def close(self):
        pass


def collector(olt):
    class Link:
        def write(self, *_):
            pass

        def close(self):
            pass

    tc = TelnetCollector('192.0.2.1', 'uji', 'uji', 23)
    tc._connect = lambda: Link()
    tc._send_command = lambda tn, command, timeout=15: OUTPUTS.get(command, '')
    tc._send_command_idle = lambda tn, command, *a, **k: OUTPUTS.get(command, '')
    return tc


snmp_collector.SNMPCollector = Snmp
snmp_collector.create_cli_collector = collector
cases = []
for name, snmp, telnet in (('lengkap', True, True), ('tanpa SNMP', False, True),
                           ('tanpa CLI', True, False), ('semua mati', False, False)):
    olt = SimpleNamespace(vendor='zte', model='C320', name='uji', ip_address='192.0.2.1',
                          snmp_enabled=snmp, snmp_community='uji', snmp_port=161,
                          telnet_enabled=telnet, ssh_enabled=False, telnet_port=23)
    cases.append({'name': name, 'snmp': snmp, 'cli': telnet, 'want': snmp_collector.poll_olt(olt)})
walks = {oid: [[list(k), v if isinstance(v, int) else list(v)] for k, v in rows]
         for oid, rows in WALKS.items()}
(GOLDEN / 'poll.json').write_text(json.dumps(
    {'outputs': OUTPUTS, 'snmp': {'system': SYSTEM, 'signal': SIGNAL, 'light': LIGHT,
                                  'walks': walks}, 'cases': cases}, separators=(',', ':')) + '\n')
for case in cases:
    w = case['want']
    print(case['name'], w['success'], len(w['onus']), {k: len(w[k]) for k in
          ('vlans', 'onu_types', 'uplinks', 'pon_ports') if k in w})
