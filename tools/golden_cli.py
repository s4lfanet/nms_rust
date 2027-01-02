#!/usr/bin/env python3
"""Buat tests/golden/cli_onus.json dari `collect_all_onus` versi Python.

Pemakaian: python3 tools/golden_cli.py ../nms-ztec320
Keluaran CLI di sini karangan, bukan dari OLT mana pun.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
from telnet_client import TelnetCollector  # noqa: E402

CARDS = """Rack Shelf Slot CfgType RealType Port HardVer SoftVer Status
-------------------------------------------------------------------
1    1     1    GTGO    GTGOG    2    V1      V2      INSERVICE
1    1     2    ETGO    ETGOD    1    V1      V2      INSERVICE
1    1     3    ETGO    ETGOD    1    V1      V2      OFFLINE
1    1     4    SMXA    SMXA     2    V1      V2      INSERVICE
"""
RUNNING = """!
pon-onu-mng gpon-onu_1/1/1:1
  pppoe 1 nat enable user pelanggan1 password %s
!
pon-onu-mng gpon-onu_1/1/1:2
  pppoe 1 nat enable user pelanggan2
interface gpon-onu_1/1/1:2
  pppoe 1 nat enable user bukan password %s
pon-onu-mng gpon-onu_x
  pppoe 1 nat enable user bukan password %s
""" % (('*' * 5,) * 3)
POWER = """           OLT                  ONU              Attenuation
 up      Rx :-20.915(dbm)      Tx:1.279(dbm)        22.194(dB)
 down    Tx :7.547(dbm)        Rx:-15.590(dbm)      23.137(dB)
"""
GPON = 'gpon-onu_1/1/1'
OUTPUTS = {
    'show card': CARDS,
    'show gpon onu baseinfo gpon-olt_1/1/1': '\n'.join(
        f'{GPON}:{i}   ALL  sn  SN:{sn}  ready' for i, sn in enumerate(
            ('ZTEG00000001', 'HWTC00000002', 'ABCD00000003', '12340004', 'ZTEG00000005'), 1))
        + f'\n{GPON}:6 tanpa serial',
    'show gpon onu state gpon-olt_1/1/1': """OnuIndex   Admin State  OMCC State  Phase State
--------------------------------------------------------
1/1/1:1     enable  enable   working
1/1/1:2     enable  disable  DyingGasp
1/1/1:3     enable  disable  LOS
1/1/1:4     enable  disable  logging
1/1/1:5     enable  disable  OffLine
1/1/1:x     enable  disable  working
ONU Number: 2/6
""",
    f'show gpon onu detail-info {GPON}:1': """  Name:            Budi
  Description:     RT 01: depan
  Serial number:   LAIN
  ONU Distance:     1234m
""",
    f'show gpon onu detail-info {GPON}:6': '  Serial number: FHTT00000006\n  Name:\n  Name: Sari\n',
    f'show gpon remote-onu equip {GPON}:1': '  Vendor ID: ZTEG\n  Model: ZTE\n  Equipment ID: F660V5\n  Model: F999\n',
    f'show gpon remote-onu equip {GPON}:2': '%Error 20200: Invalid',
    f'show gpon remote-onu equip {GPON}:3': '  Model: N/A\n',
    f'show pon power attenuation {GPON}:1': POWER,
    f'show pon power attenuation {GPON}:2': '%Code: Incomplete command\n up Rx:-1.0(dbm)',
    'show running-config': RUNNING,
    'show epon onu state epon-olt_1/2/1': """OnuIndex               OnlineStatus  OamStatus   RegMac
epon-onu_1/2/1:1       Online        complete    543e.6400.0001
epon-onu_1/2/1:2       Online        complete    aaaa.bbbb.0002
epon-onu_1/2/1:3       Power Off     idle        0000.0000.0000
epon-onu_1/2/1:1       Online        complete    543e.6400.0001
ONU Number: 2/3
""",
    'show running-config interface epon-olt_1/2/1': """interface epon-olt_1/2/1
  onu 1 type ALL-EPON mac 543e.6400.0001 ip-cfg static
  onu 3 type F460 mac 0000.0000.0000
""",
    'show running-config interface epon-onu_1/2/1:1': """interface epon-onu_1/2/1:1
  property description $$Sienny$$Jl. Uji
  service-port 1 vport 1 user-vlan 110 vlan 111
  service-port 2 vport 1 user-vlan 120 vlan 121
""",
    'show running-config interface epon-onu_1/2/1:2': '  name Toko Dua\n  description Blok B\n  property description $$\n',
    'show running-config interface epon-onu_1/2/1:3': '%Error 1',
    'show pon power attenuation epon-onu_1/2/1:1': POWER,
    'show pon power attenuation epon-onu_1/2/1:2': ' up Rx :no signal  Tx:2.0(dbm)',
    'show pon power olt-rx epon-onu_1/2/1:2': 'epon-onu_1/2/1:2   -21.5(dbm)',
    'show onu mpcpinfo epon-onu_1/2/1:1': 'RoundTripTime: 750 tq (1.226 km)',
    'show onu mpcpinfo epon-onu_1/2/1:2': 'RoundTripTime: 1 tq (0.0005 km)',
}
CASES = {
    'lengkap': OUTPUTS,
    'epon bentuk global': {
        'show card': '1 1 2 ETGO ETGOD x V1 V2 INSERVICE',
        'show epon onu state': 'epon-onu_1/2/9:4 los idle 0000.0000.0000\n',
        'show running-config': '%Error',
    },
    'kosong': {},
}
results = []
for name, outputs in CASES.items():
    asked = []

    class Link:
        def write(self, *_):
            pass

        def close(self):
            pass

    def send(tn, command, timeout=15, o=outputs, log=asked):
        log.append([command, timeout])
        return o.get(command, '')

    def send_idle(tn, command, *a, o=outputs, log=asked, **k):
        log.append([command, 0])
        return o.get(command, '')

    collector = TelnetCollector('192.0.2.1', 'uji', 'uji', 23)
    collector._connect = lambda: Link()
    collector._send_command = send
    collector._send_command_idle = send_idle
    onus = collector.collect_all_onus()
    results.append({'name': name, 'outputs': outputs, 'onus': onus, 'asked': asked})
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'cli_onus.json'
out.write_text(json.dumps(results, indent=1) + '\n')
for case in results:
    print(case['name'], len(case['onus']), len(case['asked']))
