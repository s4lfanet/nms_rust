#!/usr/bin/env python3
"""Buat tests/golden/uplinks.json dari `collect_uplinks` versi Python.

Pemakaian: python3 tools/golden_uplink.py ../nms-ztec320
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
1    1     2    GTGO    GTGOG    8    V1      V2      INSERVICE
1    1     3    SMXA    SMXA     2    V1      V2      INSERVICE
1    1     4    SCXN    OFFLINE
1    1     x    SMXA    SMXA     2    V1      V2      INSERVICE
"""
BRIEF = """Interface       IP-Address      Mask            Admin Phy Prot
vlan100         192.0.2.2       255.255.255.0   up    up  up
vlan200         unassigned      unassigned      up    up  up
vlanx           192.0.2.9       255.255.255.0   up    up  up
"""
ROUTE = """Dest         Mask         Gateway     Interface
0.0.0.0      0.0.0.0      192.0.2.1   vlan100
0.0.0.0      0.0.0.0      192.0.2.254 vlan100
"""
CONFIG = """interface xgei_1/3/1
  no shutdown
  speed 10000
  duplex half
  description Uplink ke router
  hybrid-attribute fiber
  negotiation auto
  flowcontrol enable
  switchport mode hybrid
  switchport vlan 10,100 tag
  switchport vlan 30 tag
  phy-attribute ethernet
  linktrap disable
  port-protect enable
  uplink-isolate enable
!
"""
STATUS = """xgei_1/3/1 is up,  line protocol is up
  The port is optical
  Duplex full
  20 seconds input rate : 9448969 Bps, 7670 pps
  20 seconds output rate: 120 Kbps, 10 pps
  Interface utilization: input  1.25%  output  0.5%
  Input:
    Packets : 100  Bytes : 2000
    CRC-ERROR : 3   Dropped : 4
    Droppeds : 7
  Output:
    Packets : 500  Bytes : 9000
"""
BARE = """gei_1/3/2 is administratively down, line protocol is down
  The port is electric
  Port rate: 1000 Mbps
  Duplex: Half
"""
OPTICS = """Optical module information:
---------------------------
  Vendor-Name : ACME           Vendor-Pn   : SFP-10G-LR
  Vendor-Sn   : SN123          Module-Type : 10GBASE
  Wavelength  : 1310(nm)       Connector   : LC
  Trans-Distance : 10(km)      Diagnostics : N/A
  RxPower     : -8.5(dbm)      RxPower-Upper : -3(dbm)
  TxPower     : -2.1(dbm)      TxBias-Current : 35(mA)
  Temperature : 36.5(c)        Supply-Vol  : 3.3(v)
"""
MODULE_ONLY = """Optical module information:
  Module-Type : 1000BASE       RxPower-Lower : -20(dbm)
"""


def port(name, config=None, status=None, optics=None):
    out = {}
    if config is not None:
        out[f'show running-config interface {name}'] = config
    if status is not None:
        out[f'show interface {name}'] = status
    if optics is not None:
        out[f'show interface optical-module-info {name}'] = optics
    return out


CASES = {
    'lengkap': {
        'show card': CARDS, 'show ip interface brief': BRIEF, 'show ip route': ROUTE,
        **port('xgei_1/3/1', CONFIG, STATUS, OPTICS),
        **port('gei_1/3/1', '%Error 20200: Invalid interface name'),
        **port('gei_1/3/2', 'interface gei_1/3/2\n  shutdown\n  speed 2500\n!\n',
               'pendek', '%Invalid input, Optical module'),
        **port('xgei_1/3/2', 'interface xgei_1/3/2\n  switchport mode\n!\n', BARE, MODULE_ONLY),
        **port('xgei_1/4/4', 'pendek'),
    },
    'tanpa kartu uplink': {'show card': '1 1 2 GTGO GTGOG 8 V1 V2 INSERVICE'},
}
results = []
for name, outputs in CASES.items():
    class Link:
        def write(self, *_):
            pass

        def close(self):
            pass

    collector = TelnetCollector('192.0.2.1', 'uji', 'uji', 23)
    collector._connect = lambda: Link()
    collector._send_command = lambda tn, command, timeout=15, o=outputs: o.get(command, '')
    results.append({'name': name, 'outputs': outputs, 'want': collector.collect_uplinks()})
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'uplinks.json'
out.write_text(json.dumps(results, indent=1) + '\n')
for case in results:
    print(case['name'], [u['port_name'] for u in case['want']])
