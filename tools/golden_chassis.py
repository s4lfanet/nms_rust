#!/usr/bin/env python3
"""Buat tests/golden/chassis_pon.json dari parser chassis dan PON versi Python.

Pemakaian: python3 tools/golden_chassis.py ../nms-ztec320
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
1    1     1    GTGO    GTGOG    3    V1      V2      INSERVICE
1    1     2    ETGO    ETGO     2    V1      V2      inservice
1    1     3    SMXA    SMXA     2    V1      V2      INSERVICE
1    1     4    PRAM    OFFLINE
1    1     x    SMXA    SMXA     2    V1      V2      INSERVICE
Board temperature 41 \u00b0C
"""
FAN = """Environment Temperature : 0
 FanUnitId  SpeedLevel  ActualSpeed
 ---------------------------------
 1          Low         3600
 2          High        0
 3
 end of table
 4          Low         100
"""
FAN2 = """Environment Temperature: 38
FanUnitId SpeedLevel ActualSpeed
1 Low abc
2 Low 100
"""
PROCESS = """Rack Shelf Slot CPU(5s) CPU(1m) CPU(5m) PhyMem Memory
1 1 1 10% 12% 11% 512 40%
1 1 3 5 7 6 2048 55
1 1 2 x% 1% 1% 512 1%
x 1 4 1% 1% 1% 512 1%
"""
GPON_STATE = """OnuIndex   Admin State  OMCC State  Phase State  Channel
--------------------------------------------------------
1/1/1:1     enable       enable      working      1(GPON)
1/1/1:2     enable       disable     DyingGasp    1(GPON)
1/1/1:3     enable       disable     LOS          1(GPON)
1/1/1:4     enable
bukan/onu:x a b c
ONU Number: 1/3
"""
EPON_STATE = """OnuIndex          Status    Reason   MAC
epon-onu_1/2/1:1  online    none     0000.0000.0001
epon-onu_1/2/1:2  Dying-gasp none    0000.0000.0002
epon-onu_1/2/1:3  offline   none     0000.0000.0003
1/2/1:4           online    none     0000.0000.0004
"""
PON_CONFIG = """interface gpon-olt_1/1/1
  shutdown
  name  PON Utara
  name onu-bukan
  description Jalur utama desa
  linktrap enable
!
"""
OPTICS = """Optical module information:
---------------------------
  Vendor-Name : ACME           Vendor-Pn   : C-PLUS
  Module-Type : GPON           Vendor-Sn   : SN9
  Wavelength  : 1490(nm)       TxPower     : 4.5(dbm)
  RxPower-Upper : -8(dbm)      Supply-Vol  : 3.3(v)
"""
MODULE_ONLY = "Optical module information:\n  Module-Type : GPON\n"
CASES = {
    'lengkap': {
        'show card': CARDS, 'show fan': FAN, 'show process': PROCESS,
        'show gpon onu state gpon-olt_1/1/1': GPON_STATE,
        'show running-config interface gpon-olt_1/1/1': PON_CONFIG,
        'show interface optical-module-info gpon-olt_1/1/1': OPTICS,
        'show running-config interface gpon-olt_1/1/2': '%Error 20200: Invalid command',
        'show interface optical-module-info gpon-olt_1/1/2': MODULE_ONLY,
        'show running-config interface gpon-olt_1/1/3': 'pendek\nshutdown',
        'show epon onu state epon-olt_1/2/1': EPON_STATE,
    },
    'suhu dari show fan': {'show card': CARDS, 'show fan': FAN2},
    'kosong': {},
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
    slots = (1, 2, 9) if name == 'lengkap' else ()
    results.append({'name': name, 'outputs': outputs,
                    'chassis': collector.collect_chassis_info(),
                    'pon': {str(s): collector.collect_pon_port_stats(s) for s in slots}})
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'chassis_pon.json'
out.write_text(json.dumps(results, indent=1) + '\n')
for case in results:
    c = case['chassis']
    print(case['name'], c['temperature'], len(c['cards']), len(c['fans']),
          {k: len(v) for k, v in case['pon'].items()})
