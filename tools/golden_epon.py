#!/usr/bin/env python3
"""Buat tests/golden/epon_light.json dari `_collect_epon_onus_fast` Python.

Pemakaian: python3 tools/golden_epon.py ../nms-ztec320
Keluaran CLI di sini karangan, bukan dari OLT mana pun.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
from telnet_client import TelnetCollector  # noqa: E402

STATE = """OnuIndex             OnuStatus   AuthInfo   MacAddress
---------------------------------------------------------
epon-onu_1/2/1:1     online      mac        aabb.ccdd.0001
  epon-onu_1/2/1:2   Power Off   mac        aabb.ccdd.0002
epon-onu_1/2/1:3     offline     mac        0000.0000.0000
epon-onu_1/2/1:4     LOS         mac        bukan-mac
epon-onu_1/2/1:5     DyingGasp   mac        AABB.CCDD.0005
epon-onu_1/2/1:105   Online      mac        aabb.ccdd.0105
epon-onu_1/2/1:6     unknown     mac        aabb.ccdd.0006
baris rusak
ONU Number: 7/7
"""
POWER = """           OLT                  ONU              Attenuation
--------------------------------------------------------------------------
 up      Rx :-21.5(dbm)      Tx:2.25(dbm)        23.75(dB)
 down    Tx :3.5(dbm)        Rx:-18(dbm)         21.5(dB)
"""
IFACE = 'show pon power attenuation epon-onu_1/2/1:'


def scenario(name, outputs):
    asked = []

    class Link:
        def write(self, *_):
            pass

        def close(self):
            pass

    def send(tn, command, timeout=15):
        asked.append([command, timeout])
        return outputs.get(command, '')

    collector = TelnetCollector('192.0.2.1', 'uji', 'uji', 23)
    collector._connect = lambda: Link()
    collector._send_command = send
    onus = collector._collect_epon_onus_fast()
    return {'name': name, 'outputs': outputs, 'onus': onus, 'asked': asked}


cards = """Rack Shelf Slot CfgType RealType Port HardVer SoftVer Status
1    1     2    ETGO    ETGOD    2    V1.0    V2.1    INSERVICE
1    1     3    ETGO    ETGOD    8    V1.0    V2.1    OFFLINE
1    1     4    GTGH    GTGHK    16   V1.0    V2.1    INSERVICE
"""
cases = [
    scenario('tanpa kartu EPON', {'show card': '', 'show epon onu state': ''}),
    scenario('global', {'show card': 'x', 'show epon onu state': STATE,
                        IFACE + '1': POWER, IFACE + '105': '%Error 123: gagal'}),
    scenario('per port', {'show card': cards, 'show epon onu state epon-olt_1/2/1': STATE,
                          IFACE + '1': POWER}),
    scenario('per port kosong jatuh ke global', {'show card': cards, 'show epon onu state': STATE}),
]
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'epon_light.json'
out.write_text(json.dumps(cases, indent=1) + '\n')
print({c['name']: (len(c['onus']), len(c['asked'])) for c in cases})
