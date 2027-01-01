#!/usr/bin/env python3
"""Buat tests/golden/olt_config.json dari parser konfigurasi OLT versi Python.

Pemakaian: python3 tools/golden_config.py ../nms-ztec320
Keluaran CLI di sini karangan, bukan dari OLT mana pun.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
os.environ.setdefault('SECRET_KEY', 'x' * 40)
from telnet_client import TelnetCollector  # noqa: E402

RUNNING = """!
vlan database
 vlan 1,30,69,88
 vlan 30
  name PPPOE
 vlan 69
  name  Hotspot Warga
!
 vlan 88
hostname uji
  name BukanNama
!
interface vlan 69
 ip address 192.0.2.1 255.255.255.0
interface vlan abc
onu profile vlan pppoe tag-mode tag cvlan 30 pri 1
onu profile vlan hotspot tag-mode tag cvlan 69
onu profile vlan tamu tag-mode tag cvlan 30
onu profile vlan rusak tag-mode tag cvlan x pri 2
onu profile vlan pendek tag-mode untag
"""
TYPES = """ONU type name:          F660
PON type:               gpon
Description:            4GE,2POTS: WIFI
Max T-CONT:             8
Max GEM port:           32
Max switch per slot:    8
Max IP host:            5
Max VEIP:               0(default: 1 VEIP)

ONU type name:          F670L
PON type:               gpon
Max T-CONT:             tidak
Max VEIP:               none
ONU type name:          HG8245
Description:
"""
TCONT = """Profile name :default
 Type   FBW(kbps)   ABW(kbps)   MBW(kbps)   Priority   Weight
 1      10000       0           0           N/A        N/A
Profile name :100M
 4      0           0           102400      N/A        N/A
 pendek 1
"""
TRAFFIC = """Profile name :default
 SIR(kbps)   PIR(kbps)   CBS(kb)   PBS(kb)
 9953280     9953280     default   default
Profile name :10M
 10240       10240
"""
WAN = """Profile name :wan-a
 IP Address      Netmask          Gateway        DNS1       DNS2
 -----------------------------------------------------------
 192.0.2.10      255.255.255.0    192.0.2.1      192.0.2.53
 192.0.2.11      255.255.255.0
Profile name :wan-b
 -
Total 2
"""
CASES = {
    'lengkap': {'show vlan summary': 'All VLAN:\n 1,30,69,88-90,151\n 200\n 5-x,7\n',
                'show running-config': RUNNING, 'show onu-type': TYPES,
                'show gpon profile tcont': TCONT, 'show gpon profile traffic': TRAFFIC,
                'show gpon profile wan-ip': WAN},
    'wan-ip tidak didukung': {'show running-config': RUNNING,
                              'show gpon profile wan-ip': '%Error 20200: Invalid'},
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
    collector._send_command_idle = lambda tn, command, *a, o=outputs, **k: o.get(command, '')
    results.append({'name': name, 'outputs': outputs, 'want': {
        'vlans': collector.collect_vlans(), 'onu_types': collector.collect_onu_types(),
        'speed': collector.collect_speed_profiles(), 'wan': collector.collect_wan_ip_profiles()}})
out = Path(__file__).resolve().parent.parent / 'tests' / 'golden' / 'olt_config.json'
out.write_text(json.dumps(results, indent=1) + '\n')
for case in results:
    w = case['want']
    print(case['name'], len(w['vlans']), len(w['onu_types']), len(w['speed']['tcont']),
          len(w['speed']['traffic']), len(w['wan']))
