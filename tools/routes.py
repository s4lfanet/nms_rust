#!/usr/bin/env python3
"""Tulis docs/ROUTES.md: semua rute NMS Python dan mana yang sudah di Rust.

Pakai: tools/routes.py <folder nms-ztec320>
"""
import os
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

NATIVE = {
    ('GET', '/api/snmp/report.pdf'),
    ('GET', '/api/snmp/settings'), ('PUT', '/api/snmp/settings'),
    ('POST', '/api/profile/logo'),
    ('POST', '/api/onu/<int:onu_id>/acs/config'),
    ('GET', '/api/onu/<int:onu_id>/acs'),
    ('POST', '/api/acs/devices/<int:device_id>/config'),
    ('GET', '/api/system/update/check'),
    ('POST', '/api/genieacs/sync'),
    ('GET', '/api/cloudflare/status'),
    ('GET', '/api/cloudflare/logs'),
    ('POST', '/api/cloudflare/install'),
    ('POST', '/api/cloudflare/configure'),
    ('POST', '/api/cloudflare/start'),
    ('POST', '/api/cloudflare/stop'),
    ('POST', '/api/ftth/photos/<kind>/<int:node_id>'),
    ('POST', '/api/incidents/<int:inc_id>/photos'),
    ('POST', '/api/action-logs/archive'),
    ('GET', '/api/traffic/grid'),
    ('GET', '/api/traffic/live'),
    ('POST', '/api/onu/<int:onu_id>/migrate'),
    ('POST', '/api/olt/<int:olt_id>/migrate-batch'),
    ('POST', '/api/olt/migrate-cross-olt'),
    ('GET', '/api/olt/<int:olt_id>/pon-stats/<int:slot>'),
    *(('GET', f'/api/reports/{name}.<fmt>')
      for name in ('inventory', 'poor-rx', 'long-offline', 'alarms', 'olt-sla')),
    ('POST', '/api/pre-register'),
    ('POST', '/api/olt/copy-config'),
    ('GET', '/manifest.webmanifest'), ('GET', '/api/public/health'), ('POST', '/api/ftth/auto-route'),
    # Aktif hanya dengan NMS_RUST_SYNC=1.
    ('POST', '/api/olt/<int:olt_id>/sync'), ('POST', '/api/olt/sync-all'),
    ('POST', '/api/olt/<int:olt_id>/refresh-signal'),
    ('POST', '/api/olt/<int:olt_id>/backup-config'),
    ('POST', '/api/onu/<int:onu_id>/update'),('GET', '/api/genieacs/bulk/jobs/<int:job_id>'), ('GET', '/api/genieacs/bulk/options'), ('POST', '/api/onu/<int:onu_id>/replace'), ('POST', '/api/olt/<int:olt_id>/uplink/refresh'), ('POST', '/api/onu/<int:onu_id>/section-config'), ('POST', '/api/onu/<int:onu_id>/wan-service/<int:svc_idx>'), ('DELETE', '/api/onu/<int:onu_id>/wan-service/<int:svc_idx>'), ('POST', '/api/onu/<int:onu_id>/delete'), ('GET', '/api/onu/<int:onu_id>/traffic'), ('GET', '/api/olt/<int:olt_id>/speed-profiles-full'), ('POST', '/api/olt/<int:olt_id>/discover-slots'), ('POST', '/api/olt/<int:olt_id>/system-config'), ('GET', '/api/snmp/report'), ('GET', '/api/snmp/billing'), ('GET', '/api/snmp/graph'), ('GET', '/logout'), ('GET', '/favicon.ico'), ('GET', '/branding/favicon.ico'), ('GET', '/branding/favicon.png'), ('GET', '/branding/apple-touch-icon.png'), ('GET', '/api/vps-routes'), ('POST', '/api/vps-routes'), ('DELETE', '/api/vps-routes/<int:rid>'), ('POST', '/api/vps-routes/<int:rid>/apply'), ('POST', '/api/olt'), ('POST', '/api/olt/test-connection'), ('POST', '/api/olt/<int:olt_id>/test-connection'), ('POST', '/api/onu/<int:onu_id>/refresh-status'), ('POST', '/api/onu/<int:onu_id>/resync-config'), ('GET', '/api/onu/<int:onu_id>/live-detail'), ('POST', '/api/scan-unconfigured'), ('GET', '/api/olt/<int:olt_id>/rack'), ('GET', '/api/syslog/search'), ('POST', '/api/syslog/clear'), ('POST', '/api/onu/<int:onu_id>/action'), ('POST', '/api/onu/<int:onu_id>/save-config'), ('POST', '/api/onu/<int:onu_id>/update-field'), ('GET', '/api/olt/<int:olt_id>/onu-types'), ('GET', '/api/olt/<int:olt_id>/vlans'), ('GET', '/api/olt/<int:olt_id>/pon-ports'), ('GET', '/api/onu-types'), ('POST', '/api/olt/<int:olt_id>/onu-type/add'), ('POST', '/api/olt/<int:olt_id>/onu-type/<int:type_id>/delete'), ('POST', '/api/olt/<int:olt_id>/sla/add'), ('POST', '/api/olt/<int:olt_id>/sla/<int:profile_id>/delete'), ('PUT', '/api/olt/<int:olt_id>/fan-config'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/vlan'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/vlan/remove'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/ip'), ('POST', '/api/olt/<int:olt_id>/pon-port/<int:port_id>/edit'), ('POST', '/api/olt/<int:olt_id>/pon-port/<int:port_id>/toggle'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/toggle'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/description'), ('POST', '/api/olt/<int:olt_id>/uplink/<int:uplink_id>/configure'), ('POST', '/api/olt/<int:olt_id>/tcont/add'), ('POST', '/api/olt/<int:olt_id>/tcont/<int:profile_id>/delete'), ('POST', '/api/olt/<int:olt_id>/traffic/add'), ('POST', '/api/olt/<int:olt_id>/traffic/<int:profile_id>/delete'), ('POST', '/api/olt/<int:olt_id>/vlan/create'), ('POST', '/api/olt/<int:olt_id>/vlan/<int:vlan_id>/delete'), ('POST', '/api/olt/<int:olt_id>/vlan/<int:vlan_id>/rename'), ('GET', '/api/olt/<int:olt_id>/speed-profiles'), ('POST', '/api/olt/<int:olt_id>/wan-ip/add'), ('POST', '/api/olt/<int:olt_id>/wan-ip/<int:profile_id>/delete'), ('POST', '/api/onu/<int:onu_id>/tr069/add-wan'), ('POST', '/api/onu/<int:onu_id>/tr069/wan-bind'), ('POST', '/api/olt/<int:olt_id>/write-config'), ('POST', '/api/olt/<int:olt_id>/backup-save'), ('POST', '/api/olt/<int:olt_id>/cli-users'), ('DELETE', '/api/olt/<int:olt_id>/cli-users'), ('POST', '/api/olt/<int:olt_id>/snmp-communities'), ('DELETE', '/api/olt/<int:olt_id>/snmp-communities'), ('PUT', '/api/olt/<int:olt_id>'), ('GET', '/api/onu/<int:onu_id>/live-info'), ('POST', '/api/onu/<int:onu_id>/get-status'), ('GET', '/api/olt/<int:olt_id>/fan-config'), ('GET', '/api/olt/<int:olt_id>/uplinks/live-traffic'), ('GET', '/api/olt/<int:olt_id>/pon-port/<int:port_id>/optical'), ('GET', '/api/onu/<int:onu_id>/history'), ('GET', '/api/olt/<int:olt_id>/olt-logs'), ('GET', '/api/olt/<int:olt_id>/cli-users'), ('GET', '/api/olt/<int:olt_id>/snmp-communities'), ('GET', '/api/onu/<int:onu_id>/running-config'), ('GET', '/api/system/backups/<filename>'), ('DELETE', '/api/olt/<int:olt_id>'), ('POST', '/api/onu/<int:onu_id>/move'), ('GET', '/api/bot-config/whatsapp-native/status'), ('GET', '/api/bot-config/whatsapp-native/qr'), ('POST', '/api/bot-config/whatsapp-native/test'), ('POST', '/api/bot-config/telegram/test'), ('POST', '/api/ftth/import'), ('GET', '/api/onu/<int:onu_id>/tr069'), ('GET', '/api/mikrotik/security'), ('GET', '/'), ('POST', '/api/mikrotik/security/audit/<int:dev_id>'), ('POST', '/api/snmp/test'), ('GET', '/api/snmp/ports/<int:port_id>/live'), ('POST', '/api/system/backup-db'), ('GET', '/api/acs/devices/<int:device_id>/cr'), ('PUT', '/api/acs/devices/<int:device_id>/tags'), ('POST', '/api/acs/tags/bulk'), ('GET', '/api/snmp/topology'), ('GET', '/api/acs/overview'), ('GET', '/api/acs/settings'), ('PUT', '/api/acs/settings'), ('GET', '/api/acs/enrolment'), ('POST', '/api/acs/enrolment/<action>'), ('GET', '/<path:path>'), ('POST', '/api/genieacs/bulk/preview'), ('POST', '/api/bot-config/whatsapp/test'), ('POST', '/api/bot-config/whatsapp-native/logout'), ('POST', '/api/bot-config/whatsapp-native/reconnect'), ('GET', '/api/olt/<int:olt_id>/chassis'), ('POST', '/api/onu/<int:onu_id>/tr069/pppoe'), ('GET', '/api/genieacs/stale'), ('POST', '/api/onu/<int:onu_id>/tr069/reboot'), ('POST', '/api/onu/<int:onu_id>/tr069/refresh'), ('POST', '/api/onu/<int:onu_id>/tr069/factory-reset'), ('POST', '/api/onu/<int:onu_id>/tr069/wifi'), ('POST', '/api/onu/<int:onu_id>/tr069/params'), ('POST', '/api/onu/<int:onu_id>/tr069/add-object'), ('POST', '/api/onu/<int:onu_id>/tr069/del-object'), ('POST', '/api/genieacs/test'), ('DELETE', '/api/genieacs/faults/<path:fault_id>'), ('GET', '/api/genieacs/faults'), ('GET', '/api/onu/<int:onu_id>/tr069/tasks'), ('DELETE', '/api/olt/<int:olt_id>/image'), ('DELETE', '/api/olt-models/<key>/image'), ('POST', '/api/onu/<int:onu_id>/tr069/pin'), ('POST', '/api/onu/<int:onu_id>/tr069/unpin'), ('GET', '/api/ws-token'), ('GET', '/api/olt/<int:olt_id>/backup/<int:backup_id>/download'), ('GET', '/api/olt/<int:olt_id>/image'), ('GET', '/api/olt-models/<key>/image'), ('GET', '/api/ftth/photos/<kind>/<int:node_id>/<name>'), ('GET', '/api/incidents/<int:inc_id>/photos/<name>'), ('GET', '/api/onu/<int:onu_id>/diagnosis'), ('GET', '/api/mikrotik/mac-match'), ('POST', '/api/mikrotik/mac-match'), ('POST', '/api/onu/<int:onu_id>/ping'), ('POST', '/api/vps-routes/test'), ('GET', '/api/mikrotik/security/blocked'), ('POST', '/api/mikrotik/security/block'), ('POST', '/api/mikrotik/security/unblock'), ('POST', '/api/mikrotik/<int:dev_id>/test'), ('GET', '/api/ip-lookup/settings'), ('GET', '/api/olt-models'), ('GET', '/api/mikrotik/security/settings'), ('PUT', '/api/mikrotik/security/settings'), ('POST', '/api/mikrotik'), ('PUT', '/api/mikrotik/<int:dev_id>'), ('DELETE', '/api/mikrotik/<int:dev_id>'), ('DELETE', '/api/profile/logo'), ('GET', '/api/ztp-logs'), ('GET', '/api/olt/<int:olt_id>/sync-logs'),
          ('DELETE', '/api/system/backups/<filename>'), ('POST', '/api/system/backups/cleanup'),
          ('GET', '/api/auth/me'), ('POST', '/api/auth/login'), ('POST', '/api/auth/logout'),
          ('GET', '/api/users'), ('GET', '/api/permissions'), ('POST', '/api/user'),
          ('GET', '/api/user/<int:uid>'), ('PUT', '/api/user/<int:uid>'),
          ('DELETE', '/api/user/<int:uid>'), ('POST', '/api/role'), ('PUT', '/api/role/<int:rid>'),
          ('DELETE', '/api/role/<int:rid>'), ('POST', '/api/profile'),
          ('GET', '/api/dashboard'), ('GET', '/api/dashboard/pulse'), ('GET', '/api/technicians'),
          ('GET', '/api/all-onus'),
          *(('GET', '/api/olt/<int:olt_id>' + tail) for tail in (
              '', '/pon-structure', '/onu-types-full', '/uplinks', '/vlans/db', '/wan-ip-profiles',
              '/sync-history', '/onu-status-history')),
          *(('GET', '/api/ftth/' + tail) for tail in (
              'otb', 'odc', 'odp', 'odp/<int:odp_id>/ports', 'jc', 'cores/<owner_type>/<int:owner_id>',
              'cores/<int:core_id>/history', 'paths', 'available-onus', 'tree')),
          ('GET', '/api/ftth/stats'), ('GET', '/api/ftth/pon'), ('GET', '/api/notifications'),
          ('GET', '/api/uptime/onu/<int:onu_id>'), ('GET', '/api/uptime/olt/<int:olt_id>'),
          ('GET', '/api/technician-areas'), ('GET', '/api/technician-areas/nodes'), ('GET', '/api/incidents'),
          ('GET', '/api/incidents/<int:inc_id>'), ('GET', '/api/onu/<int:onu_id>/detail'), ('GET', '/api/onu/<int:onu_id>/rx-history'),
          ('GET', '/api/onu/lookup/<int:olt_id>/<int:frame>/<int:port>/<int:onu_num>'),
          ('GET', '/api/olt/<int:olt_id>/pon-port/<int:port_id>/onus'),
          ('GET', '/api/olt/<int:olt_id>/pon-port-by-name/<path:port_name>/onus'),
          ('GET', '/api/customization/signal-filter'), ('GET', '/api/customization/rx-colors'),
          ('POST', '/api/notifications/<int:notif_id>/read'), ('POST', '/api/notifications/read-all'),
          ('POST', '/api/notifications/<int:notif_id>/acknowledge'), ('POST', '/api/notifications/acknowledge-all'),
          ('DELETE', '/api/notifications/<int:notif_id>'), ('POST', '/api/notifications/clear'),
          ('DELETE', '/api/maintenance/<int:window_id>'),
          ('POST', '/api/technician-areas'), ('PUT', '/api/technician-areas/scope'),
          ('POST', '/api/technician-areas/bulk'), ('DELETE', '/api/technician-areas/<int:area_id>'),
          ('POST', '/api/template'), ('PUT', '/api/template/<int:tid>'), ('DELETE', '/api/template/<int:tid>'),
          ('POST', '/api/tr069'), ('PUT', '/api/tr069/<int:pid>'), ('DELETE', '/api/tr069/<int:pid>'),
          ('PUT', '/api/alert-rules/<int:rule_id>'), ('POST', '/api/maintenance'),
          ('POST', '/api/customization/reset'), ('POST', '/api/customization/column'),
          ('POST', '/api/customization/signal-filter'), ('POST', '/api/customization/rx-colors'),
          ('PUT', '/api/system-config'), ('POST', '/api/ztp-config'), ('POST', '/api/ftth/paths'),
          ('PUT', '/api/ftth/paths/<int:path_id>'), ('DELETE', '/api/ftth/paths/<int:path_id>'),
          ('DELETE', '/api/ftth/pon/<int:pon_id>'), ('PUT', '/api/ftth/otb-port/<int:port_id>'),
          ('POST', '/api/onu/<int:onu_id>/map-lock'), ('POST', '/api/incidents/<int:inc_id>/notes'),
          ('POST', '/api/push/subscribe'), ('POST', '/api/push/unsubscribe'),
          ('DELETE', '/api/olt/<int:olt_id>/backup/<int:backup_id>'),
          ('PUT', '/api/dnsmon/domains/<int:did>'),
          ('GET', '/api/search'), ('GET', '/api/alerts/history'), ('GET', '/api/ftth/otb/<int:otb_id>/ports'),
          ('GET', '/api/ftth/pon/real/<int:olt_id>'), ('GET', '/api/ftth/cores/<int:core_id>/history'),
          ('GET', '/api/olt/<int:olt_id>/sync-status'), ('GET', '/api/customization/columns'),
          ('GET', '/api/ztp-options'), ('GET', '/api/ftth/budget-settings'),
          ('GET', '/api/technician-areas/scope'),
          ('GET', '/api/public/branding'),
    ('GET', '/api/ftth/map'),
    ('GET', '/api/ftth/export.json'),
    ('GET', '/api/ftth/export'),
    ('GET', '/api/all-onus/export'),
    ('GET', '/api/snmp/search'),
    ('POST', '/api/ftth/odp/<int:odp_id>/seed-onu-coords'),
    ('DELETE', '/api/ftth/photos/<kind>/<int:node_id>/<name>'),
    ('PUT', '/api/olt/<int:olt_id>/auto-backup'),
    ('PUT', '/api/system/backup-auto'),
    ('DELETE', '/api/snmp/devices/<int:device_id>'),
    ('POST', '/api/ftth/parse-maps-link'),
    ('GET', '/api/ftth/photos/<kind>/<int:node_id>'),
    ('GET', '/api/snmp/summary'),
    ('GET', '/api/snmp/olt-links'),
    ('GET', '/api/snmp/devices/<int:device_id>/tables'),
    ('GET', '/api/snmp/ports/<int:port_id>'),
    ('POST', '/api/snmp/maintenance'),
    ('DELETE', '/api/snmp/maintenance/<int:mid>'),
    ('POST', '/api/snmp/olt-links'),
    ('DELETE', '/api/snmp/olt-links/<int:lid>'),
    ('POST', '/api/snmp/devices/<int:did>/rules'),
    ('PUT', '/api/snmp/rules/<int:rid>'),
    ('DELETE', '/api/snmp/rules/<int:rid>'),
    ('PUT', '/api/snmp/ports/<int:port_id>'),
    ('GET', '/api/flow/overview'),
    ('GET', '/api/flow/clients'),
    ('GET', '/api/flow/client/<path:ip>'),
    ('GET', '/api/flow/interfaces'),
    ('PUT', '/api/traps/settings'),
    ('PUT', '/api/flow/settings'),
    ('POST', '/api/syslog/settings'),
    ('POST', '/api/incidents/<int:inc_id>/status'),
    ('DELETE', '/api/ftth/otb/<int:otb_id>'),
    ('DELETE', '/api/ftth/odc/<int:odc_id>'),
    ('DELETE', '/api/ftth/odp/<int:odp_id>'),
    ('DELETE', '/api/ftth/jc/<int:jc_id>'),
    ('DELETE', '/api/ftth/odp-port/<int:port_id>'),
    ('POST', '/api/ai/settings'), ('PUT', '/api/acs/devices/<int:device_id>/label'),
    ('PUT', '/api/acs/devices/<int:device_id>/cr'), ('DELETE', '/api/acs/devices/<int:device_id>/cr'),
    ('PUT', '/api/system/server-thresholds'), ('PUT', '/api/ip-lookup/settings'),
    ('PUT', '/api/bot-config/<string:bot_type>'),
    ('GET', '/api/action-logs'), ('GET', '/api/bot-config'), ('GET', '/api/ai/settings'),
    ('GET', '/api/push/vapid-key'), ('GET', '/api/onu/next-id'),
    ('GET', '/api/ftth/quality'), ('GET', '/api/ftth/trace/onu/<int:onu_id>'),
    ('GET', '/api/ftth/impact/<node_type>/<int:node_id>'),
          ('GET', '/api/downdetector/overview'),
          ('GET', '/api/dnsmon/overview'),
          ('GET', '/api/downdetector/targets/<int:tid>/history'),
          ('POST', '/api/downdetector/targets'),
          ('PUT', '/api/downdetector/targets/<int:tid>'),
          ('DELETE', '/api/downdetector/targets/<int:tid>'),
          ('PUT', '/api/downdetector/settings'),
          ('POST', '/api/dnsmon/resolvers'),
          ('PUT', '/api/dnsmon/resolvers/<int:rid>'),
          ('DELETE', '/api/dnsmon/resolvers/<int:rid>'),
          ('POST', '/api/dnsmon/domains'),
          ('DELETE', '/api/dnsmon/domains/<int:did>'),
          ('GET', '/api/genieacs/settings'),
          ('GET', '/api/genieacs/status'),
          ('GET', '/api/acs/provider'),
          ('GET', '/api/acs/pins'),
          ('GET', '/api/acs/map-history'),
          ('GET', '/api/acs/tags'),
          ('GET', '/api/acs/silent'),
          ('GET', '/api/acs/tasks'),
          ('GET', '/api/acs/faults'),
          ('POST', '/api/acs/provider'),
          ('POST', '/api/genieacs/settings'),
          ('PUT', '/api/acs/pins'),
          ('POST', '/api/acs/faults/ack'),
          ('POST', '/api/acs/map'), ('DELETE', '/api/acs/map/<int:onu_id>'), ('POST', '/api/acs/reconcile'),
          ('GET', '/api/acs/remote'),
          ('GET', '/api/acs/devices'), ('GET', '/api/acs/devices/<int:device_id>'),
          ('GET', '/api/acs/devices/<int:device_id>/config'),
          ('POST', '/api/acs/devices/<int:device_id>/action'), ('POST', '/api/onu/<int:onu_id>/acs/action'),
          ('POST', '/api/acs/devices/<int:device_id>/tasks/<int:task_id>/cancel'),
          ('POST', '/api/onu/<int:onu_id>/acs/tasks/<int:task_id>/cancel'), ('POST', '/api/acs/remote/test'),
          ('POST', '/api/ftth/otb'),
          ('POST', '/api/ftth/odc'),
          ('POST', '/api/ftth/odp'),
          ('POST', '/api/ftth/jc'),
          ('PUT', '/api/ftth/otb/<int:otb_id>'),
          ('PUT', '/api/ftth/odc/<int:odc_id>'),
          ('PUT', '/api/ftth/odp/<int:odp_id>'),
          ('PUT', '/api/ftth/jc/<int:jc_id>'),
          ('PUT', '/api/ftth/odp-port/<int:port_id>'),
          ('POST', '/api/ftth/jc/<int:jc_id>/splice'),
          ('PUT', '/api/ftth/jc/<int:jc_id>/splice/<int:splice_id>'),
          ('DELETE', '/api/ftth/jc/<int:jc_id>/splice/<int:splice_id>'),
          ('POST', '/api/ftth/pon'),
          ('PUT', '/api/ftth/pon/<int:pon_id>'),
          ('PUT', '/api/ftth/cores/<owner_type>/<int:owner_id>/<int:core_number>'),
          ('PUT', '/api/ftth/budget-settings'),
          ('PUT', '/api/ftth/map-config'), ('GET', '/api/v1/onus'), ('GET', '/api/v1/onus/<int:onu_id>'),
          ('GET', '/api/v1/olts'), ('GET', '/api/v1/olts/<int:olt_id>'), ('GET', '/api/v1/alerts'),
          ('GET', '/api/v1/link-states'), ('GET', '/api/v1/tokens'), ('POST', '/api/v1/tokens'),
          ('POST', '/api/v1/tokens/<int:token_id>/revoke'),
          ('GET', '/api/snmp/devices/<int:device_id>/vlans'),
          ('GET', '/api/snmp/devices/<int:device_id>/wireless'),
          ('GET', '/api/snmp/devices/<int:device_id>/sparks'), ('GET', '/api/traffic/meta'), ('GET', '/api/traffic/history'), ('GET', '/api/metrics/history'),
          ('GET', '/api/template'), ('GET', '/api/tr069'), ('GET', '/api/ztp-config'),
          ('GET', '/api/incidents/report'), ('GET', '/api/system-config'), ('GET', '/api/action-logs/verify'), ('GET', '/api/mikrotik'),
          ('GET', '/api/mikrotik/link-state'), ('GET', '/api/onu/<int:onu_id>/link-state'),
          ('GET', '/api/onu/<int:onu_id>/pppoe-events'), ('GET', '/api/olt/<int:olt_id>/backups'),
          ('GET', '/api/ftth/map-config'), ('GET', '/api/ftth/map/onu-pins'), ('GET', '/api/snmp/devices'), ('GET', '/api/snmp/devices/<int:device_id>'),
          ('GET', '/api/snmp/devices/<int:device_id>/metrics'), ('GET', '/api/snmp/devices/<int:did>/rules'),
          ('GET', '/api/snmp/maintenance'), ('GET', '/api/alerts/history'), ('GET', '/api/alert-rules'), ('GET', '/api/maintenance')}


def main():
    out = Path(__file__).resolve().parent.parent / 'docs' / 'ROUTES.md'
    with tempfile.TemporaryDirectory() as data:
        os.environ.update(NMS_DATA_DIR=data, FLASK_ENV='development',
                          DATABASE_URL='sqlite:///:memory:')
        sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'backend'))
        from app import app

        groups = defaultdict(list)
        for rule in app.url_map.iter_rules():
            module = app.view_functions[rule.endpoint].__module__
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                groups[module].append((rule.rule, method))

    total = sum(len(v) for v in groups.values())
    done = sum((m, p) in NATIVE for v in groups.values() for p, m in v)
    lines = ['# Status migrasi rute', '',
             f'{done} dari {total} rute (metode + jalur) sudah dijawab Rust. '
             'Sisanya diteruskan ke Python.', '',
             'Dibuat oleh `tools/routes.py`.']
    for module, rows in sorted(groups.items()):
        moved = sum((m, p) in NATIVE for p, m in rows)
        lines += ['', f'## {module} ({moved}/{len(rows)})', '',
                  '| Metode | Jalur | Rust |', '|---|---|---|']
        lines += [f'| {m} | `{p}` | {"ya" if (m, p) in NATIVE else "-"} |' for p, m in sorted(rows)]
    out.write_text('\n'.join(lines) + '\n')
    print(f'{done}/{total} → {out}')


if __name__ == '__main__':
    main()
