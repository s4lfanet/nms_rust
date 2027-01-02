# Status migrasi rute

435 dari 477 rute (metode + jalur) sudah dijawab Rust. Sisanya diteruskan ke Python.

Dibuat oleh `tools/routes.py`.

## app (2/3)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/` | ya |
| GET | `/<path:path>` | ya |
| GET | `/metrics` | - |

## flask.app (0/1)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/static/<path:filename>` | - |

## routes_acs (19/21)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/acs/devices` | ya |
| GET | `/api/acs/devices/<int:device_id>` | ya |
| POST | `/api/acs/devices/<int:device_id>/action` | ya |
| GET | `/api/acs/devices/<int:device_id>/config` | ya |
| POST | `/api/acs/devices/<int:device_id>/config` | ya |
| POST | `/api/acs/devices/<int:device_id>/tasks/<int:task_id>/cancel` | ya |
| POST | `/api/acs/map` | ya |
| GET | `/api/acs/map-history` | ya |
| DELETE | `/api/acs/map/<int:onu_id>` | ya |
| GET | `/api/acs/pins` | ya |
| PUT | `/api/acs/pins` | ya |
| POST | `/api/acs/reconcile` | ya |
| GET | `/api/acs/remote` | ya |
| POST | `/api/acs/remote` | - |
| POST | `/api/acs/remote/migrate` | - |
| POST | `/api/acs/remote/test` | ya |
| GET | `/api/acs/silent` | ya |
| GET | `/api/onu/<int:onu_id>/acs` | ya |
| POST | `/api/onu/<int:onu_id>/acs/action` | ya |
| POST | `/api/onu/<int:onu_id>/acs/config` | ya |
| POST | `/api/onu/<int:onu_id>/acs/tasks/<int:task_id>/cancel` | ya |

## routes_acs_admin (15/15)

| Metode | Jalur | Rust |
|---|---|---|
| DELETE | `/api/acs/devices/<int:device_id>/cr` | ya |
| GET | `/api/acs/devices/<int:device_id>/cr` | ya |
| PUT | `/api/acs/devices/<int:device_id>/cr` | ya |
| PUT | `/api/acs/devices/<int:device_id>/label` | ya |
| PUT | `/api/acs/devices/<int:device_id>/tags` | ya |
| GET | `/api/acs/enrolment` | ya |
| POST | `/api/acs/enrolment/<action>` | ya |
| GET | `/api/acs/faults` | ya |
| POST | `/api/acs/faults/ack` | ya |
| GET | `/api/acs/overview` | ya |
| GET | `/api/acs/settings` | ya |
| PUT | `/api/acs/settings` | ya |
| GET | `/api/acs/tags` | ya |
| POST | `/api/acs/tags/bulk` | ya |
| GET | `/api/acs/tasks` | ya |

## routes_ai (2/6)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/ai/ask` | - |
| GET | `/api/ai/settings` | ya |
| POST | `/api/ai/settings` | ya |
| POST | `/api/ai/test` | - |
| POST | `/api/ai/transcribe` | - |
| POST | `/api/internal/ai/wa-inbound` | - |

## routes_api_v1 (9/9)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/v1/alerts` | ya |
| GET | `/api/v1/link-states` | ya |
| GET | `/api/v1/olts` | ya |
| GET | `/api/v1/olts/<int:olt_id>` | ya |
| GET | `/api/v1/onus` | ya |
| GET | `/api/v1/onus/<int:onu_id>` | ya |
| GET | `/api/v1/tokens` | ya |
| POST | `/api/v1/tokens` | ya |
| POST | `/api/v1/tokens/<int:token_id>/revoke` | ya |

## routes_auth (4/4)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/auth/login` | ya |
| POST | `/api/auth/logout` | ya |
| GET | `/api/auth/me` | ya |
| GET | `/logout` | ya |

## routes_auto_provision (4/4)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/ztp-config` | ya |
| POST | `/api/ztp-config` | ya |
| GET | `/api/ztp-logs` | ya |
| GET | `/api/ztp-options` | ya |

## routes_cloudflare (6/6)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/cloudflare/configure` | ya |
| POST | `/api/cloudflare/install` | ya |
| GET | `/api/cloudflare/logs` | ya |
| POST | `/api/cloudflare/start` | ya |
| GET | `/api/cloudflare/status` | ya |
| POST | `/api/cloudflare/stop` | ya |

## routes_dashboard (6/6)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/all-onus` | ya |
| GET | `/api/all-onus/export` | ya |
| GET | `/api/dashboard` | ya |
| GET | `/api/dashboard/pulse` | ya |
| GET | `/api/search` | ya |
| GET | `/api/technicians` | ya |

## routes_downdetector (13/14)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/dnsmon/domains` | ya |
| DELETE | `/api/dnsmon/domains/<int:did>` | ya |
| PUT | `/api/dnsmon/domains/<int:did>` | ya |
| GET | `/api/dnsmon/overview` | ya |
| POST | `/api/dnsmon/resolvers` | ya |
| DELETE | `/api/dnsmon/resolvers/<int:rid>` | ya |
| PUT | `/api/dnsmon/resolvers/<int:rid>` | ya |
| GET | `/api/downdetector/overview` | ya |
| POST | `/api/downdetector/run` | - |
| PUT | `/api/downdetector/settings` | ya |
| POST | `/api/downdetector/targets` | ya |
| DELETE | `/api/downdetector/targets/<int:tid>` | ya |
| PUT | `/api/downdetector/targets/<int:tid>` | ya |
| GET | `/api/downdetector/targets/<int:tid>/history` | ya |

## routes_flow (5/6)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/flow/client/<path:ip>` | ya |
| GET | `/api/flow/clients` | ya |
| GET | `/api/flow/interfaces` | ya |
| GET | `/api/flow/overview` | ya |
| PUT | `/api/flow/settings` | ya |
| GET | `/api/flow/status` | - |

## routes_ftth (59/59)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/ftth/auto-route` | ya |
| GET | `/api/ftth/available-onus` | ya |
| GET | `/api/ftth/budget-settings` | ya |
| PUT | `/api/ftth/budget-settings` | ya |
| GET | `/api/ftth/cores/<int:core_id>/history` | ya |
| GET | `/api/ftth/cores/<owner_type>/<int:owner_id>` | ya |
| PUT | `/api/ftth/cores/<owner_type>/<int:owner_id>/<int:core_number>` | ya |
| GET | `/api/ftth/export` | ya |
| GET | `/api/ftth/export.json` | ya |
| GET | `/api/ftth/impact/<node_type>/<int:node_id>` | ya |
| POST | `/api/ftth/import` | ya |
| GET | `/api/ftth/jc` | ya |
| POST | `/api/ftth/jc` | ya |
| DELETE | `/api/ftth/jc/<int:jc_id>` | ya |
| PUT | `/api/ftth/jc/<int:jc_id>` | ya |
| POST | `/api/ftth/jc/<int:jc_id>/splice` | ya |
| DELETE | `/api/ftth/jc/<int:jc_id>/splice/<int:splice_id>` | ya |
| PUT | `/api/ftth/jc/<int:jc_id>/splice/<int:splice_id>` | ya |
| GET | `/api/ftth/map` | ya |
| GET | `/api/ftth/map-config` | ya |
| PUT | `/api/ftth/map-config` | ya |
| GET | `/api/ftth/map/onu-pins` | ya |
| GET | `/api/ftth/odc` | ya |
| POST | `/api/ftth/odc` | ya |
| DELETE | `/api/ftth/odc/<int:odc_id>` | ya |
| PUT | `/api/ftth/odc/<int:odc_id>` | ya |
| GET | `/api/ftth/odp` | ya |
| POST | `/api/ftth/odp` | ya |
| DELETE | `/api/ftth/odp-port/<int:port_id>` | ya |
| PUT | `/api/ftth/odp-port/<int:port_id>` | ya |
| DELETE | `/api/ftth/odp/<int:odp_id>` | ya |
| PUT | `/api/ftth/odp/<int:odp_id>` | ya |
| GET | `/api/ftth/odp/<int:odp_id>/ports` | ya |
| POST | `/api/ftth/odp/<int:odp_id>/seed-onu-coords` | ya |
| GET | `/api/ftth/otb` | ya |
| POST | `/api/ftth/otb` | ya |
| PUT | `/api/ftth/otb-port/<int:port_id>` | ya |
| DELETE | `/api/ftth/otb/<int:otb_id>` | ya |
| PUT | `/api/ftth/otb/<int:otb_id>` | ya |
| GET | `/api/ftth/otb/<int:otb_id>/ports` | ya |
| POST | `/api/ftth/parse-maps-link` | ya |
| GET | `/api/ftth/paths` | ya |
| POST | `/api/ftth/paths` | ya |
| DELETE | `/api/ftth/paths/<int:path_id>` | ya |
| PUT | `/api/ftth/paths/<int:path_id>` | ya |
| GET | `/api/ftth/photos/<kind>/<int:node_id>` | ya |
| POST | `/api/ftth/photos/<kind>/<int:node_id>` | ya |
| DELETE | `/api/ftth/photos/<kind>/<int:node_id>/<name>` | ya |
| GET | `/api/ftth/photos/<kind>/<int:node_id>/<name>` | ya |
| GET | `/api/ftth/pon` | ya |
| POST | `/api/ftth/pon` | ya |
| DELETE | `/api/ftth/pon/<int:pon_id>` | ya |
| PUT | `/api/ftth/pon/<int:pon_id>` | ya |
| GET | `/api/ftth/pon/real/<int:olt_id>` | ya |
| GET | `/api/ftth/quality` | ya |
| GET | `/api/ftth/stats` | ya |
| GET | `/api/ftth/trace/onu/<int:onu_id>` | ya |
| GET | `/api/ftth/tree` | ya |
| POST | `/api/onu/<int:onu_id>/map-lock` | ya |

## routes_genieacs (27/30)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/acs/provider` | ya |
| POST | `/api/acs/provider` | ya |
| GET | `/api/genieacs/bulk/jobs` | - |
| GET | `/api/genieacs/bulk/jobs/<int:job_id>` | ya |
| POST | `/api/genieacs/bulk/jobs/<int:job_id>/cancel` | - |
| GET | `/api/genieacs/bulk/options` | ya |
| POST | `/api/genieacs/bulk/preview` | ya |
| POST | `/api/genieacs/bulk/run` | - |
| GET | `/api/genieacs/faults` | ya |
| DELETE | `/api/genieacs/faults/<path:fault_id>` | ya |
| GET | `/api/genieacs/settings` | ya |
| POST | `/api/genieacs/settings` | ya |
| GET | `/api/genieacs/stale` | ya |
| GET | `/api/genieacs/status` | ya |
| POST | `/api/genieacs/sync` | ya |
| POST | `/api/genieacs/test` | ya |
| GET | `/api/onu/<int:onu_id>/tr069` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/add-object` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/add-wan` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/del-object` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/factory-reset` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/params` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/pin` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/pppoe` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/reboot` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/refresh` | ya |
| GET | `/api/onu/<int:onu_id>/tr069/tasks` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/unpin` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/wan-bind` | ya |
| POST | `/api/onu/<int:onu_id>/tr069/wifi` | ya |

## routes_incidents (7/7)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/incidents` | ya |
| GET | `/api/incidents/<int:inc_id>` | ya |
| POST | `/api/incidents/<int:inc_id>/notes` | ya |
| POST | `/api/incidents/<int:inc_id>/photos` | ya |
| GET | `/api/incidents/<int:inc_id>/photos/<name>` | ya |
| POST | `/api/incidents/<int:inc_id>/status` | ya |
| GET | `/api/incidents/report` | ya |

## routes_mikrotik (24/25)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/mikrotik` | ya |
| POST | `/api/mikrotik` | ya |
| DELETE | `/api/mikrotik/<int:dev_id>` | ya |
| PUT | `/api/mikrotik/<int:dev_id>` | ya |
| POST | `/api/mikrotik/<int:dev_id>/test` | ya |
| GET | `/api/mikrotik/link-state` | ya |
| GET | `/api/mikrotik/mac-match` | ya |
| POST | `/api/mikrotik/mac-match` | ya |
| POST | `/api/mikrotik/poll-now` | - |
| GET | `/api/mikrotik/security` | ya |
| POST | `/api/mikrotik/security/audit/<int:dev_id>` | ya |
| POST | `/api/mikrotik/security/block` | ya |
| GET | `/api/mikrotik/security/blocked` | ya |
| GET | `/api/mikrotik/security/settings` | ya |
| PUT | `/api/mikrotik/security/settings` | ya |
| POST | `/api/mikrotik/security/unblock` | ya |
| GET | `/api/onu/<int:onu_id>/diagnosis` | ya |
| GET | `/api/onu/<int:onu_id>/link-state` | ya |
| POST | `/api/onu/<int:onu_id>/ping` | ya |
| GET | `/api/onu/<int:onu_id>/pppoe-events` | ya |
| GET | `/api/vps-routes` | ya |
| POST | `/api/vps-routes` | ya |
| DELETE | `/api/vps-routes/<int:rid>` | ya |
| POST | `/api/vps-routes/<int:rid>/apply` | ya |
| POST | `/api/vps-routes/test` | ya |

## routes_notifications (22/25)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/alert-rules` | ya |
| PUT | `/api/alert-rules/<int:rule_id>` | ya |
| POST | `/api/alert-rules/recheck` | - |
| GET | `/api/alerts/history` | ya |
| GET | `/api/bot-config` | ya |
| PUT | `/api/bot-config/<string:bot_type>` | ya |
| POST | `/api/bot-config/telegram/test` | ya |
| POST | `/api/bot-config/whatsapp/test` | ya |
| GET | `/api/maintenance` | ya |
| POST | `/api/maintenance` | ya |
| DELETE | `/api/maintenance/<int:window_id>` | ya |
| GET | `/api/notifications` | ya |
| DELETE | `/api/notifications/<int:notif_id>` | ya |
| POST | `/api/notifications/<int:notif_id>/acknowledge` | ya |
| POST | `/api/notifications/<int:notif_id>/read` | ya |
| POST | `/api/notifications/acknowledge-all` | ya |
| POST | `/api/notifications/clear` | ya |
| POST | `/api/notifications/read-all` | ya |
| POST | `/api/push/subscribe` | ya |
| POST | `/api/push/test` | - |
| POST | `/api/push/unsubscribe` | ya |
| GET | `/api/push/vapid-key` | ya |
| GET | `/api/unregistered-count` | - |
| GET | `/api/uptime/olt/<int:olt_id>` | ya |
| GET | `/api/uptime/onu/<int:onu_id>` | ya |

## routes_olt_ports (33/33)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/olt/<int:olt_id>/chassis` | ya |
| POST | `/api/olt/<int:olt_id>/onu-type/<int:type_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/onu-type/add` | ya |
| GET | `/api/olt/<int:olt_id>/onu-types` | ya |
| GET | `/api/olt/<int:olt_id>/onu-types-full` | ya |
| POST | `/api/olt/<int:olt_id>/pon-port/<int:port_id>/edit` | ya |
| GET | `/api/olt/<int:olt_id>/pon-port/<int:port_id>/optical` | ya |
| POST | `/api/olt/<int:olt_id>/pon-port/<int:port_id>/toggle` | ya |
| GET | `/api/olt/<int:olt_id>/pon-ports` | ya |
| GET | `/api/olt/<int:olt_id>/pon-stats/<int:slot>` | ya |
| GET | `/api/olt/<int:olt_id>/pon-structure` | ya |
| GET | `/api/olt/<int:olt_id>/rack` | ya |
| POST | `/api/olt/<int:olt_id>/sla/<int:profile_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/sla/add` | ya |
| GET | `/api/olt/<int:olt_id>/speed-profiles` | ya |
| GET | `/api/olt/<int:olt_id>/speed-profiles-full` | ya |
| POST | `/api/olt/<int:olt_id>/tcont/<int:profile_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/tcont/add` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/configure` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/description` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/ip` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/toggle` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/vlan` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/<int:uplink_id>/vlan/remove` | ya |
| POST | `/api/olt/<int:olt_id>/uplink/refresh` | ya |
| GET | `/api/olt/<int:olt_id>/uplinks` | ya |
| POST | `/api/olt/<int:olt_id>/vlan/<int:vlan_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/vlan/<int:vlan_id>/rename` | ya |
| POST | `/api/olt/<int:olt_id>/vlan/create` | ya |
| GET | `/api/olt/<int:olt_id>/vlans` | ya |
| GET | `/api/olt/<int:olt_id>/vlans/db` | ya |
| POST | `/api/olt/<int:olt_id>/wan-ip/<int:profile_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/wan-ip/add` | ya |

## routes_olt_settings (34/39)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/olt` | ya |
| GET | `/api/olt-images/engine` | - |
| POST | `/api/olt-images/engine/install` | - |
| POST | `/api/olt-images/reprocess` | - |
| GET | `/api/olt-models` | ya |
| DELETE | `/api/olt-models/<key>/image` | ya |
| GET | `/api/olt-models/<key>/image` | ya |
| POST | `/api/olt-models/image` | - |
| DELETE | `/api/olt/<int:olt_id>` | ya |
| GET | `/api/olt/<int:olt_id>` | ya |
| PUT | `/api/olt/<int:olt_id>` | ya |
| PUT | `/api/olt/<int:olt_id>/auto-backup` | ya |
| POST | `/api/olt/<int:olt_id>/backup-config` | ya |
| POST | `/api/olt/<int:olt_id>/backup-save` | ya |
| DELETE | `/api/olt/<int:olt_id>/backup/<int:backup_id>` | ya |
| GET | `/api/olt/<int:olt_id>/backup/<int:backup_id>/download` | ya |
| GET | `/api/olt/<int:olt_id>/backups` | ya |
| DELETE | `/api/olt/<int:olt_id>/cli-users` | ya |
| GET | `/api/olt/<int:olt_id>/cli-users` | ya |
| POST | `/api/olt/<int:olt_id>/cli-users` | ya |
| POST | `/api/olt/<int:olt_id>/discover-slots` | ya |
| GET | `/api/olt/<int:olt_id>/fan-config` | ya |
| PUT | `/api/olt/<int:olt_id>/fan-config` | ya |
| DELETE | `/api/olt/<int:olt_id>/image` | ya |
| GET | `/api/olt/<int:olt_id>/image` | ya |
| POST | `/api/olt/<int:olt_id>/image` | - |
| POST | `/api/olt/<int:olt_id>/migrate-batch` | ya |
| GET | `/api/olt/<int:olt_id>/olt-logs` | ya |
| GET | `/api/olt/<int:olt_id>/onu-status-history` | ya |
| POST | `/api/olt/<int:olt_id>/refresh-signal` | ya |
| DELETE | `/api/olt/<int:olt_id>/snmp-communities` | ya |
| GET | `/api/olt/<int:olt_id>/snmp-communities` | ya |
| POST | `/api/olt/<int:olt_id>/snmp-communities` | ya |
| POST | `/api/olt/<int:olt_id>/system-config` | ya |
| POST | `/api/olt/<int:olt_id>/traffic/<int:profile_id>/delete` | ya |
| POST | `/api/olt/<int:olt_id>/traffic/add` | ya |
| POST | `/api/olt/<int:olt_id>/write-config` | ya |
| POST | `/api/olt/copy-config` | ya |
| POST | `/api/olt/migrate-cross-olt` | ya |

## routes_olt_spa_data (5/5)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/olt/<int:olt_id>/pon-port-by-name/<path:port_name>/onus` | ya |
| GET | `/api/olt/<int:olt_id>/pon-port/<int:port_id>/onus` | ya |
| GET | `/api/olt/<int:olt_id>/uplinks/live-traffic` | ya |
| GET | `/api/olt/<int:olt_id>/uplinks/live-traffic` | ya |
| GET | `/api/olt/<int:olt_id>/wan-ip-profiles` | ya |

## routes_olt_sync (7/7)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/olt/<int:olt_id>/sync` | ya |
| GET | `/api/olt/<int:olt_id>/sync-history` | ya |
| GET | `/api/olt/<int:olt_id>/sync-logs` | ya |
| GET | `/api/olt/<int:olt_id>/sync-status` | ya |
| POST | `/api/olt/<int:olt_id>/test-connection` | ya |
| POST | `/api/olt/sync-all` | ya |
| POST | `/api/olt/test-connection` | ya |

## routes_onu (26/27)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/onu-types` | ya |
| POST | `/api/onu/<int:onu_id>/action` | ya |
| POST | `/api/onu/<int:onu_id>/delete` | ya |
| GET | `/api/onu/<int:onu_id>/detail` | ya |
| POST | `/api/onu/<int:onu_id>/get-status` | ya |
| GET | `/api/onu/<int:onu_id>/history` | ya |
| GET | `/api/onu/<int:onu_id>/live-detail` | ya |
| GET | `/api/onu/<int:onu_id>/live-info` | ya |
| POST | `/api/onu/<int:onu_id>/migrate` | ya |
| POST | `/api/onu/<int:onu_id>/move` | ya |
| POST | `/api/onu/<int:onu_id>/refresh-status` | ya |
| POST | `/api/onu/<int:onu_id>/replace` | ya |
| POST | `/api/onu/<int:onu_id>/resync-config` | ya |
| GET | `/api/onu/<int:onu_id>/running-config` | ya |
| GET | `/api/onu/<int:onu_id>/rx-history` | ya |
| POST | `/api/onu/<int:onu_id>/save-config` | ya |
| POST | `/api/onu/<int:onu_id>/section-config` | ya |
| GET | `/api/onu/<int:onu_id>/traffic` | ya |
| POST | `/api/onu/<int:onu_id>/update` | ya |
| POST | `/api/onu/<int:onu_id>/update-field` | ya |
| DELETE | `/api/onu/<int:onu_id>/wan-service/<int:svc_idx>` | ya |
| POST | `/api/onu/<int:onu_id>/wan-service/<int:svc_idx>` | ya |
| GET | `/api/onu/lookup/<int:olt_id>/<int:frame>/<int:port>/<int:onu_num>` | ya |
| GET | `/api/onu/next-id` | ya |
| POST | `/api/pre-register` | ya |
| POST | `/api/provision/unified` | - |
| POST | `/api/scan-unconfigured` | ya |

## routes_public (7/7)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/public/branding` | ya |
| GET | `/api/public/health` | ya |
| GET | `/branding/apple-touch-icon.png` | ya |
| GET | `/branding/favicon.ico` | ya |
| GET | `/branding/favicon.png` | ya |
| GET | `/favicon.ico` | ya |
| GET | `/manifest.webmanifest` | ya |

## routes_reports (5/5)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/reports/alarms.<fmt>` | ya |
| GET | `/api/reports/inventory.<fmt>` | ya |
| GET | `/api/reports/long-offline.<fmt>` | ya |
| GET | `/api/reports/olt-sla.<fmt>` | ya |
| GET | `/api/reports/poor-rx.<fmt>` | ya |

## routes_snmp (31/40)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/snmp/billing` | ya |
| GET | `/api/snmp/devices` | ya |
| POST | `/api/snmp/devices` | - |
| DELETE | `/api/snmp/devices/<int:device_id>` | ya |
| GET | `/api/snmp/devices/<int:device_id>` | ya |
| PUT | `/api/snmp/devices/<int:device_id>` | - |
| POST | `/api/snmp/devices/<int:device_id>/discover` | - |
| GET | `/api/snmp/devices/<int:device_id>/metrics` | ya |
| GET | `/api/snmp/devices/<int:device_id>/sparks` | ya |
| GET | `/api/snmp/devices/<int:device_id>/tables` | ya |
| POST | `/api/snmp/devices/<int:device_id>/tables/refresh` | - |
| GET | `/api/snmp/devices/<int:device_id>/vlans` | ya |
| GET | `/api/snmp/devices/<int:device_id>/wireless` | ya |
| GET | `/api/snmp/devices/<int:did>/rules` | ya |
| POST | `/api/snmp/devices/<int:did>/rules` | ya |
| POST | `/api/snmp/digest/send` | - |
| GET | `/api/snmp/discovery` | - |
| POST | `/api/snmp/discovery/add` | - |
| POST | `/api/snmp/discovery/scan` | - |
| GET | `/api/snmp/graph` | ya |
| GET | `/api/snmp/maintenance` | ya |
| POST | `/api/snmp/maintenance` | ya |
| DELETE | `/api/snmp/maintenance/<int:mid>` | ya |
| GET | `/api/snmp/olt-links` | ya |
| POST | `/api/snmp/olt-links` | ya |
| DELETE | `/api/snmp/olt-links/<int:lid>` | ya |
| GET | `/api/snmp/ports/<int:port_id>` | ya |
| PUT | `/api/snmp/ports/<int:port_id>` | ya |
| GET | `/api/snmp/ports/<int:port_id>/live` | ya |
| GET | `/api/snmp/report` | ya |
| GET | `/api/snmp/report.pdf` | ya |
| POST | `/api/snmp/report/send` | - |
| DELETE | `/api/snmp/rules/<int:rid>` | ya |
| PUT | `/api/snmp/rules/<int:rid>` | ya |
| GET | `/api/snmp/search` | ya |
| GET | `/api/snmp/settings` | ya |
| PUT | `/api/snmp/settings` | ya |
| GET | `/api/snmp/summary` | ya |
| POST | `/api/snmp/test` | ya |
| GET | `/api/snmp/topology` | ya |

## routes_syslog (3/4)

| Metode | Jalur | Rust |
|---|---|---|
| POST | `/api/syslog/clear` | ya |
| GET | `/api/syslog/search` | ya |
| POST | `/api/syslog/settings` | ya |
| GET | `/api/syslog/status` | - |

## routes_system (23/29)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/action-logs` | ya |
| POST | `/api/action-logs/archive` | ya |
| GET | `/api/action-logs/verify` | ya |
| POST | `/api/customization/column` | ya |
| GET | `/api/customization/columns` | ya |
| POST | `/api/customization/reset` | ya |
| GET | `/api/customization/rx-colors` | ya |
| POST | `/api/customization/rx-colors` | ya |
| GET | `/api/customization/signal-filter` | ya |
| POST | `/api/customization/signal-filter` | ya |
| GET | `/api/ip-lookup/settings` | ya |
| PUT | `/api/ip-lookup/settings` | ya |
| GET | `/api/system-config` | ya |
| PUT | `/api/system-config` | ya |
| PUT | `/api/system/backup-auto` | ya |
| POST | `/api/system/backup-db` | ya |
| DELETE | `/api/system/backups/<filename>` | ya |
| GET | `/api/system/backups/<filename>` | ya |
| POST | `/api/system/backups/cleanup` | ya |
| GET | `/api/system/health` | - |
| POST | `/api/system/restore-db` | - |
| POST | `/api/system/restore-from-backup` | - |
| GET | `/api/system/self-check` | - |
| PUT | `/api/system/server-thresholds` | ya |
| POST | `/api/system/update/apply` | - |
| GET | `/api/system/update/check` | ya |
| PUT | `/api/traps/settings` | ya |
| GET | `/api/traps/status` | - |
| GET | `/api/ws-token` | ya |

## routes_tech_areas (7/7)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/technician-areas` | ya |
| POST | `/api/technician-areas` | ya |
| DELETE | `/api/technician-areas/<int:area_id>` | ya |
| POST | `/api/technician-areas/bulk` | ya |
| GET | `/api/technician-areas/nodes` | ya |
| GET | `/api/technician-areas/scope` | ya |
| PUT | `/api/technician-areas/scope` | ya |

## routes_templates (8/8)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/template` | ya |
| POST | `/api/template` | ya |
| DELETE | `/api/template/<int:tid>` | ya |
| PUT | `/api/template/<int:tid>` | ya |
| GET | `/api/tr069` | ya |
| POST | `/api/tr069` | ya |
| DELETE | `/api/tr069/<int:pid>` | ya |
| PUT | `/api/tr069/<int:pid>` | ya |

## routes_traffic (5/5)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/metrics/history` | ya |
| GET | `/api/traffic/grid` | ya |
| GET | `/api/traffic/history` | ya |
| GET | `/api/traffic/live` | ya |
| GET | `/api/traffic/meta` | ya |

## routes_users (12/12)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/permissions` | ya |
| POST | `/api/profile` | ya |
| DELETE | `/api/profile/logo` | ya |
| POST | `/api/profile/logo` | ya |
| POST | `/api/role` | ya |
| DELETE | `/api/role/<int:rid>` | ya |
| PUT | `/api/role/<int:rid>` | ya |
| POST | `/api/user` | ya |
| DELETE | `/api/user/<int:uid>` | ya |
| GET | `/api/user/<int:uid>` | ya |
| PUT | `/api/user/<int:uid>` | ya |
| GET | `/api/users` | ya |

## routes_whatsapp (5/8)

| Metode | Jalur | Rust |
|---|---|---|
| GET | `/api/bot-config/whatsapp-native/gateway` | - |
| POST | `/api/bot-config/whatsapp-native/logout` | ya |
| GET | `/api/bot-config/whatsapp-native/qr` | ya |
| POST | `/api/bot-config/whatsapp-native/reconnect` | ya |
| POST | `/api/bot-config/whatsapp-native/start` | - |
| GET | `/api/bot-config/whatsapp-native/status` | ya |
| POST | `/api/bot-config/whatsapp-native/stop` | - |
| POST | `/api/bot-config/whatsapp-native/test` | ya |
