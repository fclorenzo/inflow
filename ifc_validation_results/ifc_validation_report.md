# IFC validation report

=====================

Interpretation guide:

- legitimate_ping_ok = 1 means legitimate traffic still crosses the path.
- transit_ifc_seen = 1 means the IFC/InFlow header is visible on the transit link.
- destination_plain_ipv4_ok = 1 means packets arrive declassified/plain at the destination host.
- rogue_drop_ok = 1 means a host-originated forged IFC packet did not propagate downstream.
- rogue_drop_ok = -1 means rogue_packet.py was not found/executed.

Scenario: baseline
  Policy: conf=0, integ=0
  legitimate_ping_ok: 1
  transit_ifc_seen: 0
  destination_plain_ipv4_ok: 1
  rogue_drop_ok: 0
  policy_apply_time_ms: 0.000
  notes: none

Scenario: conf_only
  Policy: conf=1, integ=0
  legitimate_ping_ok: 1
  transit_ifc_seen: 1
  destination_plain_ipv4_ok: 1
  rogue_drop_ok: 1
  policy_apply_time_ms: 1.253
  notes: none

Scenario: integ_only
  Policy: conf=0, integ=1
  legitimate_ping_ok: 1
  transit_ifc_seen: 1
  destination_plain_ipv4_ok: 1
  rogue_drop_ok: 1
  policy_apply_time_ms: 2.231
  notes: none

Scenario: conf_integ
  Policy: conf=1, integ=1
  legitimate_ping_ok: 1
  transit_ifc_seen: 1
  destination_plain_ipv4_ok: 1
  rogue_drop_ok: 1
  policy_apply_time_ms: 1.712
  notes: none
