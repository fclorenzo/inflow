#!/usr/bin/env python3

import sys
import os
import hmac
import hashlib
import struct

sys.path.append("utils")

import p4runtime_lib.bmv2
import p4runtime_lib.helper
from p4runtime_lib.error_utils import printGrpcError
from p4runtime_lib.switch import ShutdownAllSwitchConnections


# ------------------------------------------------------------
# P4Runtime helper functions
# ------------------------------------------------------------

def write_ingress_port_role_rule(p4info_helper, sw, ingress_port, is_host):
    action_name = "InFlowIngress.set_ingress_host" if is_host \
                  else "InFlowIngress.set_ingress_transit"

    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.ingress_port_role",
        match_fields={
            "std_meta.ingress_port": ingress_port
        },
        action_name=action_name,
        action_params={}
    )
    sw.WriteTableEntry(table_entry)
    role = "HOST" if is_host else "TRANSIT"
    print(f"Installed PORT ROLE {role} on {sw.name} port {ingress_port}")


def write_inflow_transit_rule(p4info_helper, sw, ingress_port):
    """
    For packets that already carry InFlow and arrive from a transit link,
    request token verification.
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.inflow_op",
        match_fields={
            "std_meta.ingress_port": ingress_port
        },
        action_name="InFlowIngress.inflow_transit",
        action_params={}
    )
    sw.WriteTableEntry(table_entry)
    print(f"Installed TRANSIT rule on {sw.name} port {ingress_port}")


def write_inflow_declassify_rule(p4info_helper, sw, ingress_port):
    """
    Remove InFlow before delivery at the destination edge.
    Triggered when an already-encapsulated packet arrives from transit.
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.inflow_op",
        match_fields={
            "std_meta.ingress_port": ingress_port
        },
        action_name="InFlowIngress.inflow_declassify",
        action_params={}
    )
    sw.WriteTableEntry(table_entry)
    print(f"Installed DECLASSIFY rule on {sw.name} port {ingress_port}")


def write_inflow_tag_rule(p4info_helper, sw, ingress_port, conf, integ, auth):
    """
    Tag plain IPv4 packets arriving at an edge host port.
    IMPORTANT: this now writes into inflow_edge_tag, not inflow_op.
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.inflow_edge_tag",
        match_fields={
            "std_meta.ingress_port": ingress_port
        },
        action_name="InFlowIngress.inflow_tag",
        action_params={
            "conf": conf,
            "integ": integ,
            "auth": auth
        }
    )
    sw.WriteTableEntry(table_entry)
    print(
        f"Installed TAG rule on {sw.name} port {ingress_port} "
        f"(conf={conf}, integ={integ}, auth={hex(auth)})"
    )


def write_auth_check_rule(p4info_helper, sw, conf, integ, auth):
    """
    Whitelist a specific (conf, integ, auth) tuple.
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.auth_check",
        match_fields={
            "hdr.ifc.conf_mask": conf,
            "hdr.ifc.integ_mask": integ,
            "hdr.ifc.auth": auth
        },
        action_name="InFlowIngress.auth_match",
        action_params={}
    )
    sw.WriteTableEntry(table_entry)
    print(f"Installed AUTH CHECK for token {hex(auth)} on {sw.name}")


def write_ipv4_rules(p4info_helper, sw, destination, dst_eth_addr, port):
    table_entry = p4info_helper.buildTableEntry(
        table_name="InFlowIngress.ipv4_lpm",
        match_fields={
            "hdr.ipv4.dstAddr": (destination, 32)
        },
        action_name="InFlowIngress.ipv4_forward",
        action_params={
            "dstAddr": dst_eth_addr,
            "port": port
        }
    )
    sw.WriteTableEntry(table_entry)


def write_arp_rules(p4info_helper, sw):
    for port_in, port_out in [(1, 2), (2, 1)]:
        entry = p4info_helper.buildTableEntry(
            table_name="InFlowIngress.l2_fwd",
            match_fields={"std_meta.ingress_port": port_in},
            action_name="InFlowIngress.l2_forward",
            action_params={"port": port_out}
        )
        sw.WriteTableEntry(entry)


def calculate_auth_token(conf, integ, secret_key):
    """
    8-bit token derived from HMAC-SHA256(conf, integ).
    """
    message = struct.pack(">HH", conf, integ)
    key_bytes = secret_key.encode("utf-8")
    h = hmac.new(key_bytes, message, hashlib.sha256)
    return h.digest()[0]


# ------------------------------------------------------------
# Control-plane logic
# ------------------------------------------------------------

def install_port_roles(p4info_helper, s1, s2, s3):
    """
    Topology:
        h1 -- s1 -- s2 -- s3 -- h2

    Port mapping used in the original project:
        s1: port 1 = h1, port 2 = s2
        s2: port 1 = s1, port 2 = s3
        s3: port 1 = s2, port 2 = h2
    """
    print("--- Installing Port Role Rules ---")

    # s1
    write_ingress_port_role_rule(p4info_helper, s1, ingress_port=1, is_host=True)
    write_ingress_port_role_rule(p4info_helper, s1, ingress_port=2, is_host=False)

    # s2
    write_ingress_port_role_rule(p4info_helper, s2, ingress_port=1, is_host=False)
    write_ingress_port_role_rule(p4info_helper, s2, ingress_port=2, is_host=False)

    # s3
    write_ingress_port_role_rule(p4info_helper, s3, ingress_port=1, is_host=False)
    write_ingress_port_role_rule(p4info_helper, s3, ingress_port=2, is_host=True)


def install_static_rules(p4info_helper, s1, s2, s3):
    """
    Base connectivity:
    - ARP L2 forwarding
    - IPv4 forwarding
    - Port role classification
    - Default InFlow behavior for already-encapsulated packets
    """
    print("--- Installing Static Connectivity Rules ---")

    for sw in [s1, s2, s3]:
        write_arp_rules(p4info_helper, sw)

    install_port_roles(p4info_helper, s1, s2, s3)

    # Simple linear routing
    for sw in [s1, s2, s3]:
        write_ipv4_rules(p4info_helper, sw, "10.0.3.2", "00:00:00:00:03:02", 2)
        write_ipv4_rules(p4info_helper, sw, "10.0.1.1", "00:00:00:00:01:01", 1)

    # Default behavior for packets that already carry InFlow:
    # - s2 verifies transit traffic from both directions
    # - s1 removes InFlow on packets arriving from s2 toward h1
    # - s3 removes InFlow on packets arriving from s2 toward h2
    write_inflow_transit_rule(p4info_helper, s2, ingress_port=1)
    write_inflow_transit_rule(p4info_helper, s2, ingress_port=2)

    write_inflow_declassify_rule(p4info_helper, s1, ingress_port=2)
    write_inflow_declassify_rule(p4info_helper, s3, ingress_port=1)


def apply_policy(p4info_helper, s1, s2, s3, conf, integ, secret_key):
    """
    Push a new policy:
    - compute token
    - install edge-tagging rules
    - whitelist tuple in the firewall/core switch
    """
    auth_token = calculate_auth_token(conf, integ, secret_key)

    print(f"\n[ADMIN] New Policy: conf={conf}, integ={integ}")
    print(f"[ADMIN] Calculated HMAC token: {hex(auth_token)}")

    # Edge tagging for plain IPv4 entering from host ports
    write_inflow_tag_rule(
        p4info_helper, s1, ingress_port=1,
        conf=conf, integ=integ, auth=auth_token
    )
    write_inflow_tag_rule(
        p4info_helper, s3, ingress_port=2,
        conf=conf, integ=integ, auth=auth_token
    )

    # Firewall whitelist
    write_auth_check_rule(p4info_helper, s2, conf, integ, auth_token)


def enable_firewall(p4info_helper, s2):
    """
    Kept only for CLI compatibility.
    In this corrected design, transit verification is already installed
    during static setup, so this becomes idempotent.
    """
    print("\n[ADMIN] Ensuring firewall logic is active on S2...")
    # write_inflow_transit_rule(p4info_helper, s2, ingress_port=1)
    # write_inflow_transit_rule(p4info_helper, s2, ingress_port=2)


def main(p4info_file_path, bmv2_file_path):
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)

    try:
        print("Connecting to switches...")

        s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name="s1",
            address="127.0.0.1:9551",
            device_id=0,
            proto_dump_file="logs/s1-p4runtime-requests.txt"
        )
        s2 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name="s2",
            address="127.0.0.1:9552",
            device_id=1,
            proto_dump_file="logs/s2-p4runtime-requests.txt"
        )
        s3 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name="s3",
            address="127.0.0.1:9553",
            device_id=2,
            proto_dump_file="logs/s3-p4runtime-requests.txt"
        )

        for sw in [s1, s2, s3]:
            sw.MasterArbitrationUpdate()
            sw.SetForwardingPipelineConfig(
                p4info=p4info_helper.p4info,
                bmv2_json_file_path=bmv2_file_path
            )

        install_static_rules(p4info_helper, s1, s2, s3)

        SECRET_KEY = "MySuperSecretKey"

        print("\n" + "=" * 44)
        print(" InFlow Controller (Admin Console)")
        print("=" * 44)
        print("Network is ready. Static rules installed.")

        while True:
            print("\nAvailable Commands:")
            print("  1. policy <conf> <integ>")
            print("  2. firewall")
            print("  3. key <new_key>")
            print("  4. exit")

            cmd_raw = input("\nadmin@inflow> ").strip()
            cmd = cmd_raw.split()

            if not cmd:
                continue

            if cmd[0] == "exit":
                print("Exiting controller...")
                break

            elif cmd[0] == "policy":
                if len(cmd) != 3:
                    print("Usage: policy <conf_level> <integ_level>")
                    continue
                try:
                    c = int(cmd[1])
                    i = int(cmd[2])
                    apply_policy(p4info_helper, s1, s2, s3, c, i, SECRET_KEY)
                    print("[SUCCESS] Policy pushed to network.")
                except ValueError:
                    print("Error: levels must be integers.")

            elif cmd[0] == "firewall":
                enable_firewall(p4info_helper, s2)
                print("[SUCCESS] Firewall logic ensured on S2.")

            elif cmd[0] == "key":
                if len(cmd) < 2:
                    print("Usage: key <new_secret_string>")
                    continue
                SECRET_KEY = cmd[1]
                print(f"[ADMIN] Secret key rotated: {SECRET_KEY}")
                print("[!] Run 'policy' again to push the new token.")

            else:
                print("Unknown command.")

    except KeyboardInterrupt:
        print("Shutting down.")
    except Exception as e:
        printGrpcError(e)

    ShutdownAllSwitchConnections()


if __name__ == "__main__":
    if not os.path.exists("logs"):
        os.mkdir("logs")

    p4info_path = "inflow.p4info.txtpb"
    json_path = "inflow.json"

    if not os.path.exists(p4info_path) or not os.path.exists(json_path):
        print("Error: compile P4 first.")
        sys.exit(1)

    main(p4info_path, json_path)