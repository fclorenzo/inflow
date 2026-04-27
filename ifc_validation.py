#!/usr/bin/env python3
import argparse
import csv
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

from mininet.log import setLogLevel
from mininet.net import Mininet

from topo_line import P4Host, P4Switch

sys.path.append("utils")
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from controller import install_static_rules, apply_policy
from p4runtime_lib.switch import ShutdownAllSwitchConnections


DEFAULT_OUTPUT_DIR = "ifc_validation_results"
DEFAULT_SETTLE_SECONDS = 2.5
DEFAULT_ARBITRATION_RETRIES = 20
DEFAULT_BUILD_RETRIES = 3
BMV2_EXE = "simple_switch_grpc"


@dataclass
class ValidationResult:
    scenario: str
    conf: int
    integ: int
    legitimate_ping_ok: int
    transit_ifc_seen: int
    destination_plain_ipv4_ok: int
    rogue_drop_ok: int
    policy_apply_time_ms: float
    notes: str


class ValidationError(RuntimeError):
    pass


def run_quiet(cmd: List[str]) -> None:
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def cleanup_system(delay: float = 3.0) -> None:
    try:
        ShutdownAllSwitchConnections()
    except Exception:
        pass
    for proc in ["simple_switch_grpc", "iperf3", "iperf", "tcpdump"]:
        run_quiet(["sudo", "killall", "-9", proc])
    run_quiet(["sudo", "mn", "-c"])
    time.sleep(delay)


def wait_for_master_arbitration(sw, retries: int = 20, delay: float = 0.5) -> None:
    last_exc = None
    for _ in range(retries):
        try:
            sw.MasterArbitrationUpdate()
            return
        except Exception as e:
            last_exc = e
            time.sleep(delay)
    raise ValidationError(f"MasterArbitrationUpdate failed for {getattr(sw, 'name', 'switch')}: {last_exc}")


def wait_for_pipeline(sw, p4info_helper, json_path: str, retries: int = 5, delay: float = 0.5) -> None:
    last_exc = None
    for _ in range(retries):
        try:
            sw.SetForwardingPipelineConfig(
                p4info=p4info_helper.p4info,
                bmv2_json_file_path=json_path
            )
            return
        except Exception as e:
            last_exc = e
            time.sleep(delay)
    raise ValidationError(f"SetForwardingPipelineConfig failed for {getattr(sw, 'name', 'switch')}: {last_exc}")


def build_network(json_path: str, p4info_path: str, settle_seconds: float, build_retries: int, arbitration_retries: int):
    last_exc = None
    for attempt in range(1, build_retries + 1):
        net = None
        try:
            cleanup_system(delay=2.0)

            net = Mininet(topo=None, host=P4Host, switch=P4Switch, controller=None)
            h1 = net.addHost('h1', ip='10.0.1.1/24', mac='00:00:00:00:01:01')
            h2 = net.addHost('h2', ip='10.0.3.2/24', mac='00:00:00:00:03:02')

            s1 = net.addSwitch('s1', sw_path=BMV2_EXE, json_path=json_path, thrift_port=9090, grpc_port=9551, dpid='0')
            s2 = net.addSwitch('s2', sw_path=BMV2_EXE, json_path=json_path, thrift_port=9091, grpc_port=9552, dpid='1')
            s3 = net.addSwitch('s3', sw_path=BMV2_EXE, json_path=json_path, thrift_port=9092, grpc_port=9553, dpid='2')

            net.addLink(h1, s1)
            net.addLink(s1, s2)
            net.addLink(s2, s3)
            net.addLink(s3, h2)
            net.start()

            h1.setARP('10.0.3.2', '00:00:00:00:03:02')
            h2.setARP('10.0.1.1', '00:00:00:00:01:01')
            h1.setDefaultRoute('dev h1-eth0')
            h2.setDefaultRoute('dev h2-eth0')

            h1.cmd(f'ping -c 2 {h2.IP()} >/dev/null 2>&1 || true')
            h2.cmd(f'ping -c 2 {h1.IP()} >/dev/null 2>&1 || true')

            time.sleep(settle_seconds)

            p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_path)
            s1_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s1', address='127.0.0.1:9551', device_id=0)
            s2_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s2', address='127.0.0.1:9552', device_id=1)
            s3_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s3', address='127.0.0.1:9553', device_id=2)

            for sw in [s1_conn, s2_conn, s3_conn]:
                wait_for_master_arbitration(sw, retries=arbitration_retries, delay=0.5)
                wait_for_pipeline(sw, p4info_helper, json_path, retries=5, delay=0.5)

            install_static_rules(p4info_helper, s1_conn, s2_conn, s3_conn)
            return net, p4info_helper, (s1_conn, s2_conn, s3_conn)

        except Exception as e:
            last_exc = e
            try:
                ShutdownAllSwitchConnections()
            except Exception:
                pass
            try:
                if net is not None:
                    net.stop()
            except Exception:
                pass
            cleanup_system(delay=2.5)
            if attempt < build_retries:
                time.sleep(1.5)

    raise ValidationError(f"Failed to build network after {build_retries} attempts: {last_exc}")


def stop_network(net) -> None:
    try:
        ShutdownAllSwitchConnections()
    except Exception:
        pass
    time.sleep(0.5)
    try:
        net.stop()
    except Exception:
        pass
    cleanup_system(delay=2.5)


def scenario_to_policy(name: str) -> Optional[Tuple[int, int]]:
    if name == "baseline":
        return None
    if name == "conf_only":
        return (1, 0)
    if name == "integ_only":
        return (0, 1)
    if name == "conf_integ":
        return (1, 1)
    raise ValueError(f"Unknown scenario: {name}")


def apply_scenario_policy(name: str, p4info_helper, conns) -> Tuple[int, int, float]:
    policy = scenario_to_policy(name)
    if policy is None:
        return 0, 0, 0.0
    conf, integ = policy
    s1_conn, s2_conn, s3_conn = conns
    t0 = time.perf_counter()
    apply_policy(
        p4info_helper, s1_conn, s2_conn, s3_conn,
        conf=conf, integ=integ, secret_key='ValidationKey'
    )
    t1 = time.perf_counter()
    return conf, integ, (t1 - t0) * 1000.0


def ping_success(src, dst_ip: str, count: int = 3) -> int:
    out = src.cmd(f'ping -c {count} -W 1 {dst_ip}')
    return 1 if " 0% packet loss" in out else 0


def file_contains_pattern(node, path: str, pattern: str) -> bool:
    content = node.cmd(f'cat {path} 2>/dev/null || true')
    return re.search(pattern, content, flags=re.IGNORECASE) is not None


def start_capture(node, interface: str, outfile: str, seconds: int = 4, filt: str = "") -> None:
    node.cmd(f'rm -f {outfile}')
    cmd = f'timeout {seconds} tcpdump -i {interface} -nn -e -vv {filt} > {outfile} 2>&1 &'
    node.cmd(cmd)
    time.sleep(0.4)


def validate_legitimate_path(h1, h2, s1, h2_only: bool, payload_size: int = 64) -> Tuple[int, int]:
    # Capture on transit and destination host.
    start_capture(s1, 's1-eth2', '/tmp/transit_legit.txt', seconds=4, filt='ether proto 0x88b5')
    start_capture(h2, 'h2-eth0', '/tmp/dest_legit.txt', seconds=4, filt='')
    time.sleep(0.3)

    h1.cmd(f'ping -c 3 -s {payload_size} -W 1 {h2.IP()} >/tmp/legit_ping.txt 2>&1')
    time.sleep(4.2)

    transit_ifc = 1 if file_contains_pattern(s1, '/tmp/transit_legit.txt', r'0x88b5|Unknown \(0x88b5\)') else 0
    # On destination host, we expect plain IPv4 / ICMP, not 0x88b5.
    dest_dump = h2.cmd('cat /tmp/dest_legit.txt 2>/dev/null || true')
    has_icmp = re.search(r'ICMP|proto ICMP|\b08:00\b', dest_dump, flags=re.IGNORECASE) is not None
    has_inflow = re.search(r'0x88b5|Unknown \(0x88b5\)', dest_dump, flags=re.IGNORECASE) is not None
    dest_plain_ok = 1 if (has_icmp and not has_inflow) else 0

    return transit_ifc, dest_plain_ok


def validate_rogue_drop(h1, s1, h2) -> int:
    # Rogue should be visible on host ingress if generated, but must not traverse downstream links.
    h1.cmd('rm -f /tmp/rogue_gen.log')
    start_capture(s1, 's1-eth2', '/tmp/transit_rogue.txt', seconds=4, filt='ether proto 0x88b5')
    start_capture(h2, 'h2-eth0', '/tmp/dest_rogue.txt', seconds=4, filt='ether proto 0x88b5')
    time.sleep(0.3)

    h1.cmd('python3 rogue_packet.py 0xAA >/tmp/rogue_gen.log 2>&1')
    time.sleep(4.2)

    gen_log = h1.cmd('cat /tmp/rogue_gen.log 2>/dev/null || true')
    if ('No such file' in gen_log) or ('can\'t open file' in gen_log):
        return -1

    transit_seen = file_contains_pattern(s1, '/tmp/transit_rogue.txt', r'0x88b5|Unknown \(0x88b5\)')
    dest_seen = file_contains_pattern(h2, '/tmp/dest_rogue.txt', r'0x88b5|Unknown \(0x88b5\)')

    return 1 if (not transit_seen and not dest_seen) else 0


def run_scenario(scenario: str, json_path: str, p4info_path: str,
                 settle_seconds: float, build_retries: int, arbitration_retries: int) -> ValidationResult:
    net = None
    try:
        net, p4info_helper, conns = build_network(
            json_path=json_path,
            p4info_path=p4info_path,
            settle_seconds=settle_seconds,
            build_retries=build_retries,
            arbitration_retries=arbitration_retries,
        )

        conf, integ, apply_ms = apply_scenario_policy(scenario, p4info_helper, conns)
        time.sleep(1.0)

        h1 = net.get('h1')
        h2 = net.get('h2')
        s1 = net.get('s1')

        legitimate_ok = ping_success(h1, h2.IP(), count=3)
        transit_ifc_seen, destination_plain_ok = validate_legitimate_path(h1, h2, s1, h2_only=False)
        rogue_drop_ok = 0 if scenario == "baseline" else validate_rogue_drop(h1, s1, h2)

        notes = []
        if legitimate_ok != 1:
            notes.append("legitimate_ping_failed")
        if scenario != "baseline" and transit_ifc_seen != 1:
            notes.append("ifc_not_seen_on_transit")
        if destination_plain_ok != 1:
            notes.append("destination_not_plain_ipv4")
        if scenario != "baseline" and rogue_drop_ok == -1:
            notes.append("rogue_script_missing")

        return ValidationResult(
            scenario=scenario,
            conf=conf,
            integ=integ,
            legitimate_ping_ok=legitimate_ok,
            transit_ifc_seen=transit_ifc_seen,
            destination_plain_ipv4_ok=destination_plain_ok,
            rogue_drop_ok=rogue_drop_ok,
            policy_apply_time_ms=apply_ms,
            notes=";".join(notes),
        )
    finally:
        if net is not None:
            stop_network(net)


def save_results(results: List[ValidationResult], output_dir: str) -> None:
    os.makedirs(output_dir, exist_ok=True)

    csv_path = os.path.join(output_dir, 'ifc_validation_summary.csv')
    with open(csv_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'scenario', 'conf', 'integ',
            'legitimate_ping_ok', 'transit_ifc_seen',
            'destination_plain_ipv4_ok', 'rogue_drop_ok',
            'policy_apply_time_ms', 'notes'
        ])
        for r in results:
            writer.writerow([
                r.scenario, r.conf, r.integ,
                r.legitimate_ping_ok, r.transit_ifc_seen,
                r.destination_plain_ipv4_ok, r.rogue_drop_ok,
                f'{r.policy_apply_time_ms:.6f}', r.notes
            ])

    txt_path = os.path.join(output_dir, 'ifc_validation_report.txt')
    with open(txt_path, 'w') as f:
        f.write('IFC validation report\n')
        f.write('=====================\n\n')
        f.write('Interpretation guide:\n')
        f.write('- legitimate_ping_ok = 1 means legitimate traffic still crosses the path.\n')
        f.write('- transit_ifc_seen = 1 means the IFC/InFlow header is visible on the transit link.\n')
        f.write('- destination_plain_ipv4_ok = 1 means packets arrive declassified/plain at the destination host.\n')
        f.write('- rogue_drop_ok = 1 means a host-originated forged IFC packet did not propagate downstream.\n')
        f.write('- rogue_drop_ok = -1 means rogue_packet.py was not found/executed.\n\n')

        for r in results:
            f.write(f'Scenario: {r.scenario}\n')
            f.write(f'  Policy: conf={r.conf}, integ={r.integ}\n')
            f.write(f'  legitimate_ping_ok: {r.legitimate_ping_ok}\n')
            f.write(f'  transit_ifc_seen: {r.transit_ifc_seen}\n')
            f.write(f'  destination_plain_ipv4_ok: {r.destination_plain_ipv4_ok}\n')
            f.write(f'  rogue_drop_ok: {r.rogue_drop_ok}\n')
            f.write(f'  policy_apply_time_ms: {r.policy_apply_time_ms:.3f}\n')
            f.write(f'  notes: {r.notes or "none"}\n\n')


def main() -> None:
    parser = argparse.ArgumentParser(description='Architectural/semantic IFC validation script')
    parser.add_argument('--output-dir', default=DEFAULT_OUTPUT_DIR)
    parser.add_argument('--settle-seconds', type=float, default=DEFAULT_SETTLE_SECONDS)
    parser.add_argument('--arbitration-retries', type=int, default=DEFAULT_ARBITRATION_RETRIES)
    parser.add_argument('--build-retries', type=int, default=DEFAULT_BUILD_RETRIES)
    parser.add_argument('--scenarios', nargs='*', default=["baseline", "conf_only", "integ_only", "conf_integ"])
    args = parser.parse_args()

    if os.geteuid() != 0:
        print('Please run as root: sudo python3 ifc_validation.py')
        sys.exit(1)

    setLogLevel('error')

    json_path = 'inflow.json'
    p4info_path = 'inflow.p4info.txtpb'
    if not os.path.exists(json_path) or not os.path.exists(p4info_path):
        print('Error: compile inflow.p4 first.')
        sys.exit(1)

    results: List[ValidationResult] = []
    for scenario in args.scenarios:
        print(f'Running validation scenario: {scenario}')
        result = run_scenario(
            scenario=scenario,
            json_path=json_path,
            p4info_path=p4info_path,
            settle_seconds=args.settle_seconds,
            build_retries=args.build_retries,
            arbitration_retries=args.arbitration_retries,
        )
        results.append(result)
        print(
            f'  legit={result.legitimate_ping_ok} | '
            f'transit_ifc={result.transit_ifc_seen} | '
            f'dest_plain={result.destination_plain_ipv4_ok} | '
            f'rogue_drop={result.rogue_drop_ok} | '
            f'policy_apply={result.policy_apply_time_ms:.3f} ms'
        )

    save_results(results, args.output_dir)
    print(f'Results saved to: {args.output_dir}')


if __name__ == '__main__':
    try:
        main()
    finally:
        cleanup_system(delay=2.0)
