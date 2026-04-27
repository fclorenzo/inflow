#!/usr/bin/env python3
import argparse
import csv
import math
import os
import random
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from mininet.log import setLogLevel
from mininet.net import Mininet

from topo_line import P4Host, P4Switch

sys.path.append("utils")
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from controller import install_static_rules, apply_policy
from p4runtime_lib.switch import ShutdownAllSwitchConnections


RESULTS_DIR = "benchmark_results_v4"
DEFAULT_SIZES = [64, 128, 256, 512, 1024]
DEFAULT_TCP_SECONDS = 10
DEFAULT_PINGS = 30
DEFAULT_REPETITIONS = 8
DEFAULT_WARMUP_PINGS = 5
DEFAULT_SETTLE_SECONDS = 5
DEFAULT_ARBITRATION_RETRIES = 20
DEFAULT_MEASUREMENT_RETRIES = 3
DEFAULT_TCP_MSS = 1400
DEFAULT_BUILD_RETRIES = 3
DEFAULT_FUNCTIONAL_CHECKS = True

# Two-sided 95% t critical values for df=1..30.
T_CRIT_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}

SCENARIOS = ["baseline", "conf_only", "integ_only", "conf_integ"]


@dataclass
class RunMeasurement:
    condition: str
    size: int
    repetition: int
    order_index: int
    ping_count: int
    latency_mean_ms: float
    latency_stdev_ms: float
    throughput_mbps: float
    attempt_count: int
    policy_apply_time_ms: float
    legitimate_pass: int
    rogue_drop: int


class BenchmarkError(RuntimeError):
    pass


def run_quiet(cmd: List[str]) -> None:
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def cleanup_system(delay: float = 3.0) -> None:
    try:
        ShutdownAllSwitchConnections()
    except Exception:
        pass

    for proc in ['simple_switch_grpc', 'iperf3', 'iperf']:
        run_quiet(['sudo', 'killall', '-9', proc])

    run_quiet(['sudo', 'mn', '-c'])
    time.sleep(delay)


def t_critical_95(n: int) -> float:
    if n <= 1:
        return float('nan')
    df = n - 1
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    return 1.96


def summarize(values: List[float]) -> Dict[str, float]:
    if not values:
        return {
            'n': 0,
            'mean': float('nan'),
            'stdev': float('nan'),
            'sem': float('nan'),
            'ci95_low': float('nan'),
            'ci95_high': float('nan'),
            'margin_of_error': float('nan'),
            'min': float('nan'),
            'max': float('nan'),
        }

    n = len(values)
    mean = statistics.mean(values)
    stdev = statistics.stdev(values) if n > 1 else 0.0
    sem = (stdev / math.sqrt(n)) if n > 1 else 0.0
    tcrit = t_critical_95(n)
    moe = (tcrit * sem) if n > 1 else 0.0
    return {
        'n': n,
        'mean': mean,
        'stdev': stdev,
        'sem': sem,
        'ci95_low': mean - moe,
        'ci95_high': mean + moe,
        'margin_of_error': moe,
        'min': min(values),
        'max': max(values),
    }


def parse_ping_times_ms(output: str) -> List[float]:
    return [float(x) for x in re.findall(r'time=([\d\.]+)\s*ms', output)]


def parse_rate_to_mbps(value: str, unit: str) -> float:
    v = float(value)
    u = unit.lower()
    if u == "bits/sec":
        return v / 1_000_000.0
    if u.startswith("kbit"):
        return v / 1000.0
    if u.startswith("mbit"):
        return v
    if u.startswith("gbit"):
        return v * 1000.0
    raise BenchmarkError(f"Unknown throughput unit: {unit}")


def parse_iperf_tcp_summary_mbps(output: str) -> float:
    text = output.strip()
    if not text:
        raise BenchmarkError("iperf client returned empty output")

    unit_pat = r'((?:[KMG]?bits/sec))'
    patterns = [
        rf'\[\s*\d+\]\s+0\.\d+-\s*\d+(?:\.\d+)?\s+sec\s+[\d\.]+\s+[KMG]?Bytes\s+([\d\.]+)\s+{unit_pat}\s+receiver',
        rf'\[\s*\d+\]\s+0\.\d+-\s*\d+(?:\.\d+)?\s+sec\s+[\d\.]+\s+[KMG]?Bytes\s+([\d\.]+)\s+{unit_pat}\s+sender',
        rf'0\.\d+-\s*\d+(?:\.\d+)?\s+sec\s+[\d\.]+\s+[KMG]?Bytes\s+([\d\.]+)\s+{unit_pat}',
    ]

    for pattern in patterns:
        matches = re.findall(pattern, text, flags=re.IGNORECASE)
        if matches:
            value, unit = matches[-1]
            return parse_rate_to_mbps(value, unit)

    fallback = re.findall(r'([\d\.]+)\s+((?:[KMG]?bits/sec))', text, flags=re.IGNORECASE)
    if fallback:
        value, unit = fallback[-1]
        return parse_rate_to_mbps(value, unit)

    raise BenchmarkError(f"Could not parse iperf TCP output:\n{text}")


def wait_for_master_arbitration(sw, retries: int, delay: float) -> None:
    last_exc: Optional[Exception] = None
    for _ in range(retries):
        try:
            sw.MasterArbitrationUpdate()
            return
        except Exception as e:
            last_exc = e
            time.sleep(delay)
    raise BenchmarkError(f"MasterArbitrationUpdate failed for {getattr(sw, 'name', 'switch')}: {last_exc}")


def wait_for_pipeline(sw, p4info_helper, json_path: str, retries: int, delay: float) -> None:
    last_exc: Optional[Exception] = None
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
    raise BenchmarkError(f"SetForwardingPipelineConfig failed for {getattr(sw, 'name', 'switch')}: {last_exc}")


def build_network(json_path: str, p4info_path: str, settle_seconds: float,
                  arbitration_retries: int, build_retries: int):
    last_exc: Optional[Exception] = None

    for attempt in range(1, build_retries + 1):
        net = None
        try:
            cleanup_system(delay=2.0)

            net = Mininet(topo=None, host=P4Host, switch=P4Switch, controller=None)
            h1 = net.addHost('h1', ip='10.0.1.1/24', mac='00:00:00:00:01:01')
            h2 = net.addHost('h2', ip='10.0.3.2/24', mac='00:00:00:00:03:02')

            bmv2_exe = 'simple_switch_grpc'
            s1 = net.addSwitch('s1', sw_path=bmv2_exe, json_path=json_path, thrift_port=9090, grpc_port=9551, dpid='0')
            s2 = net.addSwitch('s2', sw_path=bmv2_exe, json_path=json_path, thrift_port=9091, grpc_port=9552, dpid='1')
            s3 = net.addSwitch('s3', sw_path=bmv2_exe, json_path=json_path, thrift_port=9092, grpc_port=9553, dpid='2')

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

    raise BenchmarkError(f"Failed to build network after {build_retries} attempts: {last_exc}")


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


def scenario_policy(condition: str) -> Optional[Tuple[int, int]]:
    if condition == "baseline":
        return None
    if condition == "conf_only":
        return (1, 0)
    if condition == "integ_only":
        return (0, 1)
    if condition == "conf_integ":
        return (1, 1)
    raise ValueError(f"Unknown condition: {condition}")


def configure_condition(condition: str, p4info_helper, conns) -> float:
    s1_conn, s2_conn, s3_conn = conns
    policy = scenario_policy(condition)
    if policy is None:
        return 0.0

    conf, integ = policy
    t0 = time.perf_counter()
    apply_policy(
        p4info_helper, s1_conn, s2_conn, s3_conn,
        conf=conf, integ=integ, secret_key='BenchmarkKey'
    )
    t1 = time.perf_counter()
    return (t1 - t0) * 1000.0


def run_ping(h1, h2_ip: str, payload_size: int, count: int, warmup_count: int) -> Tuple[float, float, int]:
    if warmup_count > 0:
        h1.cmd(f'ping -c {warmup_count} -i 0.05 -s {payload_size} {h2_ip} >/dev/null 2>&1')
        time.sleep(0.3)

    output = h1.cmd(f'ping -c {count} -i 0.1 -s {payload_size} {h2_ip}')
    samples = parse_ping_times_ms(output)
    if len(samples) < max(10, int(count * 0.8)):
        raise BenchmarkError(f'Insufficient ping samples for size={payload_size}. Output:\n{output}')
    mean = statistics.mean(samples)
    stdev = statistics.stdev(samples) if len(samples) > 1 else 0.0
    return mean, stdev, len(samples)


def run_iperf_tcp(h1, h2, duration_sec: int, tcp_mss: int) -> float:
    h1.cmd('killall -9 iperf iperf3 >/dev/null 2>&1 || true')
    h2.cmd('killall -9 iperf iperf3 >/dev/null 2>&1 || true')
    h1.cmd('rm -f /tmp/iperf_client.log /tmp/iperf_client.rc')
    h2.cmd('rm -f /tmp/iperf_server.log')

    client_bin = h1.cmd('bash -lc "command -v iperf3 || command -v iperf || true"').strip()
    server_bin = h2.cmd('bash -lc "command -v iperf3 || command -v iperf || true"').strip()

    if not client_bin or not server_bin:
        raise BenchmarkError(
            "Neither iperf3 nor iperf was found inside the Mininet hosts.\n"
            f"h1: {client_bin!r}\n"
            f"h2: {server_bin!r}"
        )

    if client_bin.endswith("iperf3") and server_bin.endswith("iperf3"):
        bin_name = "iperf3"
        server_start = 'iperf3 -s >/tmp/iperf_server.log 2>&1 &'
        server_check = 'pgrep -x iperf3 >/dev/null 2>&1; echo $?'
        client_run = (
            f'iperf3 -c {h2.IP()} -t {duration_sec} -M {tcp_mss} '
            f'>/tmp/iperf_client.log 2>&1; echo $? >/tmp/iperf_client.rc'
        )
    elif client_bin.endswith("iperf") and server_bin.endswith("iperf"):
        bin_name = "iperf"
        server_start = 'iperf -s >/tmp/iperf_server.log 2>&1 &'
        server_check = 'pgrep -x iperf >/dev/null 2>&1; echo $?'
        client_run = (
            f'iperf -c {h2.IP()} -t {duration_sec} -i 1 -M {tcp_mss} '
            f'>/tmp/iperf_client.log 2>&1; echo $? >/tmp/iperf_client.rc'
        )
    else:
        raise BenchmarkError(
            "Client/server iperf mismatch between hosts.\n"
            f"h1 has: {client_bin}\n"
            f"h2 has: {server_bin}"
        )

    h2.cmd(server_start)

    ready = False
    for _ in range(10):
        rc = h2.cmd(server_check).strip()
        if rc == "0":
            ready = True
            break
        time.sleep(0.5)

    if not ready:
        server_log = h2.cmd('cat /tmp/iperf_server.log 2>/dev/null || true')
        raise BenchmarkError(
            f"{bin_name} server did not start on h2.\n"
            f"Server log:\n{server_log}"
        )

    h1.cmd(f'ping -c 2 {h2.IP()} >/dev/null 2>&1 || true')
    h1.cmd(client_run)

    client_rc = h1.cmd('cat /tmp/iperf_client.rc 2>/dev/null || true').strip()
    client_log = h1.cmd('cat /tmp/iperf_client.log 2>/dev/null || true')
    server_log = h2.cmd('cat /tmp/iperf_server.log 2>/dev/null || true')

    h1.cmd('killall -9 iperf iperf3 >/dev/null 2>&1 || true')
    h2.cmd('killall -9 iperf iperf3 >/dev/null 2>&1 || true')

    if client_rc != "0":
        raise BenchmarkError(
            f"{bin_name} client failed with rc={client_rc!r}\n"
            f"Client log:\n{client_log}\n"
            f"Server log:\n{server_log}"
        )

    if not client_log.strip():
        raise BenchmarkError(
            f"{bin_name} client produced empty log despite rc=0.\n"
            f"Server log:\n{server_log}"
        )

    throughput = parse_iperf_tcp_summary_mbps(client_log)

    if throughput <= 0.0:
        raise BenchmarkError(
            f"{bin_name} reported zero throughput.\n"
            f"Client log:\n{client_log}\n"
            f"Server log:\n{server_log}"
        )

    return throughput


def run_functional_checks(h1, h2, condition: str) -> Tuple[int, int]:
    # 1) legitimate pass: conservative check through ping
    ping_out = h1.cmd(f'ping -c 3 -W 1 {h2.IP()}')
    legit_ok = 1 if " 0% packet loss" in ping_out else 0

    # 2) rogue drop: only meaningful for non-baseline scenarios
    if condition == "baseline":
        return legit_ok, 0

    # Clear any previous capture
    h1.cmd('rm -f /tmp/rogue_gen.log')
    h2.cmd('rm -f /tmp/rogue_cap.txt')
    h2.cmd('timeout 3 tcpdump -i h2-eth0 -nn -e -vv ether proto 0x88b5 > /tmp/rogue_cap.txt 2>&1 &')
    time.sleep(0.4)

    # Best-effort rogue packet generation. If the helper script is absent, mark as unsupported.
    rogue_cmd = 'python3 rogue_packet.py 0xAA >/tmp/rogue_gen.log 2>&1'
    gen_out = h1.cmd(f'bash -lc "{rogue_cmd}"')
    time.sleep(3.2)
    cap = h2.cmd('cat /tmp/rogue_cap.txt 2>/dev/null || true')
    gen_log = h1.cmd('cat /tmp/rogue_gen.log 2>/dev/null || true')

    if ('No such file' in gen_log) or ('can\'t open file' in gen_log):
        return legit_ok, -1

    rogue_dropped = 1 if '0x88b5' not in cap and 'Unknown (0x88b5)' not in cap else 0
    return legit_ok, rogue_dropped


def run_single_measurement(condition: str, size: int, repetition: int, order_index: int,
                           json_path: str, p4info_path: str,
                           ping_count: int, warmup_pings: int,
                           tcp_seconds: int, tcp_mss: int,
                           settle_seconds: float,
                           arbitration_retries: int,
                           build_retries: int,
                           measurement_retries: int,
                           functional_checks: bool) -> RunMeasurement:
    last_exc: Optional[Exception] = None

    for attempt in range(1, measurement_retries + 1):
        net = None
        try:
            net, p4info_helper, conns = build_network(
                json_path=json_path,
                p4info_path=p4info_path,
                settle_seconds=settle_seconds,
                arbitration_retries=arbitration_retries,
                build_retries=build_retries,
            )
            policy_apply_ms = configure_condition(condition, p4info_helper, conns)
            time.sleep(1.0)

            h1 = net.get('h1')
            h2 = net.get('h2')

            legit_ok, rogue_drop = (1, 0) if not functional_checks else run_functional_checks(h1, h2, condition)

            lat_mean, lat_stdev, observed = run_ping(h1, h2.IP(), size, ping_count, warmup_pings)
            throughput = run_iperf_tcp(h1, h2, tcp_seconds, tcp_mss)

            return RunMeasurement(
                condition=condition,
                size=size,
                repetition=repetition,
                order_index=order_index,
                ping_count=observed,
                latency_mean_ms=lat_mean,
                latency_stdev_ms=lat_stdev,
                throughput_mbps=throughput,
                attempt_count=attempt,
                policy_apply_time_ms=policy_apply_ms,
                legitimate_pass=legit_ok,
                rogue_drop=rogue_drop,
            )
        except Exception as e:
            last_exc = e
            if net is not None:
                stop_network(net)
                net = None
            if attempt < measurement_retries:
                time.sleep(2.0)
                continue
        finally:
            if net is not None:
                stop_network(net)

    raise BenchmarkError(
        f"Measurement failed after {measurement_retries} attempts: "
        f"condition={condition}, size={size}, repetition={repetition}, "
        f"order_index={order_index}\nLast error: {last_exc}"
    )


def aggregate_results(raw_results: List[RunMeasurement]) -> List[Dict[str, float]]:
    grouped: Dict[Tuple[str, int], List[RunMeasurement]] = {}
    for item in raw_results:
        grouped.setdefault((item.condition, item.size), []).append(item)

    summary_rows: List[Dict[str, float]] = []
    for (condition, size), runs in sorted(grouped.items(), key=lambda x: (x[0][1], x[0][0])):
        lat_values = [r.latency_mean_ms for r in runs]
        tp_values = [r.throughput_mbps for r in runs]
        at_values = [float(r.attempt_count) for r in runs]
        pa_values = [r.policy_apply_time_ms for r in runs]
        legit_values = [float(r.legitimate_pass) for r in runs]
        rogue_values = [float(r.rogue_drop) for r in runs if r.rogue_drop >= 0]

        lat = summarize(lat_values)
        tp = summarize(tp_values)
        at = summarize(at_values)
        pa = summarize(pa_values)
        legit = summarize(legit_values)
        rogue = summarize(rogue_values) if rogue_values else summarize([])

        summary_rows.append({
            'condition': condition,
            'size_bytes': size,
            'runs': len(runs),

            'latency_mean_ms': lat['mean'],
            'latency_stdev_ms': lat['stdev'],
            'latency_sem_ms': lat['sem'],
            'latency_ci95_low_ms': lat['ci95_low'],
            'latency_ci95_high_ms': lat['ci95_high'],
            'latency_margin_of_error_ms': lat['margin_of_error'],

            'throughput_mean_mbps': tp['mean'],
            'throughput_stdev_mbps': tp['stdev'],
            'throughput_sem_mbps': tp['sem'],
            'throughput_ci95_low_mbps': tp['ci95_low'],
            'throughput_ci95_high_mbps': tp['ci95_high'],
            'throughput_margin_of_error_mbps': tp['margin_of_error'],

            'policy_apply_time_mean_ms': pa['mean'],
            'policy_apply_time_stdev_ms': pa['stdev'],
            'policy_apply_time_ci95_low_ms': pa['ci95_low'],
            'policy_apply_time_ci95_high_ms': pa['ci95_high'],
            'policy_apply_time_margin_of_error_ms': pa['margin_of_error'],

            'legitimate_pass_rate': legit['mean'],
            'rogue_drop_rate': rogue['mean'],

            'attempts_mean': at['mean'],
            'attempts_max': at['max'],
        })
    return summary_rows


def add_overhead_vs_baseline(summary_rows: List[Dict[str, float]]) -> List[Dict[str, float]]:
    baseline_by_size = {
        int(r['size_bytes']): r
        for r in summary_rows
        if r['condition'] == 'baseline'
    }

    augmented = []
    for row in summary_rows:
        row = dict(row)
        size = int(row['size_bytes'])
        base = baseline_by_size.get(size)

        if base is None:
            row['latency_overhead_ms_vs_baseline'] = float('nan')
            row['latency_overhead_pct_vs_baseline'] = float('nan')
            row['throughput_delta_mbps_vs_baseline'] = float('nan')
            row['throughput_delta_pct_vs_baseline'] = float('nan')
            row['policy_apply_delta_ms_vs_baseline'] = float('nan')
        else:
            row['latency_overhead_ms_vs_baseline'] = row['latency_mean_ms'] - base['latency_mean_ms']
            row['latency_overhead_pct_vs_baseline'] = (
                100.0 * (row['latency_mean_ms'] - base['latency_mean_ms']) / base['latency_mean_ms']
                if base['latency_mean_ms'] not in (0, float('nan')) else float('nan')
            )
            row['throughput_delta_mbps_vs_baseline'] = row['throughput_mean_mbps'] - base['throughput_mean_mbps']
            row['throughput_delta_pct_vs_baseline'] = (
                100.0 * (row['throughput_mean_mbps'] - base['throughput_mean_mbps']) / base['throughput_mean_mbps']
                if base['throughput_mean_mbps'] not in (0, float('nan')) else float('nan')
            )
            row['policy_apply_delta_ms_vs_baseline'] = row['policy_apply_time_mean_ms'] - base['policy_apply_time_mean_ms']

        augmented.append(row)

    return augmented


def save_raw_csv(rows: List[RunMeasurement], path: str) -> None:
    with open(path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'condition', 'size_bytes', 'repetition', 'order_index', 'ping_count',
            'latency_mean_ms', 'latency_stdev_ms', 'throughput_mbps', 'attempt_count',
            'policy_apply_time_ms', 'legitimate_pass', 'rogue_drop'
        ])
        for r in rows:
            writer.writerow([
                r.condition, r.size, r.repetition, r.order_index, r.ping_count,
                f'{r.latency_mean_ms:.6f}', f'{r.latency_stdev_ms:.6f}',
                f'{r.throughput_mbps:.6f}', r.attempt_count,
                f'{r.policy_apply_time_ms:.6f}', r.legitimate_pass, r.rogue_drop
            ])


def save_summary_csv(rows: List[Dict[str, float]], path: str) -> None:
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with open(path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def plot_metric(summary_rows: List[Dict[str, float]], sizes: List[int], metric_prefix: str,
                ylabel: str, title: str, out_path: str, scenarios: Optional[List[str]] = None) -> None:
    conds = scenarios if scenarios is not None else SCENARIOS
    suffix = 'ms' if metric_prefix == 'latency' else 'mbps'

    plt.figure(figsize=(9, 5.5))
    markers = {'baseline': 'o', 'conf_only': 's', 'integ_only': '^', 'conf_integ': 'D'}

    for condition in conds:
        cond_rows = {int(r['size_bytes']): r for r in summary_rows if r['condition'] == condition}

        xs = [s for s in sizes if s in cond_rows]
        if not xs:
            continue

        means = [cond_rows[s][f'{metric_prefix}_mean_{suffix}'] for s in xs]
        errors = [cond_rows[s][f'{metric_prefix}_margin_of_error_{suffix}'] for s in xs]

        plt.errorbar(
            xs, means, yerr=errors,
            marker=markers.get(condition, 'o'),
            capsize=4, label=condition
        )

    plt.xlabel('Packet size (bytes)')
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close()


def plot_overhead(summary_rows: List[Dict[str, float]], sizes: List[int], metric: str,
                  ylabel: str, title: str, out_path: str, scenarios: Optional[List[str]] = None) -> None:
    conds = [c for c in (scenarios if scenarios is not None else SCENARIOS) if c != 'baseline']

    plt.figure(figsize=(9, 5.5))
    markers = {'conf_only': 's', 'integ_only': '^', 'conf_integ': 'D'}

    for condition in conds:
        cond_rows = {int(r['size_bytes']): r for r in summary_rows if r['condition'] == condition}

        xs = [s for s in sizes if s in cond_rows]
        if not xs:
            continue

        vals = [cond_rows[s][metric] for s in xs]
        plt.plot(xs, vals, marker=markers.get(condition, 'o'), label=condition)

    plt.axhline(0.0, linestyle='--')
    plt.xlabel('Packet size (bytes)')
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close()


def main() -> None:
    parser = argparse.ArgumentParser(description='InFlow benchmark with scenario-specific policy analysis')
    parser.add_argument('--sizes', type=int, nargs='*', default=DEFAULT_SIZES,
                        help='Packet payload sizes for ping.')
    parser.add_argument('--repetitions', type=int, default=DEFAULT_REPETITIONS,
                        help='Independent repetitions per size and condition.')
    parser.add_argument('--pings', type=int, default=DEFAULT_PINGS,
                        help='Ping count per repetition. Use >= 30.')
    parser.add_argument('--warmup-pings', type=int, default=DEFAULT_WARMUP_PINGS,
                        help='Warm-up pings before measured ping burst.')
    parser.add_argument('--tcp-seconds', type=int, default=DEFAULT_TCP_SECONDS,
                        help='TCP iperf duration in seconds per repetition.')
    parser.add_argument('--tcp-mss', type=int, default=DEFAULT_TCP_MSS,
                        help='Forced TCP MSS used in all conditions.')
    parser.add_argument('--settle-seconds', type=float, default=DEFAULT_SETTLE_SECONDS,
                        help='Time to wait after net.start() before gRPC/controller operations.')
    parser.add_argument('--arbitration-retries', type=int, default=DEFAULT_ARBITRATION_RETRIES,
                        help='Retries for MasterArbitrationUpdate.')
    parser.add_argument('--build-retries', type=int, default=DEFAULT_BUILD_RETRIES,
                        help='Retries to build/start the network.')
    parser.add_argument('--measurement-retries', type=int, default=DEFAULT_MEASUREMENT_RETRIES,
                        help='Retries per measurement before failing.')
    parser.add_argument('--seed', type=int, default=7,
                        help='Random seed used only if --shuffle-sizes is enabled.')
    parser.add_argument('--shuffle-sizes', action='store_true',
                        help='Shuffle packet-size order before running.')
    parser.add_argument('--skip-functional-checks', action='store_true',
                        help='Skip legitimate-pass and rogue-drop checks.')
    parser.add_argument('--scenarios', nargs='*', default=SCENARIOS, choices=SCENARIOS,
                        help='Subset of scenarios to execute.')
    parser.add_argument('--output-dir', default=RESULTS_DIR)
    args = parser.parse_args()

    if os.geteuid() != 0:
        print('Please run as root: sudo python3 benchmark_v4.py')
        sys.exit(1)

    setLogLevel('error')

    json_path = 'inflow.json'
    p4info_path = 'inflow.p4info.txtpb'
    if not os.path.exists(json_path) or not os.path.exists(p4info_path):
        print('Error: compile inflow.p4 first.')
        sys.exit(1)

    sizes = list(args.sizes)
    if args.shuffle_sizes:
        rng = random.Random(args.seed)
        rng.shuffle(sizes)

    os.makedirs(args.output_dir, exist_ok=True)

    raw_results: List[RunMeasurement] = []
    
    selected_scenarios = list(args.scenarios)
    order_templates = [
        selected_scenarios,
        list(reversed(selected_scenarios)),
    ]

    overall_start = time.time()
    run_counter = 0
    total_runs = len(sizes) * args.repetitions * len(selected_scenarios)

    for size in sizes:
        for repetition in range(1, args.repetitions + 1):
            order = order_templates[(repetition - 1) % 2]
            print(f'\n=== Size={size} bytes | repetition={repetition}/{args.repetitions} | order={order} ===')
            for order_index, condition in enumerate(order, start=1):
                run_counter += 1
                print(f'[{run_counter}/{total_runs}] Running {condition} ...')
                measurement = run_single_measurement(
                    condition=condition,
                    size=size,
                    repetition=repetition,
                    order_index=order_index,
                    json_path=json_path,
                    p4info_path=p4info_path,
                    ping_count=args.pings,
                    warmup_pings=args.warmup_pings,
                    tcp_seconds=args.tcp_seconds,
                    tcp_mss=args.tcp_mss,
                    settle_seconds=args.settle_seconds,
                    arbitration_retries=args.arbitration_retries,
                    build_retries=args.build_retries,
                    measurement_retries=args.measurement_retries,
                    functional_checks=(not args.skip_functional_checks),
                )
                raw_results.append(measurement)
                print(
                    f"  latency_mean={measurement.latency_mean_ms:.4f} ms | "
                    f"throughput={measurement.throughput_mbps:.4f} Mbps | "
                    f"policy_apply={measurement.policy_apply_time_ms:.4f} ms | "
                    f"legit={measurement.legitimate_pass} | "
                    f"rogue_drop={measurement.rogue_drop} | "
                    f"attempts={measurement.attempt_count}"
                )

    summary_rows = aggregate_results(raw_results)
    summary_rows = add_overhead_vs_baseline(summary_rows)

    raw_csv = os.path.join(args.output_dir, 'benchmark_raw_runs.csv')
    summary_csv = os.path.join(args.output_dir, 'benchmark_summary.csv')
    save_raw_csv(raw_results, raw_csv)
    save_summary_csv(summary_rows, summary_csv)

    plot_metric(
    summary_rows, sorted(sizes), 'latency',
    ylabel='Mean RTT per run (ms)',
    title='Latency with 95% confidence intervals',
    out_path=os.path.join(args.output_dir, 'latency_ci95.png'),
    scenarios=selected_scenarios
    )

    plot_metric(
        summary_rows, sorted(sizes), 'throughput',
        ylabel='TCP throughput (Mbps)',
        title='TCP throughput with 95% confidence intervals',
        out_path=os.path.join(args.output_dir, 'throughput_ci95.png'),
        scenarios=selected_scenarios
    )

    plot_overhead(
        summary_rows, sorted(sizes), 'latency_overhead_ms_vs_baseline',
        ylabel='Latency overhead vs baseline (ms)',
        title='Latency overhead relative to baseline',
        out_path=os.path.join(args.output_dir, 'latency_overhead_vs_baseline.png'),
        scenarios=selected_scenarios
    )

    plot_overhead(
        summary_rows, sorted(sizes), 'throughput_delta_pct_vs_baseline',
        ylabel='Throughput delta vs baseline (%)',
        title='Throughput delta relative to baseline',
        out_path=os.path.join(args.output_dir, 'throughput_delta_pct_vs_baseline.png'),
        scenarios=selected_scenarios
    )

    readme_path = os.path.join(args.output_dir, 'README.txt')
    with open(readme_path, 'w') as f:
        f.write(
            'Benchmark methodology\n'
            '---------------------\n'
            f'- Scenarios: {", ".join(SCENARIOS)}\n'
            f'- Independent repetitions per size/condition: {args.repetitions}\n'
            f'- Ping packets per repetition: {args.pings}\n'
            f'- Warm-up pings per repetition: {args.warmup_pings}\n'
            f'- TCP iperf duration per repetition: {args.tcp_seconds} s\n'
            f'- Forced TCP MSS in all conditions: {args.tcp_mss}\n'
            f'- Network build retries: {args.build_retries}\n'
            f'- Measurement retries: {args.measurement_retries}\n'
            f'- Functional checks enabled: {not args.skip_functional_checks}\n'
            '- Each condition is measured on a fresh Mininet/BMv2 instance.\n'
            '- Order alternates by repetition to reduce order bias.\n'
            '- Error bars show 95% confidence intervals over repetition-level means.\n'
            '- Policy application time is measured around apply_policy().\n'
            '- Overhead columns are computed relative to the baseline for the same packet size.\n'
            '- Performance differences across conf_only / integ_only / conf_integ should be interpreted carefully: '
            'if the dataplane path is identical, they reflect policy semantics more than distinct computational paths.\n'
        )

    elapsed = time.time() - overall_start
    print(f'\nSaved raw results to: {raw_csv}')
    print(f'Saved summary results to: {summary_csv}')
    print(f'Saved plots to: {args.output_dir}')
    print(f'Total elapsed time: {elapsed:.1f} s')


if __name__ == '__main__':
    try:
        main()
    finally:
        cleanup_system(delay=2.0)
