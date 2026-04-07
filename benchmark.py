#!/usr/bin/env python3
import sys
import os
import time
import csv
import re
import argparse
import statistics
import matplotlib.pyplot as plt
import subprocess

# Mininet imports
from mininet.net import Mininet
from mininet.log import setLogLevel
from topo_line import P4Host, P4Switch

# P4Runtime imports
sys.path.append("utils")
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from controller import install_static_rules, apply_policy, enable_firewall
from p4runtime_lib.switch import ShutdownAllSwitchConnections

benchmark_dir = "benchmark_results"

def calculate_stats(data_points):
    """Helper function to calculate average, std dev, variance, and CV."""
    if not data_points:
        return {'avg': 0.0, 'stdev': 0.0, 'var': 0.0, 'cv': 0.0}
    if len(data_points) == 1:
        return {'avg': round(data_points[0], 3), 'stdev': 0.0, 'var': 0.0, 'cv': 0.0}

    avg = statistics.mean(data_points)
    stdev = statistics.stdev(data_points)
    variance = statistics.variance(data_points)
    cv = (stdev / avg * 100) if avg > 0 else 0.0 # Coefficient of Variation (%)

    return {
        'avg': round(avg, 3),
        'stdev': round(stdev, 3),
        'var': round(variance, 3),
        'cv': round(cv, 3)
    }

def parse_ping_robust(output):
    """Parses individual pings, drops outliers, and calculates full stats."""
    times = re.findall(r'time=([\d\.]+)\s+ms', output)
    if not times:
        return calculate_stats([])

    float_times = sorted([float(t) for t in times])

    # Drop highest 2 and lowest 2 outliers
    if len(float_times) >= 10:
        clean_times = float_times[2:-2]
    else:
        clean_times = float_times

    return calculate_stats(clean_times)

def parse_iperf_robust(output):
    """Parses iperf output per-second intervals to calculate throughput stats."""
    # Matches every Mbits/sec report in the output
    matches = re.findall(r'(\d+\.?\d*)\s+Mbits/sec', output)
    if not matches:
        return calculate_stats([])

    # Convert to floats. We drop the last match because iperf prints
    # a final "summary" line that aggregates the whole 5 seconds.
    # We only want the individual 1-second interval reports.
    if len(matches) > 1:
        float_matches = [float(m) for m in matches[:-1]]
    else:
        float_matches = [float(matches[0])]

    return calculate_stats(float_matches)

def run_tests(net, phase, sizes):
    print(f"\n--- Starting {phase} Tests ---")
    h1 = net.get('h1')
    h2 = net.get('h2')

    results = {}
    for size in sizes:
        print(f"\nTesting Packet Size: {size} Bytes...")

        # 0. Kill leftovers
        h1.cmd('killall -9 iperf')
        h2.cmd('killall -9 iperf')
        time.sleep(1)

        # 1. Latency Test (Ping)
        ping_out = h1.cmd(f'ping -c 15 -s {size} {h2.IP()}')
        p_stats = parse_ping_robust(ping_out)

        # 2. Throughput Test (UDP - Capped at 5M, reporting every 1 sec)
        h2.cmd('iperf -s -u &')
        time.sleep(1)

        # Added '-i 1' to get per-second intervals for variation calculations
        iperf_out = h1.cmd(f'iperf -c {h2.IP()} -u -b 5M -l {size} -t 5 -i 1')
        t_stats = parse_iperf_robust(iperf_out)

        # 3. Aggressive cleanup & COOLDOWN
        h2.cmd('killall -9 iperf')

        results[size] = {'latency': p_stats, 'throughput': t_stats}

        print(f"  Latency    -> Avg: {p_stats['avg']} ms | Var: {p_stats['var']} | CV: {p_stats['cv']}%")
        print(f"  Throughput -> Avg: {t_stats['avg']} Mbps | Var: {t_stats['var']} | CV: {t_stats['cv']}%")

        print("  [Cooling down CPU for 5 seconds...]")
        time.sleep(5)

    return results

def plot_and_save(baseline, inflow, sizes):
    print("\n--- Generating Graphs and CSV ---")

    if not os.path.exists(benchmark_dir):
        os.makedirs(benchmark_dir)

    # 1. Save CSV (Now heavily expanded with variation metrics)
    csv_path = os.path.join(benchmark_dir, 'benchmark_results.csv')
    with open(csv_path, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            'Phase', 'Size (Bytes)',
            'Lat_Avg (ms)', 'Lat_StdDev', 'Lat_Var', 'Lat_CV (%)',
            'TP_Avg (Mbps)', 'TP_StdDev', 'TP_Var', 'TP_CV (%)'
        ])
        for s in sizes:
            bl = baseline[s]['latency']
            bt = baseline[s]['throughput']
            il = inflow[s]['latency']
            it = inflow[s]['throughput']

            writer.writerow(['Baseline', s, bl['avg'], bl['stdev'], bl['var'], bl['cv'], bt['avg'], bt['stdev'], bt['var'], bt['cv']])
            writer.writerow(['InFlow', s, il['avg'], il['stdev'], il['var'], il['cv'], it['avg'], it['stdev'], it['var'], it['cv']])
    print(f"Saved '{csv_path}'")

    # 2. Plot Latency
    plt.figure(figsize=(8, 5))
    bl_lat = [baseline[s]['latency']['avg'] for s in sizes]
    if_lat = [inflow[s]['latency']['avg'] for s in sizes]
    plt.plot(sizes, bl_lat, marker='o', label='Baseline (No Security)')
    plt.plot(sizes, if_lat, marker='s', label='InFlow (Tag+Verify+Declassify)')
    plt.xlabel('Packet Size (Bytes)')
    plt.ylabel('Average Latency (ms)')
    plt.title('Network Latency Comparison (Outliers Removed)')
    plt.grid(True)
    plt.legend()
    plt.savefig(os.path.join(benchmark_dir, 'latency_comparison.png'))
    print("Saved 'latency_comparison.png'")

    # 3. Plot Throughput
    plt.figure(figsize=(8, 5))
    bl_tp = [baseline[s]['throughput']['avg'] for s in sizes]
    if_tp = [inflow[s]['throughput']['avg'] for s in sizes]
    plt.plot(sizes, bl_tp, marker='o', label='Baseline')
    plt.plot(sizes, if_tp, marker='s', label='InFlow')
    plt.xlabel('Packet Size (Bytes)')
    plt.ylabel('Throughput (Mbps)')
    plt.title('Network Throughput Comparison (UDP @ 5Mbps)')
    plt.grid(True)
    plt.legend()
    plt.savefig(os.path.join(benchmark_dir, 'throughput_comparison.png'))
    print("Saved 'throughput_comparison.png'")

def cleanup_mininet():
    print("--- Cleaning up leftover Mininet processes ---")
    subprocess.run(['sudo', 'mn', '-c'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(['sudo', 'killall', '-9', 'simple_switch_grpc'], stderr=subprocess.DEVNULL)
    subprocess.run(['sudo', 'killall', '-9', 'iperf'], stderr=subprocess.DEVNULL)
    time.sleep(2)

def main():
    parser = argparse.ArgumentParser(description="InFlow Benchmark Script")
    parser.add_argument('--size', type=int, help="Run a specific packet size (e.g., 64, 128, 1024)")
    args = parser.parse_args()

    setLogLevel('error')

    if args.size:
        sizes = [args.size]
        print(f"*** Running ISOLATED test for {args.size} Bytes ***")
    else:
        sizes = [64, 128, 256, 512, 1024]

    cleanup_mininet()

    p4info_path = 'inflow.p4info.txtpb'
    json_path = 'inflow.json'
    bmv2_exe = 'simple_switch_grpc'

    if not os.path.exists(json_path):
        print("Error: Compile inflow.p4 first!")
        sys.exit(1)

    print("Starting Mininet Topology...")
    net = Mininet(topo=None, host=P4Host, switch=P4Switch, controller=None)
    h1 = net.addHost('h1', ip="10.0.1.1/24", mac="00:00:00:00:01:01")
    h2 = net.addHost('h2', ip="10.0.3.2/24", mac="00:00:00:00:03:02")

    s1 = net.addSwitch('s1', sw_path=bmv2_exe, json_path=json_path, thrift_port=9090, grpc_port=9551, dpid="0")
    s2 = net.addSwitch('s2', sw_path=bmv2_exe, json_path=json_path, thrift_port=9091, grpc_port=9552, dpid="1")
    s3 = net.addSwitch('s3', sw_path=bmv2_exe, json_path=json_path, thrift_port=9092, grpc_port=9553, dpid="2")

    net.addLink(h1, s1)
    net.addLink(s1, s2)
    net.addLink(s2, s3)
    net.addLink(s3, h2)

    net.start()
    h1.setARP("10.0.3.2", "00:00:00:00:03:02")
    h2.setARP("10.0.1.1", "00:00:00:00:01:01")
    h1.setDefaultRoute("dev h1-eth0")
    h2.setDefaultRoute("dev h2-eth0")
    time.sleep(3)

    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_path)
    s1_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s1', address='127.0.0.1:9551', device_id=0)
    s2_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s2', address='127.0.0.1:9552', device_id=1)
    s3_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s3', address='127.0.0.1:9553', device_id=2)

    for sw in [s1_conn, s2_conn, s3_conn]:
        sw.MasterArbitrationUpdate()
        sw.SetForwardingPipelineConfig(p4info=p4info_helper.p4info, bmv2_json_file_path=json_path)

    install_static_rules(p4info_helper, s1_conn, s2_conn, s3_conn)
    time.sleep(2)

    if len(sizes) > 1:
        run_tests(net, 'Warmup (Dry Run)', sizes)

    baseline_results = run_tests(net, 'Baseline', sizes)

    print("\n--- Applying InFlow Security Policies ---")
    apply_policy(p4info_helper, s1_conn, s2_conn, s3_conn, conf=1, integ=1, secret_key="BenchmarkKey")
    enable_firewall(p4info_helper, s2_conn)
    time.sleep(2)

    inflow_results = run_tests(net, 'InFlow', sizes)

    ShutdownAllSwitchConnections()
    net.stop()

    plot_and_save(baseline_results, inflow_results, sizes)
    print("\n✅ Benchmarking Complete!")

if __name__ == '__main__':
    if os.geteuid() != 0:
        print("Please run as root (sudo python3 benchmark.py)")
        sys.exit(1)
    main()