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

def parse_ping_robust(output):
    """Parses individual pings, drops outliers, and calculates Mean + StdDev."""
    # Find all individual time=X.XX ms values
    times = re.findall(r'time=([\d\.]+)\s+ms', output)
    if not times:
        return {'avg': 0.0, 'mdev': 0.0}
    
    # Convert to floats and sort them
    float_times = sorted([float(t) for t in times])
    
    # If we have enough packets, drop the highest 2 and lowest 2 (Outlier removal)
    if len(float_times) >= 10:
        clean_times = float_times[2:-2]
    else:
        clean_times = float_times
        
    avg = statistics.mean(clean_times)
    # Stdev requires at least 2 data points
    mdev = statistics.stdev(clean_times) if len(clean_times) > 1 else 0.0
    
    return {'avg': round(avg, 3), 'mdev': round(mdev, 3)}

def parse_iperf(output):
    """Parses iperf output to get bandwidth in Mbits/sec."""
    matches = re.findall(r'(\d+\.?\d*)\s+Mbits/sec', output)
    if matches:
        return float(matches[-1]) 
    return None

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

        # 1. Latency Test (Ping) - We send 15 pings to have enough data to drop outliers
        ping_out = h1.cmd(f'ping -c 15 -s {size} {h2.IP()}')
        ping_stats = parse_ping_robust(ping_out)
        
        # 2. Throughput Test (UDP - Capped at 5M)
        h2.cmd('iperf -s -u &')
        time.sleep(1) 
        
        iperf_out = h1.cmd(f'iperf -c {h2.IP()} -u -b 5M -l {size} -t 5')
        throughput = parse_iperf(iperf_out)
        
        if throughput is None:
            throughput = 0.0 
            
        # 3. Aggressive cleanup & COOLDOWN
        h2.cmd('killall -9 iperf')
        
        results[size] = {
            'latency': ping_stats['avg'], 
            'mdev': ping_stats['mdev'], 
            'throughput': throughput
        }
        print(f"  Result -> Latency: {ping_stats['avg']} ms (±{ping_stats['mdev']}) | Throughput: {throughput} Mbps")
        
        # PROFESSOR'S SUGGESTION: Let the system sleep between sizes
        print("  [Cooling down CPU for 5 seconds...]")
        time.sleep(5)
        
    return results

def plot_and_save(baseline, inflow, sizes):
    print("\n--- Generating Graphs and CSV ---")
    
    if not os.path.exists(benchmark_dir):
        os.makedirs(benchmark_dir)
    
    # 1. Save CSV (Now includes StdDev)
    with open(os.path.join(benchmark_dir, 'benchmark_results.csv'), 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['Phase', 'Size (Bytes)', 'Latency Avg (ms)', 'Latency StdDev (ms)', 'Throughput (Mbps)'])
        for s in sizes:
            writer.writerow(['Baseline', s, baseline[s]['latency'], baseline[s]['mdev'], baseline[s]['throughput']])
            writer.writerow(['InFlow', s, inflow[s]['latency'], inflow[s]['mdev'], inflow[s]['throughput']])
    print("Saved 'benchmark_results.csv'")

    # 2. Plot Latency
    plt.figure(figsize=(8, 5))
    bl_lat = [baseline[s]['latency'] for s in sizes]
    if_lat = [inflow[s]['latency'] for s in sizes]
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
    bl_tp = [baseline[s]['throughput'] for s in sizes]
    if_tp = [inflow[s]['throughput'] for s in sizes]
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
    # Set up argparse for selective testing
    parser = argparse.ArgumentParser(description="InFlow Benchmark Script")
    parser.add_argument('--size', type=int, help="Run a specific packet size (e.g., 64, 128, 1024)")
    args = parser.parse_args()
    
    setLogLevel('error') 
    
    # Apply arguments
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
    time.sleep(3) # Wait before system fully starts

    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_path)
    s1_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s1', address='127.0.0.1:9551', device_id=0)
    s2_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s2', address='127.0.0.1:9552', device_id=1)
    s3_conn = p4runtime_lib.bmv2.Bmv2SwitchConnection('s3', address='127.0.0.1:9553', device_id=2)

    for sw in [s1_conn, s2_conn, s3_conn]:
        sw.MasterArbitrationUpdate()
        sw.SetForwardingPipelineConfig(p4info=p4info_helper.p4info, bmv2_json_file_path=json_path)

    install_static_rules(p4info_helper, s1_conn, s2_conn, s3_conn)
    time.sleep(2)

    # WARMUP (Dry Run) - Stretches OS buffers
    if len(sizes) > 1:
        run_tests(net, 'Warmup (Dry Run)', sizes)

    # 4. Run Baseline
    baseline_results = run_tests(net, 'Baseline', sizes)

    # 5. Enable InFlow
    print("\n--- Applying InFlow Security Policies ---")
    apply_policy(p4info_helper, s1_conn, s2_conn, s3_conn, conf=1, integ=1, secret_key="BenchmarkKey")
    enable_firewall(p4info_helper, s2_conn)
    time.sleep(2)

    # 6. Run InFlow Tests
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