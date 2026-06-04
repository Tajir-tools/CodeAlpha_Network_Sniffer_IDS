#!/usr/bin/env python3
import os
import sys
import time
import json
import csv
import collections
from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, Raw

# ==========================================
# 📊 DATA STRUCTURES FOR STATS & LIVE TRACKING
# ==========================================
packet_counts = collections.Counter()
protocol_distribution = collections.Counter()
ip_bandwidth = collections.Counter()  # Top Talkers
connection_sessions = {}               # Connection Tracking
alert_logs = []                        # Security Alerts

# Baseline tracking for Anomaly Detection (Simple Machine Learning Baseline)
ip_rate_tracker = {}                   # {ip: [timestamps]}
PORT_SCAN_THRESHOLD = 20               # 20 distinct ports in 5 seconds = Port Scan
DOS_THRESHOLD = 100                    # 100 packets from same IP in 2 seconds = DoS

START_TIME = time.time()

# ==========================================
# 🎯 SMART FILTERING CONFIGURATION
# ==========================================
# In ko badal kar aap traffic filter kar sakte hain
FILTER_IP = None         # e.g., "192.168.1.10" (None matlab sab monitor karo)
FILTER_PROTO = None      # e.g., "DNS", "HTTP", "HTTPS" (None matlab ALL)

# ==========================================
# 🚨 THREAT DETECTION & PROTOCOL PARSING ENGINE
# ==========================================
def analyze_packet(packet):
    global alert_logs
    current_time = time.time()

    if not IP in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    proto = packet[IP].proto
    packet_size = len(packet)

    # 1. Smart Filtering Apply karein
    if FILTER_IP and (src_ip != FILTER_IP and dst_ip != FILTER_IP):
        return

    # 2. Basic Stats & Bandwidth Tracking (Top Talkers)
    packet_counts["Total"] += 1
    ip_bandwidth[src_ip] += packet_size

    # 3. Protocol Identification & Port Mapping
    proto_name = "IP"
    sport, dport = None, None

    if TCP in packet:
        proto_name = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        # Common Session Apps Identification
        if dport == 80 or sport == 80: proto_name = "HTTP"
        elif dport == 443 or sport == 443: proto_name = "HTTPS"
        elif dport == 21 or sport == 21: proto_name = "FTP"
        elif dport == 25 or sport == 25: proto_name = "SMTP"
        
        # Connection Tracking / Session Summary
        session_key = f"{src_ip}:{sport} -> {dst_ip}:{dport}"
        if session_key not in connection_sessions:
            connection_sessions[session_key] = {"packets": 1, "bytes": packet_size, "start": current_time}
        else:
            connection_sessions[session_key]["packets"] += 1
            connection_sessions[session_key]["bytes"] += packet_size

    elif UDP in packet:
        proto_name = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport
        if dport == 53 or sport == 53: proto_name = "DNS"
        elif dport in [67, 68] or sport in [67, 68]: proto_name = "DHCP"
        
    elif ICMP in packet:
        proto_name = "ICMP"

    # Protocol distribution graph data
    protocol_distribution[proto_name] += 1

    if FILTER_PROTO and proto_name != FILTER_PROTO:
        return

    # 4. 🤖 MACHINE LEARNING & ANOMALY/THREAT DETECTION
    # Initialize rate tracker for the source IP
    if src_ip not in ip_rate_tracker:
        ip_rate_tracker[src_ip] = {"timestamps": [], "ports_seen": set()}
    
    # Safely clean old timestamps (older than 5 seconds)
    ip_rate_tracker[src_ip]["timestamps"] = [t for t in ip_rate_tracker[src_ip]["timestamps"] if current_time - t < 5]
    ip_rate_tracker[src_ip]["timestamps"].append(current_time)
    
    if dport:
        ip_rate_tracker[src_ip]["ports_seen"].add(dport)

    # A. Anomaly Detection: DoS / Flood Attack Pattern
    if len(ip_rate_tracker[src_ip]["timestamps"]) > DOS_THRESHOLD:
        msg = f"[!] THREAT ALERT: Potential DoS/Flood Attack detected from {src_ip}!"
        if msg not in alert_logs[-3:]:  # Duplicate alerts rokne ke liye
            alert_logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            log_incident_to_file(src_ip, "DoS Attempt", msg)

    # B. Threat Detection: Port Scanning
    if len(ip_rate_tracker[src_ip]["ports_seen"]) > PORT_SCAN_THRESHOLD:
        msg = f"[!] THREAT ALERT: Port Scanning Behavior Identified from {src_ip}!"
        if msg not in alert_logs[-3:]:
            alert_logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            log_incident_to_file(src_ip, "Port Scan", msg)
            # Reset port tracking after alert
            ip_rate_tracker[src_ip]["ports_seen"].clear()

    # C. Credential Harvesting (Deep Inspection)
    if Raw in packet:
        payload = packet[Raw].load
        try:
            decoded_text = payload.decode('utf-8', errors='ignore').lower()
            keywords = ["user", "pass", "login", "pwd", "username", "password"]
            if any(kw in decoded_text for kw in keywords):
                msg = f"[!] CREDENTIAL LEAK: Plaintext Creds found in {proto_name} traffic ({src_ip} -> {dst_ip})"
                alert_logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
                log_incident_to_file(src_ip, "Credential Leak", f"{msg} | Data: {decoded_text.strip()[:100]}")
        except:
            pass

    # 5. Live UI Dashboard Generator (Every 10 Packets for Smoothness)
    if packet_counts["Total"] % 10 == 0:
        render_live_dashboard()

# ==========================================
# 💾 LOGGING, REPORTING & EVIDENCE COLLECTION
# ==========================================
def log_incident_to_file(ip, incident_type, details):
    # JSON Export for SIEM/Incident Response
    log_entry = {
        "timestamp": time.strftime('%Y-%m-%d %H:%M:%S'),
        "source_ip": ip,
        "type": incident_type,
        "details": details
    }
    with open("security_incidents.json", "a") as jf:
        jf.write(json.dumps(log_entry) + "\n")
        
    # CSV Log Export
    file_exists = os.path.isfile("security_incidents.csv")
    with open("security_incidents.csv", "a", newline="") as cf:
        writer = csv.writer(cf)
        if not file_exists:
            writer.writerow(["Timestamp", "Source IP", "Type", "Details"])
        writer.writerow([log_entry["timestamp"], log_entry["source_ip"], log_entry["type"], log_entry["details"]])

# ==========================================
# 📊 LIVE TERMINAL DASHBOARD VIEW
# ==========================================
def render_live_dashboard():
    os.system('clear')
    runtime = round(time.time() - START_TIME, 2)
    print("="*70)
    print(f" 🛡️  CODEALPHA ADVANCED CYBER SNIFFER & INTRA-DETRUSION IDS  ")
    print(f" [ Runtime: {runtime}s | Total Packets Processed: {packet_counts['Total']} ]")
    print("="*70)

    # 1. Protocol Statistics Graphs (Visual Text Representation)
    print("\n📊 PROTOCOL DISTRIBUTION & TRAFFIC STATISTICS:")
    for proto, count in protocol_distribution.items():
        bar = "█" * min(count, 30)
        print(f"  {proto:<8} [{count:<4}] {bar}")

    # 2. Top Talkers & Bandwidth Usage Monitor
    print("\n🏢 TOP TALKERS (Bandwidth Usage Monitoring):")
    top_talkers = ip_bandwidth.most_common(3)
    for ip, bytes_shared in top_talkers:
        kb = round(bytes_shared / 1024, 2)
        print(f"  Host IP: {ip:<15} | Volume: {kb} KB")

    # 3. Active Session Summaries / Connection Tracking
    print("\n🔄 LIVE SESSION TRACKING (Active Connections):")
    active_sessions = list(connection_sessions.items())[-3:] # Last 3 active sessions
    if active_sessions:
        for session, info in active_sessions:
            print(f"  Session: {session} ({info['packets']} pkts, {info['bytes']} bytes)")
    else:
        print("  No active stateful sessions tracked yet.")

    # 4. Threat Logs & Notifications Center
    print("\n🚨 THREATS & SECURITY ALERTS CENTER:")
    if alert_logs:
        for log in alert_logs[-4:]: # Show last 4 alerts
            print(f"  {log}")
    else:
        print("  ✅ Network Status: Clean. No Anomalies Detected.")
    print("="*70)
    print(" [*] Automated Logging Active (Saved to: security_incidents.json / .csv)")
    print(" [*] Press Ctrl+C to terminate and generate final forensic report...")

# ==========================================
# 🏁 FINAL REPORT & TERMINATION
# ==========================================
def generate_final_report():
    os.system('clear')
    print("="*70)
    print("       🏁 FINAL NET-FORENSIC INVESTIGATION REPORT       ")
    print("="*70)
    print(f" Total Monitored Time : {round(time.time() - START_TIME, 2)} seconds")
    print(f" Total Capture Volume : {packet_counts['Total']} packets")
    print("\n Protocol Breakdown Summary:")
    for proto, count in protocol_distribution.items():
        print(f"  - {proto}: {count}")
    print("\n Final Evidence Saved Successfully:")
    print("  📁 security_incidents.json (SIEM / JSON Format)")
    print("  📁 security_incidents.csv  (Spreadsheet / Executive Report)")
    print("="*70)

def main():
    try:
        # Check permissions
        if os.geteuid() != 0:
            print("[-] Error: System Sniffing requires root privileges. Run with 'sudo'.")
            sys.exit(1)
            
        render_live_dashboard()
        # Sniff continuously, store=0 means live discarding memory
        sniff(prn=analyze_packet, store=0)
    except KeyboardInterrupt:
        generate_final_report()

if __name__ == "__main__":
    main()
