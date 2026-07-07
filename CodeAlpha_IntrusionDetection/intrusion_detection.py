from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
from datetime import datetime

packet_count = defaultdict(int)

SUSPICIOUS_PORTS = [21, 22, 23, 3389, 445]


def log_alert(message):
    time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"[ALERT] {message}")

    with open("alerts.log", "a") as f:
        f.write(f"{time} - {message}\n")


def detect(packet):

    if IP not in packet:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    packet_count[src] += 1

    # Too many packets from one IP
    if packet_count[src] == 50:
        log_alert(f"Possible flood or scan from {src}")

    # ICMP Detection
    if ICMP in packet:
        log_alert(f"ICMP Packet: {src} -> {dst}")

    # TCP Detection
    if TCP in packet:

        sport = packet[TCP].sport
        dport = packet[TCP].dport

        # SYN Packet
        if packet[TCP].flags == "S":
            log_alert(f"TCP SYN Packet from {src} to Port {dport}")

        # Sensitive Ports
        if dport in SUSPICIOUS_PORTS:
            log_alert(f"Sensitive Port Access: {src} -> Port {dport}")

    # UDP Detection
    if UDP in packet:
        log_alert(f"UDP Packet: {src} -> {dst}")


print("=== Python Intrusion Detection System ===")
print("Monitoring network traffic...\n")

sniff(prn=detect, store=False)