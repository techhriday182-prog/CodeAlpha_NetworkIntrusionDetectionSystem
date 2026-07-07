# CodeAlpha - Network Interusion Detection System (IDS)

## Overview
This project is a simple Network Intrusion Detection System (IDS) developed using python and scapy as part of the CodeAlpha Cyber Security Internship
The IDS captures live network traffic, analyzes packets in real time, an dgenerates alerts when suspicious network activity is detected

---

## Features

- Captures live network packets
- Detects ICMP (Ping) packets
- Detects TCP SYN packets
- Detects UDP packets
- Monitors access to sensitive ports
- detects high packet count from a single IP (possible scan/flood)
- Logs alerts to a file (`alerts.log`)

---

## Technologies Used

- Python 3
- Scapy

---

## Requirements

Install the required package: 

```bash
pip install -r requirements.txt
```

---
## How to Run

Run th Program with administrator/root privileges

### Windows

```bash
python intrusion_detection.python
```

---

### Linux

```bash
sudo python3 intrusion_detection.py
```

## Detection Rules

The IDS monitors network traffic and generates alerts for:
- ICMP (Ping) packets
- TCP SYN packets
- UPD packets
- Access to sensitive ports (21, 22, 23, 445, 3389)
- Excessive packets from a single source IP

---

## Example Output

```
=== Python Intrusion Detection System===
Monitoring Network Traffic

[ALERT] ICMP Packet: 192.168.1.10 -> 8.8.8.8
[ALERT] TCP SYN Packet from 192.168.1.10 to Port 443
[ALERT] Sensitive Port Access: 192.168.1.10 -> Port 22
```

---

## Project Structure

```
CodeAlpha_IntrusionDetection/
│── intrusion_detection.py
│── README.md
└── requirements.txt
```

---

## Future Improvements

- Detect port scanning using time-based thresholds
- Detect brute-force login attempts
- Email or desktop notifications for alerts
- Web dashboard for monitoring alerts
- Export logs in JSON format

---

## Author

**Hridyansh Pandey**

CodeAlpha Cyber Security Internship