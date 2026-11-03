# CUPS Printer Discovery Exploitation and Detection

This project investigates insecure CUPS printer discovery in an isolated Vulhub lab.

## Environment

- Attacker: Kali Linux
- Victim: Vulhub cups-browsed vulnerable container
- Virtual printer: OpenPrinting ippeveprinter
- Network: isolated Docker bridge
- Vulnerable service: cups-browsed 2.0.1
- CUPS version: 2.4.7

## Files

- `src/cups_attack.py` - Scapy-based printer-discovery advertiser
- `src/cups_detector.py` - Scapy-based detection tool
- `pcap_files/` - normal, attack, variation, and mitigation captures
- `evidence/` - screenshots and configuration evidence
- `logs/` - detector and service logs
- `requirements.txt` - Python dependency list

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
