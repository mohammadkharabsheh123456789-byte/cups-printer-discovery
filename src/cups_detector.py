#!/usr/bin/env python3

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from scapy.all import IP, TCP, UDP, rdpcap, sniff


DISCOVERY_RE = re.compile(
    r'^\s*(\d+)\s+(\d+)\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"\s*$'
)


CSV_FIELDS = [
    "alert_type",
    "message",
    "src",
    "dst",
    "protocol",
    "sport",
    "dport",
    "printer_uri",
    "location",
    "info",
    "count",
]


def packet_details(packet):
    if IP not in packet:
        return {
            "src": "",
            "dst": "",
            "protocol": "",
            "sport": None,
            "dport": None,
        }

    if UDP in packet:
        return {
            "src": packet[IP].src,
            "dst": packet[IP].dst,
            "protocol": "UDP",
            "sport": int(packet[UDP].sport),
            "dport": int(packet[UDP].dport),
        }

    if TCP in packet:
        return {
            "src": packet[IP].src,
            "dst": packet[IP].dst,
            "protocol": "TCP",
            "sport": int(packet[TCP].sport),
            "dport": int(packet[TCP].dport),
        }

    return {
        "src": packet[IP].src,
        "dst": packet[IP].dst,
        "protocol": "IP",
        "sport": None,
        "dport": None,
    }


def add_alert(alerts, packet, alert_type, message, extra=None):
    alert = packet_details(packet)
    alert["alert_type"] = alert_type
    alert["message"] = message

    if extra:
        alert.update(extra)

    alerts.append(alert)


def inspect_packet(
    packet,
    allowed_sources,
    allowed_printer_ips,
    allowed_printer_port,
    source_counts,
    alerts,
):
    if IP not in packet:
        return

    if UDP in packet and packet[UDP].dport == 631:
        source_counts[packet[IP].src] += 1

        # Read the complete UDP payload, even if Scapy guesses
        # that the payload resembles another protocol such as DNS.
        payload = bytes(packet[UDP].payload)
        decoded = payload.decode(errors="replace").strip("\x00\r\n ")

        match = DISCOVERY_RE.match(decoded)

        if not match:
            add_alert(
                alerts,
                packet,
                "malformed_discovery",
                "UDP/631 packet does not match expected discovery format",
                {"payload": decoded},
            )
            return

        printer_type, printer_state, uri, location, info = match.groups()
        parsed_uri = urlparse(uri)

        if packet[IP].src not in allowed_sources:
            add_alert(
                alerts,
                packet,
                "unauthorized_advertisement",
                "Printer advertisement came from a non-allowlisted source",
                {
                    "printer_uri": uri,
                    "location": location,
                    "info": info,
                    "printer_type": printer_type,
                    "printer_state": printer_state,
                },
            )

        if parsed_uri.hostname not in allowed_printer_ips:
            add_alert(
                alerts,
                packet,
                "unauthorized_printer_uri",
                "Printer URI points to an unapproved address",
                {"printer_uri": uri},
            )

        if parsed_uri.port and parsed_uri.port != allowed_printer_port:
            add_alert(
                alerts,
                packet,
                "unexpected_printer_port",
                "Printer URI uses an unexpected port",
                {
                    "printer_uri": uri,
                    "expected_port": allowed_printer_port,
                },
            )

    if TCP in packet and packet[TCP].dport == allowed_printer_port:
        if packet[IP].dst not in allowed_printer_ips:
            add_alert(
                alerts,
                packet,
                "suspicious_ipp_connection",
                "TCP connection targeted an unapproved IPP printer",
            )


def analyze_packets(packets, args):
    alerts = []
    source_counts = Counter()

    allowed_sources = set(args.allowed_source)
    allowed_printer_ips = set(args.allowed_printer_ip)

    for packet in packets:
        inspect_packet(
            packet=packet,
            allowed_sources=allowed_sources,
            allowed_printer_ips=allowed_printer_ips,
            allowed_printer_port=args.allowed_printer_port,
            source_counts=source_counts,
            alerts=alerts,
        )

    for source_ip, count in source_counts.items():
        if count >= args.repeat_threshold:
            alerts.append(
                {
                    "alert_type": "repeated_discovery",
                    "message": "Repeated printer-discovery messages detected",
                    "src": source_ip,
                    "count": count,
                }
            )

    return alerts


def write_results(alerts, json_path, csv_path):
    Path(json_path).parent.mkdir(parents=True, exist_ok=True)
    Path(csv_path).parent.mkdir(parents=True, exist_ok=True)

    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(alerts, handle, indent=2)

    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=CSV_FIELDS,
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(alerts)


def main():
    parser = argparse.ArgumentParser(
        description="Detect suspicious CUPS printer-discovery traffic"
    )

    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap")
    source.add_argument("--iface")

    parser.add_argument(
        "--allowed-source",
        action="append",
        default=[],
    )
    parser.add_argument(
        "--allowed-printer-ip",
        action="append",
        required=True,
    )
    parser.add_argument(
        "--allowed-printer-port",
        type=int,
        default=8631,
    )
    parser.add_argument(
        "--repeat-threshold",
        type=int,
        default=3,
    )
    parser.add_argument(
        "--json-out",
        default="logs/detector_alerts.json",
    )
    parser.add_argument(
        "--csv-out",
        default="logs/detector_alerts.csv",
    )

    args = parser.parse_args()

    if args.pcap:
        packets = rdpcap(args.pcap)
    else:
        packets = sniff(
            iface=args.iface,
            filter="udp port 631 or tcp",
            timeout=30,
        )

    alerts = analyze_packets(packets, args)
    write_results(alerts, args.json_out, args.csv_out)

    print(f"[+] Analyzed {len(packets)} packets")
    print(f"[+] Alerts: {len(alerts)}")
    print(f"[+] JSON: {args.json_out}")
    print(f"[+] CSV: {args.csv_out}")

    for alert in alerts:
        print(
            f"[ALERT] {alert.get('alert_type')}: "
            f"{alert.get('message')}"
        )


if __name__ == "__main__":
    main()
