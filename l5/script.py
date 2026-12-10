"""ЛР5, додаткове 2а: знайти швидке TCP-сканування і HTTP flood.

Запуск із кореня проєкту: python -B script.py
Інший дамп: python -B script.py path/to/capture.pcap
Результат JSON друкується у stdout.
Це дві прості евристики для цього завдання, не універсальна IDS.
"""

import argparse
import csv
import io
import json
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


MIN_SCAN_PORTS = 100
MAX_SCAN_SECONDS = 10
MIN_HTTP_PER_SECOND = 20
MIN_SOURCE_HTTP_PER_SECOND = 10


def read_packets(pcap, display_filter, fields):
    """Повернути тільки потрібні поля tshark, без проміжного TSV-файлу."""
    command = [
        "tshark", "-n", "-r", str(pcap), "-Y", display_filter,
        "-T", "fields", "-E", "header=y", "-E", "occurrence=f",
    ]
    for field in fields:
        command.extend(["-e", field])

    output = subprocess.check_output(command, text=True)
    return list(csv.DictReader(io.StringIO(output), delimiter="\t"))


def utc(packet):
    timestamp = float(packet["frame.time_epoch"])
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(
        timespec="microseconds"
    )


def find_scans(pcap):
    """Багато різних портів однієї цілі за короткий час."""
    syn_packets = read_packets(
        pcap,
        "tcp.flags.syn==1 && tcp.flags.ack==0 && ip",
        ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport"],
    )
    connections = defaultdict(list)
    for packet in syn_packets:
        pair = (packet["ip.src"], packet["ip.dst"])
        connections[pair].append(packet)

    scans = []
    for (source, target), packets in connections.items():
        ports = {int(packet["tcp.dstport"]) for packet in packets}
        duration = (
            float(packets[-1]["frame.time_epoch"])
            - float(packets[0]["frame.time_epoch"])
        )
        if len(ports) < MIN_SCAN_PORTS or duration > MAX_SCAN_SECONDS:
            continue

        # Для межі всієї події потрібна також остання відповідь сервера.
        exchange = read_packets(
            pcap,
            f"tcp && ip.addr=={source} && ip.addr=={target}",
            ["frame.time_epoch", "ip.src", "tcp.srcport", "tcp.flags"],
        )
        open_ports = set()
        closed_ports = set()
        for packet in exchange:
            if packet["ip.src"] != target:
                continue
            flags = int(packet["tcp.flags"], 16)
            port = int(packet["tcp.srcport"])
            if port not in ports:
                continue
            if (flags & 0x12) == 0x12:  # SYN + ACK від цілі
                open_ports.add(port)
            if flags & 0x04:  # RST від цілі
                closed_ports.add(port)

        scans.append({
            "source": source,
            "target": target,
            "first_syn_utc": utc(packets[0]),
            "last_syn_utc": utc(packets[-1]),
            "last_packet_utc": utc(exchange[-1]),
            "syn_count": len(packets),
            "ports_checked": len(ports),
            "open_ports": sorted(open_ports),
            "closed_ports_count": len(closed_ports),
        })
    return scans


def find_http_floods(pcap):
    """Сплеск HTTP до однієї цілі; джерела визначаються за темпом GET/POST."""
    requests = read_packets(
        pcap,
        "http.request && ip",
        ["frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst"],
    )
    targets = defaultdict(list)
    for packet in requests:
        targets[packet["ip.dst"]].append(packet)

    floods = []
    for target, packets in targets.items():
        # Та сама сітка секунд, що в tshark -q -z io,stat,1:
        # [0, 1), [1, 2), ... відносно першого пакета всього дампу.
        seconds = defaultdict(Counter)
        for packet in packets:
            second = int(float(packet["frame.time_relative"]))
            seconds[second][packet["ip.src"]] += 1

        sources = set()
        for counts in seconds.values():
            if sum(counts.values()) < MIN_HTTP_PER_SECOND:
                continue
            for source, count in counts.items():
                if count >= MIN_SOURCE_HTTP_PER_SECOND:
                    sources.add(source)
        if not sources:
            continue

        attack = [p for p in packets if p["ip.src"] in sources]
        duration = (
            float(attack[-1]["frame.time_epoch"])
            - float(attack[0]["frame.time_epoch"])
        )
        rates = Counter(
            int(float(packet["frame.time_relative"])) for packet in attack
        )
        floods.append({
            "type": "HTTP flood",
            "target": target,
            "first_request_utc": utc(attack[0]),
            "last_request_utc": utc(attack[-1]),
            "sources": dict(Counter(p["ip.src"] for p in attack)),
            "request_count": len(attack),
            "duration_seconds": round(duration, 6),
            "average_requests_per_second": round(len(attack) / duration, 2),
            "peak_requests_per_second": max(rates.values()),
        })
    return floods


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "pcap", nargs="?", type=Path,
    )
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error(f"Дамп не знайдено: {args.pcap}")

    result = {
        "scan": find_scans(args.pcap),
        "dos": find_http_floods(args.pcap),
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
