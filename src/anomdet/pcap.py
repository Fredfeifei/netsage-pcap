from __future__ import annotations
from typing import Dict, Tuple, List
import scapy.all as scapy
from collections import defaultdict
from scapy.utils import RawPcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.all import Ether
import numpy as np

FlowKey = Tuple[str, str, int, int, str]  # src, dst, sport, dport, proto

def _proto(pkt) -> str:
    if TCP in pkt: return "tcp"
    if UDP in pkt: return "udp"
    if ICMP in pkt: return "icmp"
    return "other"

def flows_from_pcap(pcap_path: str) -> List[Dict]:
    flows = defaultdict(lambda: {
        "src":"", "dst":"", "sport":0, "dport":0, "proto":"other",
        "packets":0, "bytes":0, "first_ts":None, "last_ts":None,
        "lens":[], "iat":[], "tcp_syn":0, "tcp_fin":0, "tcp_rst":0
    })
    last_seen = {}

    for raw, meta in RawPcapReader(pcap_path):
        ts = meta.sec + meta.usec/1_000_000.0
        try:
            pkt = Ether(raw)
            if IP not in pkt: continue
            ip = pkt[IP]
        except Exception:
            continue

        src, dst = ip.src, ip.dst
        pr = _proto(pkt)
        sport = int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else 0)
        dport = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
        key: FlowKey = (src, dst, sport, dport, pr)

        s = flows[key]
        s["src"], s["dst"], s["sport"], s["dport"], s["proto"] = src, dst, sport, dport, pr
        s["packets"] += 1
        s["bytes"] += len(raw)
        if s["first_ts"] is None: s["first_ts"] = ts
        s["last_ts"] = ts if s["last_ts"] is None or ts > s["last_ts"] else s["last_ts"]
        s["lens"].append(len(raw))

        prev = last_seen.get(key)
        if prev is not None: s["iat"].append(ts - prev)
        last_seen[key] = ts

        if TCP in pkt:
            flags = int(pkt[TCP].flags)
            if flags & 0x02: s["tcp_syn"] += 1
            if flags & 0x01: s["tcp_fin"] += 1
            if flags & 0x04: s["tcp_rst"] += 1

    rows: List[Dict] = []
    for _, s in flows.items():
        dur = max((s["last_ts"] - s["first_ts"]) if s["first_ts"] else 0.0, 1e-9)
        packets, bytes_ = s["packets"], s["bytes"]
        lens = np.array(s["lens"], dtype=float) if s["lens"] else np.array([0.0])
        iat  = np.array(s["iat"],  dtype=float) if s["iat"]  else np.array([0.0])

        rows.append(dict(
            src=s["src"], dst=s["dst"], sport=s["sport"], dport=s["dport"], proto=s["proto"],
            packets=packets, bytes=bytes_, duration=dur,
            pps=packets/dur, bps=bytes_/dur,
            len_mean=float(lens.mean()), len_std=float(lens.std()), len_min=float(lens.min()), len_max=float(lens.max()),
            iat_mean=float(iat.mean()),   iat_std=float(iat.std()),
            tcp_syn=s["tcp_syn"], tcp_fin=s["tcp_fin"], tcp_rst=s["tcp_rst"],
        ))
    return rows
