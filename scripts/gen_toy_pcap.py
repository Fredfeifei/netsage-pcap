# scripts/gen_toy_pcap.py
from __future__ import annotations
import argparse
from scapy.all import Ether, IP, TCP, UDP, wrpcap

if __name__ == "__main__":

    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); args = ap.parse_args()
    pkts=[]

    for i in range(30):  # 正常 UDP
        pkts.append(Ether()/IP(src="10.0.0.1",dst="10.0.0.2")/UDP(sport=5000+i,dport=53)/("X"*60))
    for i in range(200): # 可疑 TCP SYN burst 到 23 端口
        pkts.append(Ether()/IP(src="10.0.0.3",dst="10.0.0.4")/TCP(sport=40000+i,dport=23,flags="S")/("A"*40))
    wrpcap(args.out, pkts)
    print(f"Wrote {args.out} packets={len(pkts)}")
