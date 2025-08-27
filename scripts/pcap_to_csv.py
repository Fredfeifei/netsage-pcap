from __future__ import annotations
import argparse, pandas as pd
import os, sys

# ★ 把 src 目录加入模块搜索路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

# ★ 正确的导入方式（src 布局）
from anomdet.pcap import flows_from_pcap

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--out",  required=True)
    args = ap.parse_args()
    rows = flows_from_pcap(args.pcap)
    df = pd.DataFrame(rows)
    df.to_csv(args.out, index=False)
    print(f"Wrote {args.out} with {len(df)} flows")
