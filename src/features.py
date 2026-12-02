import sys
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP

WINDOW = 1  # seconds per window

def extract(path):
    windows = defaultdict(lambda: {"syns": 0, "ports": set()})
    for pkt in rdpcap(path):
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            key = (pkt[IP].src, int(float(pkt.time)) // WINDOW)
            windows[key]["syns"] += 1
            windows[key]["ports"].add(pkt[TCP].dport)
    return windows

def show(path):
    windows = extract(path)
    ranked = sorted(windows.items(), key=lambda kv: -len(kv[1]["ports"]))
    print(f"File: {path}")
    print(f"Windows containing SYNs: {len(windows)}")
    print("Top 5 windows by unique ports:")
    for (src, w), d in ranked[:5]:
        print(f"  src={src} window={w} syns={d['syns']} unique_ports={len(d['ports'])}")

if __name__ == "__main__":
    for path in sys.argv[1:]:
        show(path)
