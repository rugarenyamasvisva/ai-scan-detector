import sys
import joblib
import pandas as pd
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP

model = joblib.load("model.joblib")
MIN_SYNS = 3
SCALES = [(60, 10, "fast"), (300, 10, "slow")]  # window seconds, min unique ports, label

def windows(items, size):
    w = defaultdict(lambda: [0, set()])
    for t, port in items:
        k = int(t) // size
        w[k][0] += 1
        w[k][1].add(port)
    return w

def check(path):
    events = defaultdict(list)
    for pkt in rdpcap(path):
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            events[pkt[IP].src].append((float(pkt.time), pkt[TCP].dport))
    alerts = []
    for src, items in events.items():
        for size, min_ports, label in SCALES:
            for k, (syns, ports) in windows(items, size).items():
                n = len(ports)
                if syns < MIN_SYNS or n < min_ports:
                    continue
                ratio = n / syns
                if model.predict(pd.DataFrame({"port_ratio": [ratio]}))[0] == 1:
                    alerts.append((src, label, k, syns, n, round(ratio, 2)))
    print(f"File: {path}")
    for a in alerts:
        print(f"  ALERT {a[1]} src={a[0]} window={a[2]} syns={a[3]} ports={a[4]} ratio={a[5]}")
    print("  Verdict:", "SCAN DETECTED" if alerts else "normal")

if __name__ == "__main__":
    for path in sys.argv[1:]:
        check(path)
