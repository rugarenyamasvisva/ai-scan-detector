import sys
import time
import joblib
import pandas as pd
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP

model = joblib.load("model.joblib")
MIN_SYNS = 3
SCALES = [(60, 10, "fast"), (300, 10, "slow")]  # window seconds, min unique ports, label
COOLDOWN = 30  # seconds between repeat alerts per source and label

history = defaultdict(deque)
last_alert = {}

def counts(items, now, size):
    recent = [port for t, port in items if now - t <= size]
    return len(recent), len(set(recent))

def handle(pkt):
    if not (IP in pkt and TCP in pkt and pkt[TCP].flags == "S"):
        return
    src, now = pkt[IP].src, float(pkt.time)
    items = history[src]
    items.append((now, pkt[TCP].dport))
    while items and now - items[0][0] > 300:
        items.popleft()
    for size, min_ports, label in SCALES:
        syns, ports = counts(items, now, size)
        if syns < MIN_SYNS or ports < min_ports:
            continue
        ratio = ports / syns
        if model.predict(pd.DataFrame({"port_ratio": [ratio]}))[0] == 1 or ratio >= 0.45:
            if now - last_alert.get((src, label), 0) >= COOLDOWN:
                last_alert[(src, label)] = now
                print(f"[{time.strftime('%H:%M:%S')}] ALERT {label} scan from {src}: "
                      f"{syns} SYNs, {ports} ports, ratio {ratio:.2f}", flush=True)

if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv) > 1 else "lo"
    print(f"Watching {iface}. Press Ctrl+C to stop.", flush=True)
    sniff(iface=iface, filter="tcp", prn=handle, store=False)
