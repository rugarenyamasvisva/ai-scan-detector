import os
import sys
import time
import threading
import joblib
import pandas as pd
from collections import defaultdict, deque
from scapy.all import AsyncSniffer, IP, TCP

bundle = joblib.load("model_v2.joblib")
model, FEATURES = bundle["model"], bundle["features"]

MIN_SYNS = 3
SCALES = [(60, 10, "fast"), (300, 10, "slow")]  # window seconds, min unique ports, label
GRACE = 2.0      # seconds to wait for replies before judging a SYN
COOLDOWN = 30    # seconds between repeat alerts per host and label
KEEP = 300       # seconds of history to keep

lock = threading.Lock()
events = defaultdict(lambda: {"S": deque(), "SA": deque(), "R": deque()})
last_alert = {}
last_seen = {}
seen_pkts = {}
DEBUG = os.environ.get('DEBUG') == '1'


def handle(pkt):
    if IP not in pkt or TCP not in pkt:
        return
    flags = pkt[TCP].flags
    t = float(pkt.time)
    with lock:
        pk = (str(flags), pkt[IP].src, pkt[TCP].sport, pkt[IP].dst,
              pkt[TCP].dport, pkt[TCP].seq, pkt[TCP].ack)
        if t - seen_pkts.get(pk, -1) < 0.5:
            return
        seen_pkts[pk] = t
        if len(seen_pkts) > 20000:
            for k in [k for k, v in seen_pkts.items() if v < t - 5]:
                del seen_pkts[k]
        if flags == "S":
            events[pkt[IP].src]["S"].append((t, pkt[TCP].dport))
        elif flags == "SA":
            events[pkt[IP].dst]["SA"].append((t, 0))
        elif flags == "R":
            events[pkt[IP].src]["R"].append((t, 0))


def check(now):
    with lock:
        for host, ev in list(events.items()):
            for dq in ev.values():
                while dq and now - dq[0][0] > KEEP:
                    dq.popleft()
            for size, min_ports, label in SCALES:
                lo, hi = now - size, now - GRACE
                ports_seen = [p for t, p in ev["S"] if lo <= t <= hi]
                syns = len(ports_seen)
                ports = len(set(ports_seen))
                if syns < MIN_SYNS or ports < min_ports:
                    continue
                acks = sum(1 for t, _ in ev["SA"] if lo <= t <= now)
                rsts = sum(1 for t, _ in ev["R"] if lo <= t <= now)
                row = {
                    "syns": syns,
                    "unique_ports": ports,
                    "port_ratio": ports / syns,
                    "answered": min(1.0, acks / syns),
                    "rst_ratio": min(1.0, rsts / syns),
                }
                X = pd.DataFrame([row])[FEATURES]
                pred = int(model.predict(X)[0])
                key = tuple(row.values())
                if DEBUG and last_seen.get((host, label)) != key:
                    last_seen[(host, label)] = key
                    print(f"  [debug] {label} {row} -> {'SCAN' if pred else 'normal'}", flush=True)
                if pred == 1:
                    if now - last_alert.get((host, label), 0) >= COOLDOWN:
                        last_alert[(host, label)] = now
                        print(f"[{time.strftime('%H:%M:%S')}] ALERT {label} scan from {host}: "
                              f"{syns} SYNs, {ports} ports, answered {row['answered']:.2f}, "
                              f"rst {row['rst_ratio']:.2f}", flush=True)


if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv) > 1 else "lo"
    print(f"Watching {iface}. Press Ctrl+C to stop.", flush=True)
    sniffer = AsyncSniffer(iface=iface, filter="tcp", prn=handle, store=False)
    sniffer.start()
    try:
        while True:
            time.sleep(1)
            check(time.time())
    except KeyboardInterrupt:
        sniffer.stop()
