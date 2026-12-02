import sys
import joblib
import pandas as pd
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP

WINDOW = 60
MIN_SYNS = 3
bundle = joblib.load("model_v2.joblib")
model, features = bundle["model"], bundle["features"]

def windows(path):
    w = defaultdict(lambda: {"syns": 0, "ports": set(), "synacks": 0, "rsts": 0})
    for pkt in rdpcap(path):
        if IP in pkt and TCP in pkt:
            t = int(float(pkt.time)) // WINDOW
            if pkt[TCP].flags == "S":
                d = w[(pkt[IP].src, t)]
                d["syns"] += 1
                d["ports"].add(pkt[TCP].dport)
            elif pkt[TCP].flags == "SA":
                w[(pkt[IP].dst, t)]["synacks"] += 1
            elif pkt[TCP].flags == "R":
                w[(pkt[IP].src, t)]["rsts"] += 1
    return w

for path in sys.argv[1:]:
    print(f"File: {path}")
    alerts = 0
    for (src, win), d in windows(path).items():
        syns = d["syns"]
        if syns < MIN_SYNS:
            continue
        ports = len(d["ports"])
        row = {"syns": syns, "unique_ports": ports,
               "port_ratio": round(ports / syns, 3),
               "answered": round(min(1.0, d["synacks"] / syns), 3),
               "rst_ratio": round(min(1.0, d["rsts"] / syns), 3)}
        pred = int(model.predict(pd.DataFrame([row])[features])[0])
        alerts += pred
        print(f"  {src} win={win} {row} -> {'SCAN' if pred else 'normal'}")
    print("  Verdict:", "SCAN DETECTED" if alerts else "normal")
