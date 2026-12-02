import csv
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP

WINDOW = 60
MIN_SYNS = 3
SCANS = ["scan", "scan_t3", "scan_t2", "scan_delay", "slow", "scan_small1", "scan_small2", "scan_open_a"]
NORMALS = ["normal", "busy", "normal_steady", "normal_burst", "normal_twoports", "real_browse", "real_apt", "normal_multiport", "normal_extra1", "normal_multiport2", "normal_multiport3"]

def windows(path):
    w = defaultdict(lambda: {"syns": 0, "ports": set(), "synacks": 0, "rsts": 0})
    for pkt in rdpcap(path):
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            key = (pkt[IP].src, int(float(pkt.time)) // WINDOW)
            w[key]["syns"] += 1
            w[key]["ports"].add(pkt[TCP].dport)
        elif IP in pkt and TCP in pkt and pkt[TCP].flags == "SA":
            key = (pkt[IP].dst, int(float(pkt.time)) // WINDOW)
            w[key]["synacks"] += 1
        elif IP in pkt and TCP in pkt and pkt[TCP].flags == "R":
            key = (pkt[IP].src, int(float(pkt.time)) // WINDOW)
            w[key]["rsts"] += 1
    return w

rows = []
for name in SCANS + NORMALS:
    label = 1 if name in SCANS else 0
    kept = 0
    for (src, win), d in windows(f"data/{name}.pcap").items():
        syns = d["syns"]
        ports = len(d["ports"])
        if syns < MIN_SYNS:
            continue
        rows.append([name, src, win, syns, ports, round(ports / syns, 3), round(min(1.0, d["synacks"] / syns), 3), round(min(1.0, d["rsts"] / syns), 3), label])
        kept += 1
    print(f"{name:18} label={label} windows kept={kept}")

with open("data/dataset.csv", "w", newline="") as f:
    wr = csv.writer(f)
    wr.writerow(["file", "src", "window", "syns", "unique_ports", "port_ratio", "answered", "rst_ratio", "label"])
    wr.writerows(rows)
print(f"Total rows: {len(rows)}")
