import sys
from collections import defaultdict, deque, Counter
from scapy.all import rdpcap, IP, TCP

FAST_WINDOW, FAST_LIMIT = 1, 20     # seconds, unique ports
SLOW_WINDOW, SLOW_LIMIT = 300, 15   # seconds, unique ports

def events(path):
    ev = defaultdict(list)
    for pkt in rdpcap(path):
        if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
            ev[pkt[IP].src].append((float(pkt.time), pkt[TCP].dport))
    return ev

def peak_ports(items, window):
    items = sorted(items)
    q = deque()
    counts = Counter()
    peak = 0
    for t, port in items:
        q.append((t, port))
        counts[port] += 1
        while t - q[0][0] > window:
            _, old = q.popleft()
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
        peak = max(peak, len(counts))
    return peak

def check(path):
    print(f"File: {path}")
    for src, items in events(path).items():
        fast = peak_ports(items, FAST_WINDOW)
        slow = peak_ports(items, SLOW_WINDOW)
        labels = []
        if fast > FAST_LIMIT:
            labels.append("FAST SCAN")
        if slow > SLOW_LIMIT:
            labels.append("SLOW SCAN")
        verdict = " + ".join(labels) or "normal"
        print(f"  src={src} peak_ports_1s={fast} peak_ports_300s={slow} -> {verdict}")

if __name__ == "__main__":
    for path in sys.argv[1:]:
        check(path)
