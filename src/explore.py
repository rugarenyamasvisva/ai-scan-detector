import sys
from scapy.all import rdpcap, TCP

def summarize(path):
    packets = rdpcap(path)
    syn_count = 0
    syn_ports = set()
    for pkt in packets:
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags == "S":
                syn_count += 1
                syn_ports.add(pkt[TCP].dport)
    print(f"File: {path}")
    print(f"Total packets: {len(packets)}")
    print(f"SYN-only packets: {syn_count}")
    print(f"Unique destination ports in SYN packets: {len(syn_ports)}")

for path in sys.argv[1:]:
    summarize(path)
