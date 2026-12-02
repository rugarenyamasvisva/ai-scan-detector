import sys
from features import extract

THRESHOLD = 20  # unique ports per window that counts as a scan

def detect(path):
    windows = extract(path)
    alerts = [(k, d) for k, d in windows.items() if len(d["ports"]) > THRESHOLD]
    print(f"File: {path}")
    print(f"Windows checked: {len(windows)}")
    print(f"Alerts: {len(alerts)}")
    for (src, w), d in alerts:
        print(f"  ALERT src={src} window={w} syns={d['syns']} unique_ports={len(d['ports'])}")
    print("Verdict:", "SCAN DETECTED" if alerts else "normal")

if __name__ == "__main__":
    for path in sys.argv[1:]:
        detect(path)
