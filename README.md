# AI Port Scan Detector

A small machine-learning detector that flags TCP port scans (such as `nmap -sS`) using a decision tree instead of a hand-tuned threshold. Built and tested in a Kali Linux VM as a hands-on project in networking, cybersecurity and applied AI.

> **Use only on systems and networks you own or are authorised to test.**

**Full write-up:** [REPORT.md](REPORT.md) | **Raw results:** [results/](results/) | **Data notes:** [data/README.md](data/README.md)

## How it works

1. **Capture** TCP traffic (`tcpdump` for training and testing, scapy for live mode).
2. **Window** it: for each source host, over a 60-second window, count SYN packets, unique destination ports, SYN-ACK replies and bare RST packets. Windows with fewer than 3 SYNs are ignored.
3. **Compute three behaviour features:**
   - `port_ratio` = unique ports / SYNs. Scans touch many different ports; normal clients reuse a few.
   - `answered` = SYN-ACKs / SYNs. A scan of closed ports gets almost no answers.
   - `rst_ratio` = bare RSTs / SYNs. A half-open (`-sS`) scan of an open port answers the SYN-ACK with a RST instead of completing the handshake.
4. **Classify** each window with a depth-3 decision tree (scikit-learn).

The rules the tree learned from all the data:

```
port_ratio <= 0.80                      -> normal
port_ratio >  0.80, answered <= 0.50    -> scan    (closed ports)
port_ratio >  0.80, answered >  0.50:
    rst_ratio <= 0.50                   -> normal  (e.g. legitimate multi-port use)
    rst_ratio >  0.50                   -> scan    (open ports)
```

## Results

**Dataset:** 81 windows (64 scan, 17 normal) from 18 capture files, all produced on one VM.

**Leave-one-file-out** (train on every other file, test on the held-out one):

| Measure | Result |
|---|---|
| Files fully correct | 17 of 18 |
| Windows correct | 72 of 81 (88.9%) |
| Normal windows flagged as scans | 0 of 17 |
| Scan windows caught | 55 of 64 |

All 9 misses come from one file, `scan_open_a`, the only open-port scan in the training data. With it held out, the model has never seen that kind of scan. Excluding that file, every window is correct (72 of 72).

**Files never used for training:**

| File | What it is | Verdict |
|---|---|---|
| `test_scan_connect` | 200-port scan of closed ports | scan (correct) |
| `test_scan_slow8` | slow scan, 4-8 SYNs per window | scan in 6 of 6 windows (correct) |
| `test_normal_mixed` | mixed normal traffic | normal in 3 of 3 windows (correct) |
| `test_scan_open` | `nmap -sS` of 10 open ports | scan (correct)* |

\* This file exposed the open-port blind spot and motivated `rst_ratio`, so treat it as a sanity check, not independent validation.

**Live mode** (`src/live2.py`, loopback interface, tests 65 seconds apart):

| Test | `port_ratio` / `answered` / `rst_ratio` | Result |
|---|---|---|
| `curl` to 10 ports, once each | 1.0 / 1.0 / 0.0 | normal |
| `nmap -sS -p 8081-8090` (open ports) | 1.0 / 1.0 / 1.0 | **ALERT** |
| `nmap -sS -p 1-30` (closed ports) | 1.0 / 0.0 / 0.0 | **ALERT** |

Per-file and per-window numbers are in [results/](results/). The full discussion, including every problem found along the way, is in [REPORT.md](REPORT.md).

## Usage

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python src/build_dataset.py            # data/*.pcap -> data/dataset.csv
python src/train.py                    # leave-one-file-out evaluation
python src/finalize2.py                # train on all data -> model_v2.joblib
python src/score.py data/some.pcap     # classify the windows in a capture
sudo venv/bin/python src/live2.py      # live detection (default interface: lo)
DEBUG=1 sudo venv/bin/python src/live2.py   # also print the features behind each verdict
```

## Repository layout

```
README.md  REPORT.md  LICENSE  requirements.txt
data/       captures (*.pcap), dataset.csv, README.md
results/    CSV files with the evaluation numbers quoted above
src/        build_dataset.py, train.py, finalize2.py, score.py, live2.py (current)
            detect.py + features.py (original rule-based baseline: more than 20 ports in 1 second)
            live.py, finalize.py (older single-feature version, kept for reference)
            other scripts from earlier stages of the project
model_v2.joblib   final model (three features)
model.joblib      older single-feature model
```

## Limitations

- Small dataset from a single VM; nothing was tested on a real network.
- Trained and tested on `nmap -sS` and scripted scans only. Full-connect scans (`nmap -sT`) and other scan types were not tested.
- `rst_ratio` reflects lab behaviour. Real clients that send RSTs could cause false alarms.
- Live mode pools all traffic from one source host, so normal traffic to the same ports around a scan can dilute `port_ratio`.
- Alerts arrive about 2 seconds late and repeat every 30 seconds while the scan is still inside the window.
- Capturing on the loopback interface records each packet twice; `live2.py` removes the duplicates.

## What I learned

- **Raw counts overfit the lab.** With `syns` and `unique_ports` as features, the tree split on "more than 11 SYNs" because of how many test servers I had started. Ratio features made it learn scanning behaviour.
- **Test the live path, not only the model.** The model scored saved captures correctly, but live mode missed every scan until a debug printout showed each packet was being counted twice.
- **Hold-out files are more honest than training accuracy.** Leave-one-file-out showed exactly which kinds of traffic the model had never seen.

## License

MIT. See [LICENSE](LICENSE).
