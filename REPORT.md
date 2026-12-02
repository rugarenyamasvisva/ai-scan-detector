# AI Port Scan Detector: Project Report

**Author:** Rugare Nyamasvisva
**Started:** 16 November 2026 | **Completed:** 30 November 2026
**Environment:** Kali Linux VM, Python 3.14, scapy 2.8.0, pandas 3.1.1, scikit-learn 1.9.1, joblib 1.6.0, nmap 7.991

## 1. Summary

This project builds a detector that recognises TCP port scans from packet behaviour, using a small decision tree rather than a fixed threshold. The final model uses three features per 60-second window: the ratio of unique ports to SYNs, the fraction of SYNs that were answered, and the fraction of SYNs followed by a bare RST.

On 81 training windows from 18 capture files, leave-one-file-out evaluation gives 72 of 81 windows correct (88.9%) and 17 of 18 files fully correct. There were no false alarms on the 17 normal windows. The 9 misses all come from one file, the only open-port scan in the data, which cannot be learned when it is held out. Four files that were never in training were all classified correctly. A live detector built on the same model alerted on both test scans and stayed quiet on normal multi-port traffic.

The result is encouraging for a learning project, but it rests on a small dataset generated on one machine. Section 8 lists what that does and does not show.

## 2. Goal and scope

The aim was to learn the full workflow of applying machine learning to a security problem: collect data, choose features, train, evaluate honestly, find failures, and run the result live. The project covers detection of TCP port scans only, and every scan was run against my own machine.

## 3. Background

A TCP port scan probes many ports on a target to find which are open. The packets behave differently from normal traffic in three ways that this project uses:

- A **SYN scan** (`nmap -sS`) sends a SYN to each port. A **closed** port answers with RST-ACK; an **open** port answers with SYN-ACK.
- A normal client completes the handshake with an ACK after the SYN-ACK. A half-open scanner instead sends a bare **RST**.
- A scanner touches many different ports from one source in a short time, while a normal client sends many connections to few ports.

## 4. Method

### 4.1 Data collection

Traffic was captured with `tcpdump -i lo -n -Z root -w data/<name>.pcap tcp`. Scans were generated with `nmap`; normal traffic with `curl` against local `python3 -m http.server` instances, plus some real browsing from the VM. Each capture file is labelled scan or normal by listing its name in `SCANS` or `NORMALS` in `src/build_dataset.py`.

### 4.2 Windows and features

Packets are grouped by source IP in 60-second windows. Windows with fewer than 3 SYNs are dropped. For each window:

| Feature | Definition | Why it helps |
|---|---|---|
| `port_ratio` | unique destination ports / SYNs | scans hit many different ports |
| `answered` | SYN-ACKs sent back to the source / SYNs (capped at 1.0) | scans of closed ports get no SYN-ACKs |
| `rst_ratio` | bare RSTs from the source / SYNs (capped at 1.0) | half-open scans of open ports send RSTs |

### 4.3 Model

`DecisionTreeClassifier(max_depth=3, random_state=0)`. A decision tree was chosen because its rules can be printed and read.

### 4.4 Evaluation

Windows from the same capture are very similar, so a random train/test split would overstate accuracy. Instead I used **leave-one-file-out** cross-validation (`LeaveOneGroupOut`, grouped by file): train on every other file, test on the held-out one. In addition, `src/score.py` scores whole captures that were never added to the dataset.

## 5. Dataset

81 windows from 18 files (a 19th file, `real_apt`, produced no windows with 3 or more SYNs).

| Label | File | Windows |
|---|---|---|
| scan | `scan` | 1 |
| scan | `scan_t2` | 1 |
| scan | `scan_t3` | 1 |
| scan | `scan_delay` | 3 |
| scan | `slow` | 47 |
| scan | `scan_small1` | 1 |
| scan | `scan_small2` | 1 |
| scan | `scan_open_a` | 9 |
| normal | `normal` | 2 |
| normal | `busy` | 1 |
| normal | `normal_steady` | 1 |
| normal | `normal_burst` | 2 |
| normal | `normal_twoports` | 1 |
| normal | `real_browse` | 3 |
| normal | `normal_multiport` | 2 |
| normal | `normal_extra1` | 1 |
| normal | `normal_multiport2` | 1 |
| normal | `normal_multiport3` | 3 |

Totals: 64 scan windows, 17 normal windows. **47 of the 64 scan windows come from a single file (`slow`)**, so overall window accuracy is dominated by that file. This is why file-level results are reported alongside window-level ones.

## 6. Results

### 6.1 Leave-one-file-out (final model)

| Measure | Result |
|---|---|
| Windows correct | 72 / 81 (88.9%) |
| Files fully correct | 17 / 18 |
| Scan windows caught | 55 / 64 (85.9%) |
| Normal windows correct | 17 / 17 (no false alarms) |
| Windows correct excluding `scan_open_a` | 72 / 72 |

The only failing file is `scan_open_a` (0 of 9). It is the only open-port scan in the data, so when it is held out there is nothing similar to learn from. This shows a gap in the data, not necessarily a weakness of the feature, but I could not test that further with a second open-port file. Per-file numbers are in `results/leave_one_file_out.csv`.

### 6.2 Files never used for training

| File | Expected | Result |
|---|---|---|
| `test_scan_connect` (200 ports, closed) | scan | scan |
| `test_scan_slow8` (6 windows of 4-8 SYNs) | scan | scan in 6 / 6 windows |
| `test_normal_mixed` (3 windows, 3 ports each) | normal | normal in 3 / 3 windows |
| `test_scan_open` (`nmap -sS`, 10 open ports) | scan | scan |

`test_scan_open` was what exposed the open-port blind spot (the earlier model called it normal), so it influenced the design of `rst_ratio`. It is a sanity check rather than an independent test. The other three files are cleaner hold-outs, but all three are easy cases: closed-port scans or low-ratio normal traffic.

### 6.3 How the model evolved

| Step | Change | Windows | Correct | Notes |
|---|---|---|---|---|
| 1 | Added `scan_small1`, `scan_small2`, `normal_extra1`; features `syns`, `unique_ports`, `port_ratio` | 68 | 64 | 3 false alarms (`normal_multiport` x2, `real_browse` x1), 1 miss (`scan_small2`) |
| 2 | Added `answered` | 68 | 66 | `normal_multiport` still 0 / 2 |
| 3 | Added `normal_multiport2` | 69 | 68 | `normal_multiport` 1 / 2 |
| 4 | Added `normal_multiport3` | 72 | 72 | all correct; `test_scan_open` still missed |
| 5 | Added `scan_open_a` and `rst_ratio`, raw counts kept | 81 | 72 | tree used `syns <= 11` instead of `rst_ratio` |
| 6 | Dropped `syns` and `unique_ports` | 81 | 72 | tree uses `rst_ratio`; `test_scan_open` caught |

Step 6 scores the same 72 / 81 as step 5, but the learned rules are different and the open-port scan is now detected. Window accuracy alone would hide that change. See `results/iteration_log.csv`.

### 6.4 Live detection

`src/live2.py` keeps sliding windows (60 s and 300 s), waits 2 seconds before judging a SYN so replies can arrive, and applies the same model. Tests were run on the loopback interface with 65 seconds between them.

| Test | `syns` | `unique_ports` | `port_ratio` | `answered` | `rst_ratio` | Verdict |
|---|---|---|---|---|---|---|
| `curl` to 10 ports, once each | 10 | 10 | 1.0 | 1.0 | 0.0 | normal |
| `nmap -sS -p 8081-8090` (open) | 10 | 10 | 1.0 | 1.0 | 1.0 | ALERT |
| `nmap -sS -p 1-30` (closed) | 30 | 30 | 1.0 | 0.0 | 0.0 | ALERT |

Alerts appeared within a few seconds of each scan. Alerts for a scan repeat every 30 seconds while its packets remain inside the window. See `results/live_test.csv`.

## 7. Problems found and how they were resolved

1. **Legitimate multi-port traffic looked like a scan.** `port_ratio` alone cannot separate a client that uses 8 ports from a scanner that hits 8 ports. Adding `answered` fixed this, because the client's SYNs were all answered and the scanner's were not.

2. **Scans of open ports were missed.** An open-port scan has the same `port_ratio` and `answered` as normal multi-port use. Counting bare RSTs in the captures showed 10 in the open-port scan and 0 in every normal file I checked, which led to `rst_ratio`.

3. **The tree learned the lab setup instead of scan behaviour.** With `syns` and `unique_ports` available, two features separated one branch equally well and scikit-learn picked the first one listed. The result was a rule based on how many test servers I had started (`syns <= 11`). Removing the raw counts forced the tree to use `rst_ratio`.

4. **Live mode missed every scan.** The offline model scored saved captures correctly, yet live mode raised nothing. A debug printout showed every count was exactly double (20 SYNs for 10 requests, 60 for 30), which pushed `port_ratio` to 0.5. On the loopback interface each packet was being captured twice. Ignoring identical packets seen within 0.5 seconds fixed it. The old `live.py` contained a hard-coded `ratio >= 0.45` rule that probably worked around the same effect.

5. **A wrong diagnosis along the way.** My first explanation for problem 4 was that the three tests overlapped in one window. The debug output showed the windows were clean and the real cause was the duplicates. Printing the actual feature values settled it.

## 8. Limitations

- **Small, single-machine dataset.** 81 windows, 47 of the scan windows from one file. Nothing was tested on a real network or against real background traffic.
- **Limited scan types.** Only `nmap -sS` and scripted scans were used. Full-connect scans (`nmap -sT`), FIN/NULL/Xmas scans and UDP scans were not tested.
- **One open-port scan file.** The open-port rule rests on `scan_open_a`, and leave-one-file-out could not validate it (0 / 9 when held out). The only other evidence is `test_scan_open`, which influenced the feature design.
- **`rst_ratio` reflects lab behaviour.** My local clients never sent bare RSTs. Real clients sometimes do (aborted connections, some applications), which could cause false alarms.
- **Pooling per source host in live mode.** All traffic from one source is combined. In one live test, a 300-second window that mixed a normal run and an open-port scan produced a diluted `port_ratio` of 0.5 and a "normal" verdict at that moment.
- **Delay and repeat alerts.** Alerts arrive after the 2-second grace period and repeat every 30 seconds until the scan leaves the window.
- **Slow scans.** Windows with fewer than 3 SYNs are ignored, and the live detector needs at least 10 distinct ports in the window.
- **Loopback workaround.** The duplicate-packet filter is specific to capturing on `lo`; its behaviour on other interfaces was not tested.

## 9. Future work

- Collect more varied data, ideally including real network traffic and several open-port scans with different port counts, so open-port detection can be properly cross-validated.
- Add a feature for full-connect scans, for example connections that complete and close immediately without sending data.
- Test other scan techniques (FIN, NULL, Xmas, UDP) and other scanners.
- Measure false alarms over a long period of real background traffic.
- Report one alert per scan instead of repeating, and track per-destination activity so unrelated traffic is not pooled.

## 10. Reproducing the results

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python src/build_dataset.py      # rebuilds data/dataset.csv from data/*.pcap
python src/train.py              # leave-one-file-out results and learned rules
python src/finalize2.py          # saves model_v2.joblib
python src/score.py data/test_scan_open.pcap data/test_scan_connect.pcap \
    data/test_scan_slow8.pcap data/test_normal_mixed.pcap
sudo venv/bin/python src/live2.py
```

## 11. Ethics

All scans were run against `127.0.0.1` on my own VM. Port scanning systems you do not own or have permission to test may be illegal. This code is for learning and defensive research.
