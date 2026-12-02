# Data

Everything here was generated on a single Kali Linux VM. The scans targeted `127.0.0.1` (the machine's own loopback interface) and were run with `nmap`; normal traffic came from `curl` against local `python3 -m http.server` instances plus some real browsing from the VM.

## Capture files (`*.pcap`)

Captured with:

```bash
sudo tcpdump -i lo -n -Z root -w data/<name>.pcap tcp
```

Which files count as scan or normal is set by the `SCANS` and `NORMALS` lists in `src/build_dataset.py`. Files starting with `test_` are not in those lists, so they are never used for training and are scored separately with `src/score.py`.

| Label | Files |
|---|---|
| scan | `scan`, `scan_t2`, `scan_t3`, `scan_delay`, `slow`, `scan_small1`, `scan_small2`, `scan_open_a` |
| normal | `normal`, `busy`, `normal_steady`, `normal_burst`, `normal_twoports`, `real_browse`, `real_apt`, `normal_multiport`, `normal_extra1`, `normal_multiport2`, `normal_multiport3` |
| held out (never trained on) | `test_scan_connect`, `test_scan_slow8`, `test_normal_mixed`, `test_scan_open` |

`real_apt` produced no windows with 3 or more SYNs, so it contributes nothing to the dataset.

Specific captures:

- `scan_open_a`: `nmap -sS -p 9001-9012 127.0.0.1` against 12 local HTTP servers (open ports), several runs more than 60 seconds apart.
- `normal_multiport2`: 15 rounds of `curl` to 4 local servers (ports 8081-8084).
- `normal_multiport3`: `curl` to 10 local servers (ports 8081-8090), once each, in 3 runs 65 seconds apart.
- `normal_extra1`: 20 single-port requests captured while no server was answering, so its `answered` value is 0.0.
- `test_scan_open`: `nmap -sS -p 8081-8090 127.0.0.1` against 10 local servers.

## `dataset.csv`

One row per (source IP, 60-second window) with at least 3 SYNs. It is rebuilt from the captures by `python src/build_dataset.py`.

| Column | Meaning |
|---|---|
| `file` | capture the window came from (without `.pcap`) |
| `src` | source IP address |
| `window` | Unix time divided by 60 (integer) |
| `syns` | SYN packets from the source in the window |
| `unique_ports` | distinct destination ports among those SYNs |
| `port_ratio` | `unique_ports / syns` |
| `answered` | SYN-ACKs back to the source / `syns`, capped at 1.0 |
| `rst_ratio` | bare RSTs from the source / `syns`, capped at 1.0 |
| `label` | 1 = scan, 0 = normal |

The final model uses only `port_ratio`, `answered` and `rst_ratio`. `syns` and `unique_ports` are kept in the file for inspection but were removed as model features (see the report, section 7).

## Models

- `model_v2.joblib` (repository root): final decision tree, three features, saved by `src/finalize2.py`.
- `model.joblib`: older single-feature (`port_ratio`) model used by `src/live.py`.
