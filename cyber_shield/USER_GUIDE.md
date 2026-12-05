# GateZero Lite (Free Edition) — Cyber Shield One-Click Guide

**GateZero Lite (Free Edition):** scans the first 5,000 lines of any .log / .jsonl / .csv file. CSV exports and block-rule generation are not included. Upgrade to GateZero Pro ($49) for unlimited scans, full signatures, and block rules: https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/

This is a **local, offline-first** workspace for scanning `.log`, `.jsonl`, and
`.csv` event files. It opens only on `127.0.0.1`; it makes no cloud, API, SIEM,
CDN, or telemetry call.

## 1. One-click launch

### Windows

1. Double-click `Launch_GateZero.bat` in the repository root.
2. If Python 3.10+ is missing, install it from
   <https://www.python.org/downloads/> and run the file again.
3. If NumPy is missing, the launcher installs it for the current user with
   `pip install --user numpy`.
4. The app opens at a random local port such as `http://127.0.0.1:54321/`.
   Keep the console window open; press `Ctrl+C` there to stop.

### macOS / Linux

```bash
chmod +x launch_gatezero.sh
./launch_gatezero.sh
```

If your desktop does not allow `chmod`, run `bash launch_gatezero.sh`.
The app prints its `127.0.0.1` URL and opens the default browser.

### Manual launch

```bash
python cyber_shield/app.py
python cyber_shield/app.py --port 8765
python cyber_shield/app.py --no-browser
```

## 2. Scan your own file

1. Use the **Drop .log / .jsonl / .csv to Scan** box in the left sidebar.
2. Drop a file on it, or click the box and choose a file.
3. Press **Scan offline**. The workspace returns the same page with results.
4. Lite scan limit: the first 5,000 events. If the file is longer, the app
   shows: **Lite Edition: scanned 5,000 of N lines — Upgrade to GateZero Pro
   for unlimited scans up to 128 MiB**.
5. Upload limits: 128 MiB file, 16 KiB line, 256 columns, and a hard 5,000-event
   scan cap. Symlinks, traversal names, device names, and unsupported suffixes
   are rejected.

Supported input:

- Nginx/Apache Combined access logs (`.log`)
- JSONL/Cloudflare HTTP event logs (`.jsonl`)
- Generic HTTP event CSVs (`.csv`) with client IP, method, URI, and status fields
- The bundled NSL-KDD CSV format used by the CLI

The interface is presentation-only for unlabeled logs; it does not claim ground
truth or recall from a file without labels.

## 3. Read the results

- **Recent Scan Summary** — `Total Events`, `Handled Locally %`,
  `Escalated %`, and `Estimated API Calls Avoided %`.
- **KPI row** — Offline Filter %, Auto-Blocked Threats, Escalated Edge Cases,
  and Compute Speed.
- **Active Signature Graph** — click a node/circuit to highlight its curved
  wires and open the inspector; drag to pan; wheel to zoom; **Reset view**
  restores the framing.
- **Anomaly Timeline** — switch between **Alert / Review** and
  **Auto-Block <=0.5% FPR**. Use `<– 300` / `300 ->`, the slider, or
  **Jump to Next Spike (N)**. The count reflects spikes visible in the current
  window and active mode.
- **Detected Threats & Attack Prevention Actions** — the top five grouped
  flagged events, source IP (web logs), target URI, route, and recommended
  action (human review only; no rule is generated or applied).
- **GateZero Pro** — the UI links to **Get GateZero Pro ($49) for Unlimited
  Scans, Full Signatures & Block Rules** for the full signature pack and
  block-rule generation. Lite contains no CSV export routes or rule output.
- **Benchmarks & How It Works** — expand for the release comparison table and
  six-step architecture map.

## 4. Outputs and exports

Lite keeps the visual dashboard summary and top-five threat preview rows in
memory and writes only `threat_dashboard.html` plus `run_summary.json`. It does
not write `alerts.csv`, `escalate.csv`, or `block_rules.txt`, and the local
server has no routes for them.

Upgrade to GateZero Pro ($49) for unlimited scans, full signatures, and block
rules: https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/

## 5. Safety notes

- Use a spare test host or a lab environment before blocking real traffic.
- This is a research/educational prototype, not security advice and not a
  production SOC control.
- The bundled `data/sample_mixed_nginx.log` is synthetic and marked
  `SYNTHETIC-TEST-FIXTURE-DO-NOT-USE-IN-PRODUCTION`. It uses TEST-NET addresses.
- No result is sent anywhere. If you need external review, share the generated
  dashboard manually with your own approval process.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `Python 3 was not found` | Install Python 3.10+ and tick “Add Python to PATH” |
| `NumPy is missing` | Run `python -m pip install --user numpy` |
| Browser does not open | Open the printed `http://127.0.0.1:<port>/` URL manually |
| Port busy | Use `python cyber_shield/app.py --port 8765` |
| File rejected | Check suffix, 128 MiB / 16 KiB limits, and choose a regular file |
| Scan shows a truncation notice | Lite scans the first 5,000 events; upgrade for unlimited scans |
| No `alerts.csv` / `escalate.csv` / `block_rules.txt` | Expected: Lite has no CSV export or block-rule generation |
| Need full signatures or block rules | Use the GateZero Pro upgrade link |
