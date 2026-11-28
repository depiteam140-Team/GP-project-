# Task 3: Zeek Log Extraction and Initial Review



## Executive Overview & Methodology

Workspace scanned: `C:\Users\sheri\Documents\Codex\2026-11-26\act-as-a-senior-soc-analyst`. Captures found: **0**. Zeek available: **no**. No packet-derived finding is asserted unless represented in the generated outputs.

The script searches recursively for `.pcap` and `.pcapng`, runs `zeek -C -r <capture>` with the capture-specific log folder as working directory, and reviews Zeek TSV logs. It counts data rows excluding Zeek metadata headers. Heuristic flags are triage leads, not proof of malicious activity.

Commands:

```powershell
python --version
Get-Command zeek, zeek-cut, tshark, docker -ErrorAction SilentlyContinue
python .\outputs\Task3_Deliverables\analyze_zeek_logs.py --workspace .
```

Zeek is unavailable locally. With Docker Desktop installed, download the official Zeek LTS image and run a capture (logs are written to the mounted current directory):

```powershell
docker pull zeek/zeek:lts
docker run --rm -v "${PWD}:/pcap" -w /pcap zeek/zeek:lts zeek -C -r /pcap/<capture>.pcap
```

## Extracted Logs Inventory & Statistics

| Capture | Log | Event rows |
|---|---|---:|
| — | No Zeek logs generated or discovered | 0 |

## Initial Log Review Findings

Exact finding values and original parsed records are preserved in `raw_analysis_outputs/initial_review.json` and `suspicious_events.json`. The review covers connection states, top talkers, responder ports/services, sessions of at least 300 seconds, top `orig_bytes`, DNS query length/entropy/types, HTTP methods/UAs/ports, TLS names/validation fields, file metadata, and Zeek weird/notice events.

**Workspace limitation:** no `.pcap`/`.pcapng` files were present during this run, so no Zeek extraction, event snippet, indicator, or packet-based comparison can be reported without fabricating evidence.

**Tool limitation:** `zeek` and `zeek-cut` were not found; `tshark` and Docker were also not found. Extraction was skipped. Install Zeek using the command above, or rerun in an environment with Zeek on `PATH`.

## Cross-Log UID Correlation & Comparative Analysis

UID correlations are written to `raw_analysis_outputs/uid_correlations.json`. Only events whose UID exists in `conn.log` can be joined; unmatched events remain in the suspicious-events output. Capture-level event totals and distributions are in `initial_review.json` for baseline versus candidate comparisons.

Zeek logs provide normalized connection/session metadata, protocol parsers, and cross-log UIDs that help triage behavior efficiently. Raw packet inspection is still needed to validate packet-level sequence, payload content, retransmissions, and protocol details omitted from logs. No baseline/malicious comparison is possible until multiple captures are present.

## Preliminary Suspicious Indicators Handoff

| Type | Value / evidence | UID | Capture |
|---|---|---|---|
| — | No observed indicators; no logs available to assess | — | — |

## Reproducibility and Output Map

- `zeek_logs/<capture>/`: isolated Zeek output per capture.
- `raw_analysis_outputs/log_inventory.json`: log row counts.
- `raw_analysis_outputs/initial_review.json`: per-capture metrics and evidence records.
- `raw_analysis_outputs/suspicious_events.json`: flagged raw Zeek records with timestamps and UIDs.
- `raw_analysis_outputs/uid_correlations.json`: suspicious-event to connection joins.
- `raw_analysis_outputs/extraction_commands.json`: exact extraction command and working directory.
- `raw_analysis_outputs/*_zeek_stdout.txt`, `*_zeek_stderr.txt`, `errors.txt`: command outputs and extraction errors.

Heuristics can flag legitimate traffic; confirm with packet context and environment baselines before escalation.
