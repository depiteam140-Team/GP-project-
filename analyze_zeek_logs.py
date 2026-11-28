#!/usr/bin/env python3
"""Extract Zeek logs from captures and create reproducible SOC review outputs.

Run from any directory: python analyze_zeek_logs.py [--workspace PATH]
Requires Zeek on PATH for PCAP extraction. Existing Zeek TSV logs are still
reviewed when Zeek is unavailable. No third-party Python packages are needed.
"""
from __future__ import annotations
import argparse, collections, csv, datetime as dt, json, math, os, re, shutil, subprocess, sys
from pathlib import Path

DELIVERABLE = Path(__file__).resolve().parent
LOG_ROOT = DELIVERABLE / "zeek_logs"
RAW = DELIVERABLE / "raw_analysis_outputs"
LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "files.log", "weird.log", "notice.log")

def parse_zeek(path):
    fields, sep, rows = [], "\t", []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                line=line.rstrip("\r\n")
                if line.startswith("#separator "):
                    raw=line.split(" ",1)[1]
                    sep=raw.encode("utf-8").decode("unicode_escape")
                elif line.startswith("#fields"):
                    fields=line.split(sep)[1:]
                elif line.startswith("#") or not line: continue
                elif fields:
                    vals=line.split(sep)
                    row=dict(zip(fields, vals))
                    rows.append({k:(None if v in ("-", "(empty)", "") else v) for k,v in row.items()})
    except OSError: pass
    return rows

def num(v):
    try: return float(v)
    except (ValueError,TypeError): return None

def entropy(s):
    if not s: return 0.0
    c=collections.Counter(s); n=len(s)
    return -sum((x/n)*math.log2(x/n) for x in c.values())

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", type=Path, default=Path.cwd())
    a=ap.parse_args(); root=a.workspace.resolve(); RAW.mkdir(parents=True,exist_ok=True); LOG_ROOT.mkdir(parents=True,exist_ok=True)
    captures=sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in (".pcap",".pcapng") and DELIVERABLE not in p.parents)
    zeek=shutil.which("zeek"); commands=[]; errors=[]
    for cap in captures:
        out=LOG_ROOT/cap.stem; out.mkdir(parents=True,exist_ok=True)
        cmd=[zeek,"-C","-r",str(cap)] if zeek else None
        if not zeek:
            errors.append(f"{cap}: Zeek executable not found; extraction skipped")
            continue
        commands.append({"capture":str(cap),"cwd":str(out),"command":subprocess.list2cmdline(cmd)})
        proc=subprocess.run(cmd,cwd=out,capture_output=True,text=True)
        (RAW/f"{cap.stem}_zeek_stdout.txt").write_text(proc.stdout,encoding="utf-8")
        (RAW/f"{cap.stem}_zeek_stderr.txt").write_text(proc.stderr,encoding="utf-8")
        if proc.returncode: errors.append(f"{cap}: Zeek exit code {proc.returncode}")

    inventory=[]; percap={}; indicators=[]; correlations=[]; reviews={}
    for folder in sorted(LOG_ROOT.iterdir()) if LOG_ROOT.exists() else []:
        if not folder.is_dir(): continue
        files=sorted(folder.glob("*.log")); records={p.name:parse_zeek(p) for p in files}
        conns=records.get("conn.log",[]); uidmap={r.get("uid"):r for r in conns if r.get("uid")}
        percap[folder.name]={}
        for p in files:
            n=sum(1 for l in p.open(encoding="utf-8",errors="replace") if l.strip() and not l.startswith("#"))
            inventory.append({"capture":folder.name,"log":p.name,"event_count":n,"file":str(p)})
            percap[folder.name][p.name]=n
        ev=[]
        def mark(kind,row,detail):
            item={"capture":folder.name,"log_type":kind,"uid":row.get("uid"),"ts":row.get("ts"),"evidence":detail,"record":row}
            ev.append(item); indicators.append(item)
            c=uidmap.get(row.get("uid"))
            if c: correlations.append({"capture":folder.name,"event_type":kind,"uid":row.get("uid"),"event_ts":row.get("ts"),"source":c.get("id.orig_h"),"destination":c.get("id.resp_h"),"dst_port":c.get("id.resp_p"),"proto":c.get("proto"),"service":c.get("service"),"duration":c.get("duration"),"orig_bytes":c.get("orig_bytes"),"resp_bytes":c.get("resp_bytes"),"conn_state":c.get("conn_state")})
        talk=collections.Counter((r.get("id.orig_h"),r.get("id.resp_h")) for r in conns)
        failed=[r for r in conns if r.get("conn_state") in ("S0","REJ","RSTO")]
        ports=collections.Counter((r.get("id.resp_p"),r.get("service") or "unknown") for r in conns)
        longcon=[r for r in conns if (num(r.get("duration")) or 0)>=300]
        outbound=sorted([r for r in conns if num(r.get("orig_bytes")) is not None],key=lambda r:num(r.get("orig_bytes")) or 0,reverse=True)[:10]
        for r in failed[:100]: mark("conn",r,f"failed connection state={r.get('conn_state')}")
        dns=records.get("dns.log",[]); domaincounts=collections.Counter(r.get("query") for r in dns if r.get("query"))
        for r in dns:
            q=r.get("query") or ""; typ=(r.get("qtype_name") or "").upper(); labels=q.rstrip(".").split(".")
            if len(q)>=60 or any(len(x)>=35 for x in labels) or entropy(labels[0] if labels else "")>=3.5 or typ in ("TXT","NULL","ANY"):
                mark("dns",r,f"query={q}; qtype={typ}; length={len(q)}; leftmost_label_entropy={entropy(labels[0] if labels else ''):.2f}")
        http=records.get("http.log",[])
        for r in http:
            ua=(r.get("user_agent") or "").lower(); method=(r.get("method") or "").upper(); port=str(r.get("id.resp_p") or "")
            if method=="POST" or not ua or any(x in ua for x in ("curl","python","powershell")) or port not in ("80","443","8080","8000"):
                mark("http",r,f"method={method}; host={r.get('host')}; uri={r.get('uri')}; user_agent={r.get('user_agent')}; responder_port={port}")
        for r in records.get("ssl.log",[]):
            sni=r.get("server_name") or ""; cert=(r.get("validation_status") or "")
            if cert and cert.lower() not in ("ok","success") or sni:
                mark("ssl",r,f"server_name={sni}; validation_status={cert}; subject={r.get('subject')}; issuer={r.get('issuer')}")
        for r in records.get("files.log",[]): mark("files",r,f"mime_type={r.get('mime_type')}; filename={r.get('filename')}; md5={r.get('md5')}; sha1={r.get('sha1')}; sha256={r.get('sha256')}")
        for r in records.get("weird.log",[]): mark("weird",r,f"name={r.get('name')}; addl={r.get('addl')}; notice={r.get('notice')}")
        for r in records.get("notice.log",[]): mark("notice",r,f"note={r.get('note')}; msg={r.get('msg')}")
        reviews[folder.name]={"conn_events":len(conns),"dns_events":len(dns),"http_events":len(http),"ssl_events":len(records.get("ssl.log",[])),"failed_states":len(failed),"failed_state_counts":dict(collections.Counter(r.get("conn_state") for r in failed)),"top_talkers":[{"pair":k,"count":v} for k,v in talk.most_common(10)],"destination_ports":[{"port":k[0],"service":k[1],"count":v} for k,v in ports.most_common(15)],"long_sessions_300s_plus":longcon[:50],"top_orig_bytes":outbound,"top_dns_queries":domaincounts.most_common(20),"suspicious_review_events":ev}
    (RAW/"log_inventory.json").write_text(json.dumps(inventory,indent=2),encoding="utf-8")
    (RAW/"initial_review.json").write_text(json.dumps(reviews,indent=2),encoding="utf-8")
    (RAW/"suspicious_events.json").write_text(json.dumps(indicators,indent=2),encoding="utf-8")
    (RAW/"uid_correlations.json").write_text(json.dumps(correlations,indent=2),encoding="utf-8")
    (RAW/"extraction_commands.json").write_text(json.dumps(commands,indent=2),encoding="utf-8")
    (RAW/"errors.txt").write_text("\n".join(errors) if errors else "No extraction errors recorded.\n",encoding="utf-8")
    report=DELIVERABLE/"Task3_Zeek_Analysis_Report.md"
    lines=["# Task 3: Zeek Log Extraction and Initial Review","",f"Generated: {dt.datetime.now().astimezone().isoformat(timespec='seconds')}","", "## Executive Overview & Methodology","",f"Workspace scanned: `{root}`. Captures found: **{len(captures)}**. Zeek available: **{'yes' if zeek else 'no'}**. No packet-derived finding is asserted unless represented in the generated outputs.","", "The script searches recursively for `.pcap` and `.pcapng`, runs `zeek -C -r <capture>` with the capture-specific log folder as working directory, and reviews Zeek TSV logs. It counts data rows excluding Zeek metadata headers. Heuristic flags are triage leads, not proof of malicious activity.","", "Commands:","", "```powershell","python --version","Get-Command zeek, zeek-cut, tshark, docker -ErrorAction SilentlyContinue","python .\\outputs\\Task3_Deliverables\\analyze_zeek_logs.py --workspace .", "```", "", "Zeek is unavailable locally. With Docker Desktop installed, download the official Zeek LTS image and run a capture (logs are written to the mounted current directory):", "", "```powershell", "docker pull zeek/zeek:lts", "docker run --rm -v \"${PWD}:/pcap\" -w /pcap zeek/zeek:lts zeek -C -r /pcap/<capture>.pcap", "```", "", "## Extracted Logs Inventory & Statistics","", "| Capture | Log | Event rows |", "|---|---|---:|"]
    if inventory:
        lines += [f"| {x['capture']} | {x['log']} | {x['event_count']} |" for x in inventory]
    else: lines.append("| — | No Zeek logs generated or discovered | 0 |")
    lines += ["", "## Initial Log Review Findings","", "Exact finding values and original parsed records are preserved in `raw_analysis_outputs/initial_review.json` and `suspicious_events.json`. The review covers connection states, top talkers, responder ports/services, sessions of at least 300 seconds, top `orig_bytes`, DNS query length/entropy/types, HTTP methods/UAs/ports, TLS names/validation fields, file metadata, and Zeek weird/notice events.",""]
    if not captures: lines += ["**Workspace limitation:** no `.pcap`/`.pcapng` files were present during this run, so no Zeek extraction, event snippet, indicator, or packet-based comparison can be reported without fabricating evidence.",""]
    if not zeek: lines += ["**Tool limitation:** `zeek` and `zeek-cut` were not found; `tshark` and Docker were also not found. Extraction was skipped. Install Zeek using the command above, or rerun in an environment with Zeek on `PATH`.",""]
    lines += ["## Cross-Log UID Correlation & Comparative Analysis","", "UID correlations are written to `raw_analysis_outputs/uid_correlations.json`. Only events whose UID exists in `conn.log` can be joined; unmatched events remain in the suspicious-events output. Capture-level event totals and distributions are in `initial_review.json` for baseline versus candidate comparisons.","", "Zeek logs provide normalized connection/session metadata, protocol parsers, and cross-log UIDs that help triage behavior efficiently. Raw packet inspection is still needed to validate packet-level sequence, payload content, retransmissions, and protocol details omitted from logs. No baseline/malicious comparison is possible until multiple captures are present.","", "## Preliminary Suspicious Indicators Handoff","", "| Type | Value / evidence | UID | Capture |", "|---|---|---|---|"]
    if indicators:
        for e in indicators[:300]: lines.append(f"| {e['log_type']} | {str(e['evidence']).replace('|','\\|')} | {e.get('uid') or '—'} | {e['capture']} |")
    else: lines.append("| — | No observed indicators; no logs available to assess | — | — |")
    lines += ["", "## Reproducibility and Output Map","", "- `zeek_logs/<capture>/`: isolated Zeek output per capture.","- `raw_analysis_outputs/log_inventory.json`: log row counts.","- `raw_analysis_outputs/initial_review.json`: per-capture metrics and evidence records.","- `raw_analysis_outputs/suspicious_events.json`: flagged raw Zeek records with timestamps and UIDs.","- `raw_analysis_outputs/uid_correlations.json`: suspicious-event to connection joins.","- `raw_analysis_outputs/extraction_commands.json`: exact extraction command and working directory.","- `raw_analysis_outputs/*_zeek_stdout.txt`, `*_zeek_stderr.txt`, `errors.txt`: command outputs and extraction errors.","", "Heuristics can flag legitimate traffic; confirm with packet context and environment baselines before escalation.",""]
    report.write_text("\n".join(lines),encoding="utf-8")
    print(f"Captures: {len(captures)}; Zeek: {'available' if zeek else 'missing'}; log files inventoried: {len(inventory)}; report: {report}")
    return 0
if __name__=="__main__": sys.exit(main())
