#!/usr/bin/env python3
# migrate_peers.py — fast conversion of peer_json_*.txt into new peers.db
# Key: IP|subver (first 16 of subver). One process, no per-file spawn.
import os, sys, json, glob

db_path = sys.argv[1] if len(sys.argv) > 1 else "peers.db"
src_dir = sys.argv[2] if len(sys.argv) > 2 else "."

records = {}  # key -> (first_resp, conn_sec, last_ann, last_addr, json)

# load existing peers.db if present (old or new format)
if os.path.exists(db_path):
    with open(db_path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"): continue
            parts = line.split("|")
            if len(parts) >= 5:
                key = parts[0]
                fr, cs, ann, addr = parts[1], parts[2], parts[3], parts[4]
                js = parts[5] if len(parts) > 5 else ""
                records[key] = (fr, cs, ann, addr, js)

# process peer_json_*.txt
files = glob.glob(os.path.join(src_dir, "peer_json_*.txt"))
print(f"processing {len(files)} files...", file=sys.stderr)
for i, path in enumerate(files):
    if i % 1000 == 0:
        print(f"  {i}/{len(files)}", file=sys.stderr)
    try:
        with open(path) as f:
            raw = f.read()
        d = json.loads(raw)
    except Exception:
        continue
    addr = d.get("addr", "")
    subver = (d.get("subver") or "")[:16]
    # strip port from addr
    ip = addr
    if ip.startswith("["):
        end = ip.find("]")
        if end > 0: ip = ip[1:end]
    else:
        c = ip.rfind(":")
        if c > 0 and ip[c+1:].isdigit(): ip = ip[:c]
    key = (ip + "|" + subver).replace(":", "_").replace("/", "_").replace("\\", "_").replace("[", "_").replace("]", "_")
    # keep existing stats if key already present
    old = records.get(key)
    if old:
        records[key] = (old[0], old[1], old[2], addr, raw.replace("|", " "))
    else:
        records[key] = ("0", "0", "0", addr, raw.replace("|", " "))

with open(db_path, "w") as f:
    f.write("# key|first_resp|conn_sec|last_announcement|last_addr|json\n")
    for key, (fr, cs, ann, addr, js) in records.items():
        f.write(f"{key}|{fr}|{cs}|{ann}|{addr}|{js}\n")

print(f"wrote {len(records)} records to {db_path}", file=sys.stderr)
