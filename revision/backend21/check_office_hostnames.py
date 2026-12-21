"""Why a few firings of the Office outbound rule are lost under P3 although the event is collected.

Runs the 2.1.1 query of net_connection_win_office_outbound_non_local_ip.yml on the given Sysmon 3 events of one dataset,
in the original table and in the copy without host names (ffP1_*, DnsLookup=False). Read-only, prints only. The numbers
of the events are arguments, because the released results name no event.

    python -I revision/backend21/check_office_hostnames.py <data folder>/stage3/D3.sqlite ID [ID ...]
"""
import json
import sqlite3
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
rules = json.loads((Path(__file__).resolve().parent / "data" / "rules_211.json").read_text(encoding="utf-8"))
sql = [r for r in rules if r["path"].endswith("/net_connection_win_office_outbound_non_local_ip.yml")][0]["queries"]["primary"]["sql"]
ids = ",".join(str(int(x)) for x in sys.argv[2:])
con = sqlite3.connect(f"file:{Path(sys.argv[1]).resolve().as_posix()}?mode=ro", uri=True)
for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
    if "DestinationHostname" not in [c[1] for c in con.execute(f"PRAGMA table_info({t})")]:
        continue
    rows = con.execute(f"SELECT DestinationHostname, DestinationPort FROM {t} WHERE _rid IN ({ids})").fetchall()
    fires = con.execute(f"SELECT COUNT(*) FROM {t} WHERE _rid IN ({ids}) AND ({sql})").fetchone()[0]
    print(t, "events", len(rows), "with a host name", sum(h is not None for h, _ in rows), "under *.deploy.static.akamaitechnologies.com, port 443",
          sum((h or "").endswith(".deploy.static.akamaitechnologies.com") and p == "443" for h, p in rows), "rule fires on", fires)
