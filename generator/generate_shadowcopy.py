#!/usr/bin/env python3
"""Shadow copy deletion (T1490) scenario pack for the lab.

Story continuation: roughly 17 hours after the ROMULUS carrier (LegionLoader)
went live on WS-FIN-07, its operator returns at night and wipes the volume
shadow copies with three different living-off-the-land binaries — vssadmin,
WMIC and wbadmin — classic ransomware preparation (Inhibit System Recovery).

Deliberate false positives are included for detection tuning: a legitimate
nightly backup job on SRV-FS-01 (vssadmin create/list, wbadmin start backup)
and an IT admin querying shadow copies on WS-IT-01 (vssadmin list shadows).

Events are appended to the existing lab index. Nothing is executed.
"""
import json
import time
from datetime import timedelta, timezone

from lab_common import *  # noqa: F401,F403  (hosts, tokens, event builders)
from generate import MAPPING, http  # reuse lab machinery

VSSADMIN = r"C:\Windows\System32\vssadmin.exe"
WMIC = r"C:\Windows\System32\wbem\WMIC.exe"
WBADMIN = r"C:\Windows\System32\wbadmin.exe"


def build_t1490():
    A = "attack"
    FP = "false_positive"
    v = BY_NAME["WS-FIN-07"]
    fs = BY_NAME["SRV-FS-01"]
    it = BY_NAME["WS-IT-01"]

    implant = rf"C:\Users\{v['user']}\AppData\Local\Temp\romx\xQ7bN2wR9m.exe"
    CARRIER_SHA = "1f403ac059f172e99968ce96bd0ef1bd1981070b454e3e5d75a71368c3c8762a"

    # night after the ClickFix compromise: ~17h after the carrier went live
    base = T0.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1, hours=2, minutes=33)

    def at(m, s=0):
        return base + timedelta(minutes=m, seconds=s, milliseconds=rnd.randint(0, 900))

    # the LegionLoader carrier relaunches via its Run key and reaches for the LOLBins
    expl = proc(v, "explorer", r"C:\Windows\Explorer.EXE")
    imp = proc(v, implant, f'"{implant}"', parent=expl, signed=False, sha256=CARRIER_SHA)
    ev_start(at(0), imp, A)
    ev_start(at(0, 30), proc(v, VSSADMIN, "vssadmin delete shadows /all /quiet", parent=imp), A)
    ev_start(at(1, 10), proc(v, WMIC, "wmic shadowcopy delete", parent=imp), A)
    ev_start(at(2, 5), proc(v, WBADMIN, "wbadmin delete catalog -quiet", parent=imp), A)

    # false positives: nightly backup job on the file server (SYSTEM via svchost)
    night = T0.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1, hours=3)
    svc = proc(fs, "svchost", r"C:\Windows\system32\svchost.exe -k netsvcs -p", user=None)
    ev_start(night + timedelta(seconds=10), proc(fs, VSSADMIN, "vssadmin create shadow /for=C:",
                                                 parent=svc, user=None), FP)
    ev_start(night + timedelta(seconds=25), proc(fs, WBADMIN,
                                                 r"wbadmin start backup -backuptarget:\\fileserver01\backups -include:C: -quiet",
                                                 parent=svc, user=None), FP)
    ev_start(night + timedelta(minutes=2), proc(fs, VSSADMIN, "vssadmin list shadows",
                                                parent=svc, user=None), FP)

    # false positive: IT admin querying shadow copies mid-day
    day = T0.replace(hour=11, minute=7, second=0, microsecond=0) + timedelta(days=1)
    expl_it = proc(it, "explorer", r"C:\Windows\Explorer.EXE")
    ev_start(day + timedelta(seconds=12), proc(it, VSSADMIN, "vssadmin list shadows",
                                                parent=expl_it), FP)


def load_append():
    if not http("GET", f"{ES_URL}/{INDEX}", ok404=True):
        http("PUT", f"{ES_URL}/{INDEX}", MAPPING)
        print(f"created index {INDEX}")
    before = http("GET", f"{ES_URL}/{INDEX}/_count")["count"]
    print(f"index holds {before} documents; appending {len(EVENTS)}")
    for i in range(0, len(EVENTS), 2000):
        chunk = EVENTS[i:i + 2000]
        body = "".join('{"index":{}}\n' + json.dumps(e, ensure_ascii=False) + "\n" for e in chunk)
        res = http("POST", f"{ES_URL}/{INDEX}/_bulk", body.encode("utf-8"), "application/x-ndjson")
        if res.get("errors"):
            bad = next(item["index"] for item in res["items"] if "error" in item["index"])
            raise RuntimeError(f"bulk indexing failed: {json.dumps(bad)[:600]}")
    http("POST", f"{ES_URL}/{INDEX}/_refresh")
    print("documents in index:", http("GET", f"{ES_URL}/{INDEX}/_count")["count"])


def main():
    print(f"Shadow copy (T1490) scenario generator  seed={SEED}  T0={iso(T0)}")
    build_t1490()
    cutoff = iso(NOW)
    EVENTS[:] = sorted((e for e in EVENTS if e["@timestamp"] <= cutoff), key=lambda e: e["@timestamp"])
    counts = {}
    for e in EVENTS:
        counts[e["event"]["module"]] = counts.get(e["event"]["module"], 0) + 1
    print(f"built {len(EVENTS)} events: {counts}")
    if DRY_RUN:
        print("DRY_RUN=1: nothing sent")
        return
    load_append()
    print("""
Test the detection (KQL, Discover search bar):

  process.name: (vssadmin.exe or WMIC.exe or wbadmin.exe) and process.command_line: (*delete*shadows* or *shadowcopy*delete* or *delete*catalog*)

Expected: 6 events (3 processes) on WS-FIN-07 around 02:33 UTC on the night after the ClickFix compromise.

Naive version (FP demo) -- matches 'shadow' anywhere:

  process.command_line: *shadow*

Expected: 10 events -- the attack, plus the backup server and the IT admin.
""")


if __name__ == "__main__":
    main()
