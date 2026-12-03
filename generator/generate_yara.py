#!/usr/bin/env python3
"""YARA triage-sweep results for all three attack scenarios (BsidesLab index).

Story: after the first alerts, the SOC pushed a YARA sweep to the suspect
hosts plus a handful of clean peers (Velociraptor, Windows.Detection.Yara.Glob
artifact) using the rule files in yara/rules/. This pack writes what that
sweep reported:

  event.action: yara-match            one per (file, rule) hit
  event.action: yara-scan-completed   one summary per host (files scanned, hits)

Hits are tied to artefacts already in the lab telemetry: the same paths, the
same MD5s as the Sysmon file events, the same hosts. So attendees can pivot
from a YARA hit straight to the process that wrote the file.

  ClickFix   WS-FIN-07  lure page in Chrome cache; PowerShell Operational EVTX
             WS-HR-03   lure page in Chrome cache (exposed, never ran it)
  SideCopy   WS-GOV-01  stage-1 HTA in INetCache, stage-2 HTAs, hta.dll,
                        AllaKore bundle (exact-MD5 + structural rules)
  APT36      WS-GOV-02  XLAM maldoc, OLE objects, Crimson RAT
  ARTEX      SRV-WEB-01 web shell, artx5v staging files
             SRV-SQL-01 BLOODALCHEMY set (published SHA-256s) + implant in memory
  FPs        SRV-WEB-01 legitimate PHP files hit by the HUNT_ rule

Nothing is scanned here; only result documents are generated.
Re-running is safe: existing yara documents are deleted first.
"""
import hashlib
from datetime import timedelta

from lab_common import *  # noqa: F401,F403
from generate import http
from generate_sidecopy import load_append, GOV1, GOV2, M5
from generate_artex import WEB, WEBROOT, UPLOADS, SHELL, STAGE_DIR, INTENT, BA_DIR, BA_FILES

OBSERVER = {"name": "velociraptor-ir01", "type": "edr", "vendor": "Velocidex", "product": "Velociraptor"}
ARTIFACT = "Windows.Detection.Yara.Glob"

# rule -> (ruleset file, description, rule_type, severity)
RULEMETA = {
    "ClickFix_Lure_Page": ("clickfix.yar", "Fake CAPTCHA page that copies a command to the clipboard and tells the user to press Win+R", "detection", 73),
    "ClickFix_Stage2_PowerShell_Stealer": ("clickfix.yar", "PowerShell that copies browser credential stores, archives them and uploads the archive", "detection", 73),
    "ClickFix_Command_In_Memory": ("clickfix.yar", "Fake-CAPTCHA wording next to a download-and-execute one-liner", "detection", 73),
    "SideCopy_Known_Samples_Apr2024": ("sidecopy.yar", "SideCopy HTA stagers, hta.dll loader and AllaKore RAT bundle (exact MD5)", "detection", 99),
    "APT36_Known_Samples_Apr2024": ("sidecopy.yar", "APT36 XLAM maldoc, embedded OLE objects and Crimson RAT (exact MD5)", "detection", 99),
    "SideCopy_HTA_Remote_Stager": ("sidecopy.yar", "HTML Application that uses ActiveX and references a remote .hta", "detection", 73),
    "APT36_XLAM_Macro_AddIn": ("sidecopy.yar", "Excel add-in container carrying a VBA project and embedded OLE objects", "detection", 73),
    "ARTEX_WebShell_Markers": ("artex.yar", "Web shell or dropped file carrying ARTEX agent markers", "detection", 99),
    "ARTEX_Probe_Artifacts": ("artex.yar", "ARTEX write/control probe markers left in staging folders and test files", "detection", 73),
    "HUNT_PHP_Request_Parameter_Handler": ("artex.yar", "HUNTING rule: PHP file that reads request parameters (expect legitimate hits)", "hunt", 21),
    "BLOODALCHEMY_Known_Files_VaporPanda": ("artex.yar", "BLOODALCHEMY side-loading set (renamed GameHook svchost.exe, loader DLL, encrypted config) - exact SHA-256", "detection", 99),
    "BLOODALCHEMY_Implant_Project_Path": ("artex.yar", "Internal project path of the decrypted BLOODALCHEMY implant (process memory)", "detection", 99),
}
SCEN = {"clickfix.yar": "clickfix", "sidecopy.yar": "sidecopy", "artex.yar": "artex"}
GLOBS = {"windows": [r"C:\Users\*\Downloads\**", r"C:\Users\*\AppData\Local\**\Cache*\**",
                     r"C:\Users\*\AppData\Local\Microsoft\Windows\INetCache\**", r"C:\Users\Public\**",
                     r"C:\ProgramData\**", r"C:\Users\*\Documents\**",
                     r"C:\Windows\System32\winevt\Logs\*.evtx"],
         "web": [WEBROOT + r"\**", r"C:\ProgramData\**", r"C:\Windows\Temp\**"]}


def md5_of(tag):
    return hashlib.md5(tag.encode()).hexdigest()


def host_doc(h):
    return {"name": h["name"], "hostname": h["name"].lower(), "ip": [h["ip"]],
            "os": {"type": "windows", "family": "windows",
                   "name": "Windows Server 2022" if h.get("server") else "Windows 11 Enterprise"}}


def hit(t, h, scan_id, path, size, rule, strings, md5=None, sha256=None, scope="file"):
    """Published samples carry only their published hash (md5 or sha256); lab-only
    files get deterministic made-up hashes; memory hits carry no file hash."""
    ruleset, desc, rtype, sev = RULEMETA[rule]
    name = path.rsplit("\\", 1)[-1]
    if scope == "file" and not md5 and not sha256:
        md5 = md5_of(f"{SEED}:{h['name']}:{path}")
        sha256 = sha(f"{SEED}:{md5}")
    hashes = {k: v for k, v in (("md5", md5), ("sha256", sha256)) if v}
    e = {"event": {"kind": "alert", "module": "yara", "dataset": "yara.scan",
                   "category": ["malware", "file"], "type": ["info"], "action": "yara-match",
                   "severity": sev, "outcome": "success"},
         "host": host_doc(h), "observer": OBSERVER,
         "agent": {"type": "velociraptor", "name": h["name"], "version": "0.73.3"},
         "rule": {"name": rule, "ruleset": ruleset, "description": desc, "category": rtype,
                  "author": "BsidesLab workshop"},
         "file": {"path": path, "name": name, "directory": path.rsplit("\\", 1)[0],
                  "extension": name.rsplit(".", 1)[-1].lower() if "." in name else ""},
         "yara": {"scan_id": scan_id, "artifact": ARTIFACT if scope == "file" else "Windows.Detection.Yara.Process",
                  "scope": scope,
                  "matched_strings": list(strings), "match_type": "hash" if not strings else "strings"},
         "tags": [f"scenario:{SCEN[ruleset]}", "triage-sweep", f"rule-type:{rtype}"],
         "message": f"YARA {rule} ({ruleset}) matched {'memory of ' if scope != 'file' else ''}{path} on {h['name']}"}
    if scope == "file":
        e["file"]["size"] = size
        e["file"]["hash"] = hashes
    else:
        e["process"] = {"name": name, "executable": path}
    emit(t, e, "attack" if rtype == "detection" else "false_positive")


def summary(t, h, scan_id, files, hits, rules_loaded, globs):
    e = {"event": {"kind": "event", "module": "yara", "dataset": "yara.scan", "category": ["file"],
                   "type": ["info"], "action": "yara-scan-completed", "outcome": "success"},
         "host": host_doc(h), "observer": OBSERVER,
         "agent": {"type": "velociraptor", "name": h["name"], "version": "0.73.3"},
         "yara": {"scan_id": scan_id, "artifact": ARTIFACT, "files_scanned": files, "hit_count": hits,
                  "rulesets": rules_loaded, "globs": globs},
         "tags": ["triage-sweep"],
         "message": f"YARA sweep {scan_id} on {h['name']}: {files} files scanned, {hits} hits"}
    emit(t, e, "noise")


def sweep(start, hosts_hits, rulesets, globs):
    """hosts_hits: list of (host, [hit-tuples]) -> one scan per host, a few minutes apart."""
    t = start
    for h, hits in hosts_hits:
        scan_id = f"F.{rnd.getrandbits(40):010X}.H"
        files = rnd.randint(18000, 64000) if not h.get("server") else rnd.randint(9000, 22000)
        tt = t + timedelta(minutes=rnd.randint(3, 9))
        for item in hits:
            path, size, rule, strings, md5 = item[:5]
            sha256 = item[5] if len(item) > 5 else None
            scope = item[6] if len(item) > 6 else "file"
            hit(tt, h, scan_id, path, size, rule, strings, md5, sha256, scope)
            tt += timedelta(seconds=rnd.randint(4, 40))
        summary(tt + timedelta(seconds=20), h, scan_id, files, len(hits), rulesets, globs)
        t += timedelta(minutes=rnd.randint(2, 6))


# ---------------------------------------------------------------------------
def build():
    clickfix_rules = ["clickfix.yar"]
    all_rules = ["clickfix.yar", "sidecopy.yar", "artex.yar"]
    evtx = r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx"

    # --- Sweep 1: ClickFix (day after the intrusion, after the shadow-copy alert) ---
    fin, hr = BY_NAME["WS-FIN-07"], BY_NAME["WS-HR-03"]
    cache = r"C:\Users\{u}\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_{n}"
    lure = ("$clip1", "$ui1", "$ui3", "$ui4", "$ui6", "$cmd1")
    s2 = ("$b1", "$b2", "$b3", "$c1", "$n1", "$n2", "$m1", "$p1", "$p3", "$e1")
    mem = ("$r1", "$r3", "$d1", "$d4")
    lure_md5 = md5_of(f"clickfix-lure-{SEED}")          # same page cached on both hosts
    cf = [(fin, [(cache.format(u=fin["user"], n="0003a7"), 18432, "ClickFix_Lure_Page", lure, lure_md5),
                 (evtx, 15794176, "ClickFix_Stage2_PowerShell_Stealer", s2, None),
                 (evtx, 15794176, "ClickFix_Command_In_Memory", mem, None)]),
          (hr, [(cache.format(u=hr["user"], n="0001c2"), 18432, "ClickFix_Lure_Page", lure, lure_md5)])]
    cf += [(BY_NAME[n], []) for n in ("WS-FIN-01", "WS-FIN-02", "WS-FIN-03", "WS-HR-01", "WS-IT-01")]
    sweep(T0 + timedelta(days=1, hours=6), cf, clickfix_rules, GLOBS["windows"])

    # --- Sweep 2: SideCopy / APT36 government workstations ---
    u1, u2 = GOV1["user"], GOV2["user"]
    hta_s = ("$hta", "$ax1", "$ax2", "$net1", "$net2")
    gov1 = [(rf"C:\Users\{u1}\AppData\Local\Microsoft\Windows\INetCache\IE\8K2Q1ZT4\jfhdsjfh34frjkfs23432[1].hta",
             104233, "SideCopy_Known_Samples_Apr2024", (), M5["jfhdsjfh.hta"]),
            (rf"C:\Users\{u1}\AppData\Local\Microsoft\Windows\INetCache\IE\8K2Q1ZT4\jfhdsjfh34frjkfs23432[1].hta",
             104233, "SideCopy_HTA_Remote_Stager", hta_s, M5["jfhdsjfh.hta"]),
            (rf"C:\Users\{u1}\AppData\Local\Temp\hta.dll", 305664, "SideCopy_Known_Samples_Apr2024", (), M5["hta.dll"])]
    for f, size in (("flutter.hta", 101877), ("plugins.hta", 112094)):
        for rule, st in (("SideCopy_Known_Samples_Apr2024", ()), ("SideCopy_HTA_Remote_Stager", hta_s)):
            gov1.append((rf"C:\ProgramData\HP\{f}", size, rule, st, M5[f]))
    for tag, dll, size in (("issas", "braveservice.dll", 7340032), ("quick", "msdr.dll", 3355443)):
        gov1.append((rf"C:\Users\Public\{tag}\{tag}.exe", size, "SideCopy_Known_Samples_Apr2024", (), M5[tag + ".exe"]))
        gov1.append((rf"C:\Users\Public\{tag}\{dll}", 1003520, "SideCopy_Known_Samples_Apr2024", (), M5[dll]))
    xlam = rf"C:\Users\{u2}\Downloads\Imp message from dgms.xlam"
    gov2 = [(xlam, 418611, "APT36_Known_Samples_Apr2024", (), M5["dgms.xlam"]),
            (xlam, 418611, "APT36_XLAM_Macro_AddIn", ("$vba", "$ole"), M5["dgms.xlam"]),
            (rf"C:\Users\{u2}\AppData\Local\Temp\oleObject1.bin", 3871221, "APT36_Known_Samples_Apr2024", (), M5["oleObject1.bin"]),
            (rf"C:\Users\{u2}\AppData\Local\Temp\oleObject2.bin", 4120330, "APT36_Known_Samples_Apr2024", (), M5["oleObject2.bin"]),
            (rf"C:\Users\{u2}\Documents\mulhiar tarsnib.scr", 15728640, "APT36_Known_Samples_Apr2024", (), M5["crimson.exe"])]
    gv = [(GOV1, gov1), (GOV2, gov2)]
    sweep((T0 + timedelta(days=1)).replace(hour=19, minute=30, second=0, microsecond=0),
          gv, ["sidecopy.yar"], GLOBS["windows"])

    # --- Sweep 3: ARTEX on the DMZ web server (all rule files) ---
    shell_md5 = md5_of(f"artex-shell-{SEED}")
    web = [(rf"{UPLOADS}\{SHELL}", 412, "ARTEX_WebShell_Markers", ("$m1", "$m2"), shell_md5),
           (rf"{UPLOADS}\{SHELL}", 412, "HUNT_PHP_Request_Parameter_Handler", ("$php", "$g1"), shell_md5),
           (rf"{STAGE_DIR}\i{INTENT}_recon.txt", 64, "ARTEX_Probe_Artifacts", ("$p1",), None),
           (rf"{STAGE_DIR}\i{INTENT}_creds.txt", 1820, "ARTEX_Probe_Artifacts", ("$p1",), None)]
    for f, size in ((r"index.php", 6311), (r"api\v1\loans.php", 18402), (r"api\v1\auth.php", 22871),
                    (r"admin\reports.php", 14207), (r"vendor\symfony\http-foundation\Request.php", 77120)):
        web.append((rf"{WEBROOT}\{f}", size, "HUNT_PHP_Request_Parameter_Handler", ("$php", "$g1", "$g2"), None))
    # BLOODALCHEMY on the database server the operator pivoted to (still running at sweep time)
    sql = [(rf"{BA_DIR}\{name}", size, "BLOODALCHEMY_Known_Files_VaporPanda", (), None, digest)
           for name, digest, size in BA_FILES]
    sql.append((rf"{BA_DIR}\svchost.exe", 0, "BLOODALCHEMY_Implant_Project_Path", ("$p",), None, None, "process-memory"))
    sweep(T0 + timedelta(hours=4), [(WEB, web), (BY_NAME["SRV-SQL-01"], sql)], all_rules,
          GLOBS["web"] + [r"C:\ProgramData\**", "process-memory: all processes"])


def main():
    print(f"YARA triage-sweep generator  seed={SEED}  index={INDEX}")
    build()
    cutoff = iso(NOW)
    EVENTS[:] = sorted((e for e in EVENTS if e["@timestamp"] <= cutoff), key=lambda e: e["@timestamp"])
    hits = [e for e in EVENTS if e["event"]["action"] == "yara-match"]
    by_rule = {}
    for e in hits:
        by_rule[e["rule"]["name"]] = by_rule.get(e["rule"]["name"], 0) + 1
    print(f"built {len(EVENTS)} events: {len(hits)} matches, {len(EVENTS) - len(hits)} scan summaries")
    for r in sorted(by_rule):
        print(f"  {by_rule[r]:3d}  {r}")
    if DRY_RUN:
        print("DRY_RUN=1: nothing sent")
        return
    http("POST", f"{ES_URL}/{INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
         {"query": {"term": {"event.module": "yara"}}})
    load_append()
    print("\nTry in Discover (KQL):  event.module:yara and event.action:yara-match")
    print("Done.")


if __name__ == "__main__":
    main()
