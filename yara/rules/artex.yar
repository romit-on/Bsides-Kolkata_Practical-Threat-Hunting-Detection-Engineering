/*
   BsidesLab - ARTEX (agentic AI attack framework) YARA rules
   Markers from the published ARTEX detection packs:
     MalwareMustDie MMD-0072-2026, ThreatDefence ARTEX hunting guide (Nov 2026).
   ARTEX itself leaves few stable file artefacts - the agents choose names at
   run time - so these rules key on the markers operators' agents left behind.
   BLOODALCHEMY rules: VAPOR PANDA's backdoor deployed after ARTEX access
   (CrowdStrike, 29 Oct 2026).
*/
import "hash"

rule ARTEX_WebShell_Markers
{
    meta:
        description = "Web shell or dropped file carrying ARTEX agent markers"
        author      = "BsidesLab workshop"
        reference   = "https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html"
        mitre       = "T1505.003"
        scenario    = "artex"
        rule_type   = "detection"
        scope       = "Web roots (C:\\inetpub, /var/www), upload folders, DB OUTFILE targets"
    strings:
        $m1 = "ARTX_PERSIST_OK" ascii wide
        $m2 = "### ARTX-AGENT" ascii wide
        $m3 = "X-ARTX-KEY" ascii wide nocase
    condition:
        filesize < 512KB and any of them
}

rule ARTEX_Probe_Artifacts
{
    meta:
        description = "ARTEX write/control probe markers left in staging folders and test files"
        author      = "BsidesLab workshop"
        reference   = "https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting"
        mitre       = "T1074.001"
        scenario    = "artex"
        rule_type   = "detection"
        scope       = "C:\\ProgramData, C:\\Windows\\Temp, /tmp, web roots"
    strings:
        $p1 = "ARTEX_WRITE_PROBE" ascii wide
        $p2 = "artex_control_marker_zz9q" ascii wide
        $p3 = /ARTEX-PROBE-[0-9]{4}/ ascii wide
        $p4 = /artex-probe-[0-9]{5}/ ascii wide
    condition:
        filesize < 5MB and any of them
}

rule HUNT_PHP_Request_Parameter_Handler
{
    meta:
        description = "HUNTING rule: PHP file that reads request parameters. Matches most legitimate PHP apps too - use it to build a list to triage, never as an alert"
        author      = "BsidesLab workshop"
        mitre       = "T1505.003"
        scenario    = "artex"
        rule_type   = "hunt"
        scope       = "Web roots"
    strings:
        $php = "<?php" ascii nocase
        $g1  = "$_GET[" ascii
        $g2  = "$_POST[" ascii
        $g3  = "$_REQUEST[" ascii
    condition:
        filesize < 200KB and $php and any of ($g*)
}

rule BLOODALCHEMY_Known_Files_VaporPanda
{
    meta:
        description = "BLOODALCHEMY side-loading set deployed by VAPOR PANDA after ARTEX access: renamed GameHook binary (svchost.exe), graphics-hook-filter64.dll loader, encrypted graphics-hook_config.bin (exact SHA-256)"
        author      = "BsidesLab workshop"
        reference   = "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"
        mitre       = "T1574.002, T1036.005"
        scenario    = "artex"
        rule_type   = "detection"
    condition:
        filesize < 10MB and (
            hash.sha256(0, filesize) == "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068" or  // svchost.exe (renamed GameHook)
            hash.sha256(0, filesize) == "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4" or  // graphics-hook-filter64.dll
            hash.sha256(0, filesize) == "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab"     // graphics-hook_config.bin
        )
}

rule BLOODALCHEMY_Implant_Project_Path
{
    meta:
        description = "Internal project path left in the decrypted BLOODALCHEMY implant. The payload is encrypted on disk (graphics-hook_config.bin), so scan process memory"
        author      = "BsidesLab workshop"
        reference   = "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"
        mitre       = "T1620"
        scenario    = "artex"
        rule_type   = "detection"
        scope       = "Process memory of svchost.exe running outside System32"
    strings:
        $p = "\\ProjectX\\Merman_New\\" ascii wide nocase
    condition:
        $p
}
