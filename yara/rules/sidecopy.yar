/*
   BsidesLab - SideCopy / APT36 (Transparent Tribe) YARA rules
   Hashes and file names from Seqrite Labs, "Pakistani APTs Escalate Attacks
   on Indian Gov." (24 Apr 2024) - the same IOCs the SideCopy dataset replays.
   Hash rules are exact-match (zero false positives, zero resilience); the
   two structural rules show how to survive a recompile.
*/
import "hash"

rule SideCopy_Known_Samples_Apr2024
{
    meta:
        description = "SideCopy HTA stagers, hta.dll loader and AllaKore RAT bundle (exact MD5)"
        author      = "BsidesLab workshop"
        reference   = "Seqrite Labs, Pakistani APTs Escalate Attacks on Indian Gov. (24 Apr 2024)"
        mitre       = "T1218.005, T1219"
        scenario    = "sidecopy"
        rule_type   = "detection"
    condition:
        filesize < 20MB and (
            hash.md5(0, filesize) == "6cdc79655e9866e31f6c901d0a05401d" or  // jfhdsjfh...hta (stage 1)
            hash.md5(0, filesize) == "1e5285ee087c0d73c76fd5b0b7bc787c" or  // hta.dll
            hash.md5(0, filesize) == "dbf196ccb2fe4b6fb01f93a603056e55" or  // flutter.hta
            hash.md5(0, filesize) == "37b10e4ac08534ec36a59be0009a63b4" or  // plugins.hta
            hash.md5(0, filesize) == "71b285c8903bb38d16d97c1042cbeb92" or  // quick.exe (AllaKore)
            hash.md5(0, filesize) == "76ca50a71e014aa2d089fed1251bf6cd" or  // issas.exe (AllaKore)
            hash.md5(0, filesize) == "abeaa649bd3d8b9e04a3678b86d13b6b" or  // msdr.dll
            hash.md5(0, filesize) == "b3a5e819e3cf9834a6b33c606fc50289"     // braveservice.dll
        )
}

rule APT36_Known_Samples_Apr2024
{
    meta:
        description = "APT36 XLAM maldoc, embedded OLE objects and Crimson RAT (exact MD5)"
        author      = "BsidesLab workshop"
        reference   = "Seqrite Labs, Pakistani APTs Escalate Attacks on Indian Gov. (24 Apr 2024)"
        mitre       = "T1566.001, T1059.005"
        scenario    = "apt36"
        rule_type   = "detection"
    condition:
        filesize < 20MB and (
            hash.md5(0, filesize) == "afb24ec01881b91c220fec8bb2f53291" or  // Imp message from dgms.xlam
            hash.md5(0, filesize) == "7bb8f92770816f488f3a8f6fe25e71a7" or  // oleObject1.bin
            hash.md5(0, filesize) == "303b75553c5df52af087b5b084d50f98" or  // oleObject2.bin
            hash.md5(0, filesize) == "898df40a8f2a6702c0be059f513fab9d"     // Crimson RAT (.scr)
        )
}

rule SideCopy_HTA_Remote_Stager
{
    meta:
        description = "HTML Application that uses ActiveX and references a remote .hta - SideCopy stager structure"
        author      = "BsidesLab workshop"
        mitre       = "T1218.005"
        scenario    = "sidecopy"
        rule_type   = "detection"
        scope       = "Downloads, INetCache, C:\\ProgramData, %TEMP%"
    strings:
        $hta  = "<HTA:APPLICATION" ascii wide nocase
        $ax1  = "ActiveXObject" ascii wide nocase
        $ax2  = "WScript.Shell" ascii wide nocase
        $net1 = "https://" ascii wide nocase
        $net2 = ".hta" ascii wide nocase
    condition:
        filesize < 1MB and $hta and any of ($ax*) and all of ($net*)
}

rule APT36_XLAM_Macro_AddIn
{
    meta:
        description = "Excel add-in container (OOXML) carrying a VBA project and embedded OLE objects - APT36 delivery pattern"
        author      = "BsidesLab workshop"
        mitre       = "T1566.001"
        scenario    = "apt36"
        rule_type   = "detection"
        scope       = "Mail attachments, Downloads"
    strings:
        $vba = "xl/vbaProject.bin" ascii
        $ole = "xl/embeddings/oleObject" ascii
    condition:
        uint32(0) == 0x04034b50 and $vba and $ole
}
