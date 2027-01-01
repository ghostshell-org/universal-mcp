rule UPX_Packed
{
    meta: protector = "UPX"
    strings:
        $upx = "UPX0" ascii
        $upx2 = "UPX1" ascii
        $sig = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of ($upx, $upx2) and $sig
}

rule VMProtect_Sections
{
    meta: protector = "VMProtect"
    strings:
        $a = ".vmp0" ascii
        $b = ".vmp1" ascii
        $c = ".vmp2" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule Themida_WinLicense
{
    meta: protector = "Themida/WinLicense"
    strings:
        $a = "Themida" ascii nocase
        $b = "WinLicense" ascii nocase
        $c = ".themida" ascii
        $d = "Oreans" ascii nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule CodeVirtualizer
{
    meta: protector = "CodeVirtualizer"
    strings:
        $a = ".cvdata" ascii
        $b = ".cvcode" ascii
        $c = "CodeVirtualizer" ascii nocase
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule Enigma_Protector
{
    meta: protector = "Enigma"
    strings:
        $a = ".enigma1" ascii
        $b = ".enigma2" ascii
        $c = "Enigma Protector" ascii nocase
        $d = "Enigma protector" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule PELock
{
    meta: protector = "PELock"
    strings:
        $a = ".pelock" ascii
        $b = "PELock" ascii nocase
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule ASProtect_Family
{
    meta: protector = "ASProtect/ASPack"
    strings:
        $a = ".aspack" ascii
        $b = ".asdata" ascii
        $c = "ASProtect" ascii nocase
        $d = "ASPack" ascii nocase
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule MPRESS_Packed
{
    meta: protector = "MPRESS"
    strings:
        $a = ".mpress1" ascii
        $b = ".mpress2" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule DotNet_KoiVM_Marker
{
    meta: protector = ".NET (possible KoiVM/ConfuserEx)"
    strings:
        $a = "mscoree.dll" ascii
        $b = "#Strings" ascii
        $c = "KoiVM" ascii nocase
        $d = "ConfuserEx" ascii nocase
    condition:
        uint16(0) == 0x5A4D and $a and $b and 1 of ($c, $d)
}
