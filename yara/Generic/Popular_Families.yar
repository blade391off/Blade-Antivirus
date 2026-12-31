rule Generic_YaraRules_SmokeLoader {
    meta:
        author = "blade391off"
        description = "Detects SmokeLoader trojan loader"
        threat_level = "high"
        category = "loader"
        family = "SmokeLoader"
        reference = "https://yaraify.abuse.ch/browse/yara/SmokeLoader/"
    strings:
        $s1 = "UPX0" ascii
        $s2 = "UPX1" ascii
        $s3 = "UPX2" ascii
        $s4 = "\\AppData\\Roaming\\Microsoft\\" ascii wide
        $s5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $s6 = "RegOpenKeyExA" ascii
        $s7 = "RegSetValueExA" ascii
        $s8 = "CreateProcessA" ascii
        $s9 = "VirtualAlloc" ascii
        $s10 = "WriteProcessMemory" ascii
        $s11 = "GetProcAddress" ascii
        $s12 = "LoadLibraryA" ascii
        $s13 = "gcl-gb.biz" ascii wide
        $s14 = "wfsdragon.ru" ascii wide
        $s15 = "directorycart.com" ascii wide
        $s16 = "iplogger.org" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            (pe.imports("kernel32.dll", "CreateProcessA") and
             pe.imports("kernel32.dll", "VirtualAlloc") and
             pe.imports("kernel32.dll", "WriteProcessMemory"))
            or
            (2 of ($s13, $s14, $s15, $s16)) or
            (pe.imports("kernel32.dll", "RegOpenKeyExA") and
             pe.imports("kernel32.dll", "RegSetValueExA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_QakBot {
    meta:
        author = "blade391off"
        description = "Detects QakBot/QBot banking trojan"
        threat_level = "high"
        category = "trojan"
        family = "QakBot"
    strings:
        $s1 = "QakBot" ascii wide nocase
        $s2 = "qakbot" ascii wide nocase
        $s3 = "QBot" ascii wide nocase
        $s4 = "qbot" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "InternetOpenUrl"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("wininet.dll", "InternetOpenUrlA"))
        )
}

rule Generic_Amadey {
    meta:
        author = "blade391off"
        description = "Detects Amadey loader/stealer"
        threat_level = "high"
        category = "loader"
        family = "Amadey"
    strings:
        $s1 = "Amadey" ascii wide nocase
        $s2 = "amadey" ascii wide nocase
        $s3 = "Amadey Stealer" ascii wide nocase
        $s4 = "amadey stealer" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            ($s1 or $s2 or $s3) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_Remcos {
    meta:
        author = "blade391off"
        description = "Detects Remcos RAT"
        threat_level = "high"
        category = "rat"
        family = "Remcos"
    strings:
        $s1 = "Remcos" ascii wide nocase
        $s2 = "Remcos RAT" ascii wide nocase
        $s3 = "Remcos Client" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "CreateProcess"
        $api3 = "InternetOpen"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3) and
            (pe.imports("advapi32.dll", "RegSetValueExW") or
             pe.imports("kernel32.dll", "CreateProcessA") or
             pe.imports("wininet.dll", "InternetOpenA"))
        )
}

rule Generic_XWorm {
    meta:
        author = "blade391off"
        description = "Detects XWorm RAT"
        threat_level = "high"
        category = "rat"
        family = "XWorm"
    strings:
        $s1 = "XWorm" ascii wide nocase
        $s2 = "X-Worm" ascii wide nocase
        $s3 = "xworm" ascii wide nocase
        $s4 = "XWorm Client" ascii wide nocase
        $s5 = "XWorm Server" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "CreateProcess"
        $api3 = "InternetOpen"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            ($s1 or $s2 or $s3 or $s4 or $s5) and
            (pe.imports("advapi32.dll", "RegSetValueExW") or
             pe.imports("kernel32.dll", "CreateProcessA") or
             pe.imports("wininet.dll", "InternetOpenA"))
        )
}

rule Generic_Dridex {
    meta:
        author = "blade391off"
        description = "Detects Dridex banking trojan"
        threat_level = "high"
        category = "trojan"
        family = "Dridex"
    strings:
        $s1 = "Dridex" ascii wide nocase
        $s2 = "dridex" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            ($s1 or $s2) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_IcedID {
    meta:
        author = "blade391off"
        description = "Detects IcedID loader"
        threat_level = "high"
        category = "loader"
        family = "IcedID"
    strings:
        $s1 = "IcedID" ascii wide nocase
        $s2 = "icedid" ascii wide nocase
        $s3 = "Ice ID" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            ($s1 or $s2 or $s3) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_Bumblebee {
    meta:
        author = "blade391off"
        description = "Detects Bumblebee loader"
        threat_level = "high"
        category = "loader"
        family = "Bumblebee"
    strings:
        $s1 = "Bumblebee" ascii wide nocase
        $s2 = "bumblebee" ascii wide nocase
        $s3 = "Bumble Bee" ascii wide nocase
        $api1 = "VirtualAlloc"
        $api2 = "WriteProcessMemory"
        $api3 = "CreateRemoteThread"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 5MB and
        (
            ($s1 or $s2 or $s3) or
            (pe.imports("kernel32.dll", "VirtualAlloc") and
             pe.imports("kernel32.dll", "WriteProcessMemory") and
             pe.imports("kernel32.dll", "CreateRemoteThread"))
        )
}

rule Generic_Stealc {
    meta:
        author = "blade391off"
        description = "Detects Stealc stealer"
        threat_level = "high"
        category = "stealer"
        family = "Stealc"
    strings:
        $s1 = "Stealc" ascii wide nocase
        $s2 = "stealc" ascii wide nocase
        $s3 = "Stealc Stealer" ascii wide nocase
        $s4 = "stealc stealer" ascii wide nocase
        $s5 = "StealcC2" ascii wide nocase
        $s6 = "stealcC2" ascii wide nocase
        $s7 = "StealC2" ascii wide nocase
        $s8 = "stealC2" ascii wide nocase
        $s9 = "StealcIO" ascii wide nocase
        $s10 = "stealcIO" ascii wide nocase
        $s11 = "StealcServer" ascii wide nocase
        $s12 = "stealcServer" ascii wide nocase
        $s13 = "StealController" ascii wide nocase
        $s14 = "stealController" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4 or $s5 or $s6 or $s7 or $s8 or $s9 or $s10 or $s11 or $s12 or $s13 or $s14 or $s15 or $s16 or $s17 or $s18 or $s19 or $s20)
        )
}

rule Generic_FormBook {
    meta:
        author = "blade391off"
        description = "Detects FormBook stealer"
        threat_level = "high"
        category = "stealer"
        family = "FormBook"
    strings:
        $s1 = "FormBook" ascii wide nocase
        $s2 = "formbook" ascii wide nocase
        $s3 = "Form Book" ascii wide nocase
        $s4 = "form book" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_Azorult {
    meta:
        author = "blade391off"
        description = "Detects Azorult stealer"
        threat_level = "high"
        category = "stealer"
        family = "Azorult"
    strings:
        $s1 = "Azorult" ascii wide nocase
        $s2 = "azorult" ascii wide nocase
        $s3 = "Azorult Stealer" ascii wide nocase
        $s4 = "azorult stealer" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}

rule Generic_Nanocore {
    meta:
        author = "blade391off"
        description = "Detects NanoCore RAT"
        threat_level = "high"
        category = "rat"
        family = "Nanocore"
    strings:
        $s1 = "Nanocore" ascii wide nocase
        $s2 = "nanocore" ascii wide nocase
        $s3 = "NanoCore" ascii wide nocase
        $s4 = "nanoCore" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "CreateProcess"
        $api3 = "InternetOpen"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("kernel32.dll", "CreateProcessA") and
             pe.imports("wininet.dll", "InternetOpenA"))
        )
}

rule Generic_Warzone {
    meta:
        author = "blade391off"
        description = "Detects Warzone RAT"
        threat_level = "high"
        category = "rat"
        family = "Warzone"
    strings:
        $s1 = "Warzone" ascii wide nocase
        $s2 = "warzone" ascii wide nocase
        $s3 = "War Zone" ascii wide nocase
        $s4 = "war zone" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "CreateProcess"
        $api3 = "InternetOpen"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("kernel32.dll", "CreateProcessA") and
             pe.imports("wininet.dll", "InternetOpenA"))
        )
}

rule Generic_RevengeRAT {
    meta:
        author = "blade391off"
        description = "Detects RevengeRAT"
        threat_level = "high"
        category = "rat"
        family = "RevengeRAT"
    strings:
        $s1 = "RevengeRAT" ascii wide nocase
        $s2 = "revengeRAT" ascii wide nocase
        $s3 = "revenge rat" ascii wide nocase
        $s4 = "RevengRAT" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "CreateProcess"
        $api3 = "InternetOpen"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("kernel32.dll", "CreateProcessA") and
             pe.imports("wininet.dll", "InternetOpenA"))
        )
}

rule Generic_TrickBot {
    meta:
        author = "blade391off"
        description = "Detects TrickBot banking trojan"
        threat_level = "high"
        category = "trojan"
        family = "TrickBot"
    strings:
        $s1 = "TrickBot" ascii wide nocase
        $s2 = "trickbot" ascii wide nocase
        $s3 = "Trick Bot" ascii wide nocase
        $s4 = "trick bot" ascii wide nocase
        $api1 = "RegSetValueEx"
        $api2 = "InternetOpen"
        $api3 = "CreateProcess"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            ($s1 or $s2 or $s3 or $s4) or
            (pe.imports("advapi32.dll", "RegSetValueExW") and
             pe.imports("wininet.dll", "InternetOpenA") and
             pe.imports("kernel32.dll", "CreateProcessA"))
        )
}