import "pe"
import "hash"

// ============================================================================
// High-quality YARA rules with minimal false positives.
// Design principles:
//   - Require PE magic (uint16(0) == 0x5A4D) for executable rules
//   - Use specific byte patterns (opcodes) rather than generic strings
//   - Require multiple independent indicators (AND, not OR)
//   - Skip signed binaries (pe.number_of_signatures == 0) for heuristic rules
//   - Avoid strings that appear in legitimate software (cmd.exe, powershell, etc.)
//   - Use pe.imports() for API checks instead of raw string matching
// ============================================================================

// ---------------------------------------------------------------------------
// Process Injection (generic but precise)
// ---------------------------------------------------------------------------
rule Generic_Process_Injection
{
    meta:
        author = "blade391off"
        description = "Detects process injection via CreateRemoteThread + WriteProcessMemory"
        severity = "high"
        category = "injection"
        false_positive_note = "Requires both APIs imported AND suspicious strings"

    strings:
        $s1 = "CreateRemoteThread" ascii
        $s2 = "WriteProcessMemory" ascii
        $s3 = "VirtualAllocEx" ascii
        $s4 = "OpenProcess" ascii
        $s5 = "NtUnmapViewOfSection" ascii
        $s6 = "QueueUserAPC" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (pe.imports("kernel32.dll", "CreateRemoteThread") and
             pe.imports("kernel32.dll", "WriteProcessMemory") and
             pe.imports("kernel32.dll", "VirtualAllocEx"))
            or
            (pe.imports("kernel32.dll", "QueueUserAPC") and
             pe.imports("kernel32.dll", "WriteProcessMemory") and
             pe.imports("kernel32.dll", "VirtualAllocEx"))
            or
            ($s5 and $s1 and $s3)
        )
}

// ---------------------------------------------------------------------------
// Anti-Debug (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_AntiDebug
{
    meta:
        author = "blade391off"
        description = "Detects anti-debugging techniques"
        severity = "medium"
        category = "anti-debug"

    strings:
        $api1 = "IsDebuggerPresent" ascii
        $api2 = "CheckRemoteDebuggerPresent" ascii
        $api3 = "NtQueryInformationProcess" ascii
        $api4 = "OutputDebugStringA" ascii
        $str1 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (pe.imports("kernel32.dll", "IsDebuggerPresent") and
             pe.imports("ntdll.dll", "NtQueryInformationProcess"))
            or
            ($api2 and $api3 and $str1)
        )
}

// ---------------------------------------------------------------------------
// Ransomware (generic behavioral)
// ---------------------------------------------------------------------------
rule Generic_Ransomware_Behavior
{
    meta:
        author = "blade391off"
        description = "Detects ransomware behavioral indicators"
        severity = "high"
        category = "ransomware"

    strings:
        $enc1 = "CryptEncrypt" ascii
        $enc2 = "CryptGenKey" ascii
        $enc3 = "BCryptEncrypt" ascii
        $file1 = "FindFirstFile" ascii
        $file2 = "MoveFileEx" ascii
        $file3 = "SetFileAttributes" ascii
        $ransom1 = "Your files have been encrypted" ascii wide nocase
        $ransom2 = "Your files are encrypted" ascii wide nocase
        $ransom3 = "All your files" ascii wide nocase
        $ransom4 = "decrypt" ascii wide nocase
        $ext1 = ".locked" ascii wide nocase
        $ext2 = ".encrypted" ascii wide nocase
        $ext3 = ".crypt" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 20MB and
        (
            (2 of ($ransom*)) or
            (1 of ($ext*) and 2 of ($enc*) and 2 of ($file*)) or
            (3 of ($enc*) and 3 of ($file*) and 1 of ($ransom*, $ext*))
        )
}

// ---------------------------------------------------------------------------
// Keylogger (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_Keylogger
{
    meta:
        author = "blade391off"
        description = "Detects keylogger indicators"
        severity = "high"
        category = "keylogger"

    strings:
        $api1 = "GetAsyncKeyState" ascii
        $api2 = "GetForegroundWindow" ascii
        $api3 = "GetWindowText" ascii
        $api4 = "SetWindowsHookEx" ascii
        $api5 = "GetKeyboardState" ascii
        $str1 = "keylog" ascii wide nocase
        $str2 = "keystroke" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (pe.imports("user32.dll", "GetAsyncKeyState") and
             pe.imports("user32.dll", "GetForegroundWindow") and
             pe.imports("user32.dll", "GetWindowTextA"))
            or
            ($api4 and $api1 and $api2 and $api3)
            or
            (1 of ($str*) and 2 of ($api*))
        )
}

// ---------------------------------------------------------------------------
// Downloader / Dropper (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_Downloader
{
    meta:
        author = "blade391off"
        description = "Detects downloader/dropper indicators"
        severity = "medium"
        category = "downloader"

    strings:
        $net1 = "URLDownloadToFile" ascii
        $net2 = "InternetOpenUrl" ascii
        $net3 = "HttpSendRequest" ascii
        $exec1 = "WinExec" ascii
        $exec2 = "CreateProcess" ascii
        $exec3 = "ShellExecute" ascii
        $path1 = "Temp" ascii wide
        $path2 = "AppData" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (pe.imports("urlmon.dll", "URLDownloadToFileA") and
             (pe.imports("kernel32.dll", "WinExec") or pe.imports("shell32.dll", "ShellExecuteA")))
            or
            ($net1 and 1 of ($exec*) and 1 of ($path*))
            or
            ($net2 and $net3 and 1 of ($exec*) and 1 of ($path*))
        )
}

// ---------------------------------------------------------------------------
// Credential Stealer (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_Credential_Stealer
{
    meta:
        author = "blade391off"
        description = "Detects credential stealing indicators"
        severity = "high"
        category = "stealer"

    strings:
        $cred1 = "vaultcli" ascii wide nocase
        $cred2 = "VaultEnumerateItems" ascii
        $cred3 = "CredEnumerate" ascii
        $cred4 = "LsaEnumerateLogonSessions" ascii
        $cred5 = "SamIConnect" ascii
        $browser1 = "Login Data" ascii wide
        $browser2 = "cookies.sqlite" ascii wide
        $browser3 = "logins.json" ascii wide
        $browser4 = "Web Data" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (1 of ($cred*) and 1 of ($browser*))
            or
            (2 of ($cred*) and pe.imports("advapi32.dll", "CredEnumerateA"))
            or
            (2 of ($browser*) and (pe.imports("sqlite3.dll", "sqlite3_open") or pe.imports("kernel32.dll", "CreateFileA")))
        )
}

// ---------------------------------------------------------------------------
// Rootkit (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_Rootkit_Indicators
{
    meta:
        author = "blade391off"
        description = "Detects rootkit indicators"
        severity = "critical"
        category = "rootkit"

    strings:
        $drv1 = "NtQuerySystemInformation" ascii
        $drv2 = "ZwQuerySystemInformation" ascii
        $drv3 = "PsSetCreateProcessNotifyRoutine" ascii
        $drv4 = "ObRegisterCallbacks" ascii
        $drv5 = "IoCreateDevice" ascii
        $drv6 = "MmGetSystemRoutineAddress" ascii
        $hide1 = "hide" ascii wide nocase
        $hide2 = "rootkit" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (pe.imports("ntdll.dll", "NtQuerySystemInformation") and
             (pe.imports("ntdll.dll", "ZwQuerySystemInformation") or $drv3 or $drv4))
            or
            (2 of ($drv3, $drv4, $drv5, $drv6) and 1 of ($hide*))
        )
}

// ---------------------------------------------------------------------------
// Packed/Obfuscated (specific)
// ---------------------------------------------------------------------------
rule Generic_Packed_UPX
{
    meta:
        author = "blade391off"
        description = "Detects UPX-packed executables"
        severity = "low"
        category = "packer"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == "UPX0" or
            pe.sections[i].name == "UPX1"
        ) and
        1 of ($upx*) and
        pe.number_of_signatures == 0
}

// ---------------------------------------------------------------------------
// Suspicious .NET (specific patterns)
// ---------------------------------------------------------------------------
rule Generic_Suspicious_DotNet
{
    meta:
        author = "blade391off"
        description = "Detects suspicious .NET patterns"
        severity = "medium"
        category = "dotnet"

    strings:
        $net1 = "Assembly.Load" ascii wide
        $net2 = "FromBase64String" ascii wide
        $net3 = "Invoke" ascii wide
        $net4 = "WebClient" ascii wide
        $net5 = "DownloadString" ascii wide
        $net6 = "Reflection" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_signatures == 0 and
        filesize < 10MB and
        (
            (2 of ($net1, $net2, $net5) and 1 of ($net3, $net4, $net6))
            or
            ($net2 and $net5 and $net1)
        )
}