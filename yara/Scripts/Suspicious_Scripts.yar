// ============================================================================
// Script and macro detection rules with minimal false positives.
// ============================================================================

rule Suspicious_PowerShell_Obfuscated
{
    meta:
        author = "blade391off"
        description = "Detects obfuscated PowerShell commands"
        severity = "high"
        category = "script"

    strings:
        $enc = "-enc" ascii wide nocase
        $encoded = "-EncodedCommand" ascii wide nocase
        $bypass = "ExecutionPolicy Bypass" ascii wide nocase
        $hidden = "-WindowStyle Hidden" ascii wide nocase
        $iex = "IEX" ascii wide
        $invoke = "Invoke-Expression" ascii wide nocase
        $download = "DownloadString" ascii wide nocase
        $download2 = "DownloadFile" ascii wide nocase
        $webclient = "Net.WebClient" ascii wide nocase
        $frombase64 = "FromBase64String" ascii wide nocase
        $char = "[char]" ascii wide nocase
        $join = "-join" ascii wide nocase

    condition:
        3 of ($enc, $encoded, $bypass, $hidden, $iex, $invoke, $download, $download2, $webclient, $frombase64, $char, $join)
}

rule Suspicious_Office_Macro
{
    meta:
        author = "blade391off"
        description = "Detects suspicious Office macro patterns"
        severity = "high"
        category = "macro"

    strings:
        $auto1 = "Auto_Open" ascii wide nocase
        $auto2 = "AutoOpen" ascii wide nocase
        $auto3 = "Document_Open" ascii wide nocase
        $auto4 = "Workbook_Open" ascii wide nocase
        $shell = "Shell(" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $powershell = "powershell" ascii wide nocase
        $cmd = "cmd.exe" ascii wide nocase
        $createobj = "CreateObject" ascii wide nocase
        $environ = "Environ(" ascii wide nocase

    condition:
        2 of ($auto*) and 2 of ($shell, $wscript, $powershell, $cmd, $createobj, $environ)
}

rule Suspicious_VBS_Dropper
{
    meta:
        author = "blade391off"
        description = "Detects VBS dropper patterns"
        severity = "high"
        category = "script"

    strings:
        $adodb = "ADODB.Stream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $http = "MSXML2.XMLHTTP" ascii wide nocase
        $wsh = "WScript.Shell" ascii wide nocase
        $run = ".Run " ascii wide nocase
        $exec = "Exec(" ascii wide nocase
        $createobj = "CreateObject" ascii wide nocase
        $fromchar = "Chr(" ascii wide nocase

    condition:
        3 of ($adodb, $save, $http, $wsh, $run, $exec, $createobj, $fromchar)
}

rule Suspicious_JS_Obfuscated
{
    meta:
        author = "blade391off"
        description = "Detects obfuscated JavaScript"
        severity = "medium"
        category = "script"

    strings:
        $eval = "eval(" ascii wide nocase
        $unescape = "unescape(" ascii wide nocase
        $fromchar = "fromCharCode" ascii wide nocase
        $charat = "charAt" ascii wide nocase
        $split = ".split(" ascii wide nocase
        $join = ".join(" ascii wide nocase
        $replace = ".replace(" ascii wide nocase
        $activex = "ActiveXObject" ascii wide nocase
        $wsh = "WScript.Shell" ascii wide nocase

    condition:
        4 of ($eval, $unescape, $fromchar, $charat, $split, $join, $replace, $activex, $wsh)
}