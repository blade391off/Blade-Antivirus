import "pe"

rule Suspicious_PowerShell_Download_Execute
{
    meta:
        author = "blade391off"
        description = "Detects PowerShell download-and-execute patterns"
        severity = "high"

    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "DownloadData" ascii wide nocase
        $iex = "IEX" ascii wide nocase
        $invoke = "Invoke-Expression" ascii wide nocase
        $hidden = "-WindowStyle Hidden" ascii wide nocase
        $enc = "-EncodedCommand" ascii wide nocase
        $bypass = "ExecutionPolicy Bypass" ascii wide nocase
        $net = "Net.WebClient" ascii wide nocase
        $wc = "New-Object System.Net.WebClient" ascii wide nocase

    condition:
        2 of ($dl*, $iex, $invoke, $hidden, $enc, $bypass, $net, $wc)
}

rule Suspicious_VBS_WScript
{
    meta:
        author = "blade391off"
        description = "Detects suspicious VBS/WScript patterns"
        severity = "medium"

    strings:
        $ws = "WScript.Shell" ascii wide nocase
        $co = "CreateObject" ascii wide nocase
        $sh = "Shell.Application" ascii wide nocase
        $run = ".Run " ascii wide nocase
        $exec = "Exec(" ascii wide nocase
        $http = "MSXML2.XMLHTTP" ascii wide nocase
        $adodb = "ADODB.Stream" ascii wide nocase
        $env = "ExpandEnvironmentStrings" ascii wide nocase
        $reg = "RegWrite" ascii wide nocase

    condition:
        2 of ($ws, $co, $sh, $run, $exec, $http, $adodb, $env, $reg)
}

rule Suspicious_JS_Dropper
{
    meta:
        author = "blade391off"
        description = "Detects JavaScript dropper patterns"
        severity = "medium"

    strings:
        $adodb = "ADODB.Stream" ascii wide nocase
        $wsh = "WScript.Shell" ascii wide nocase
        $http = "MSXML2.XMLHTTP" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $exec = "WshShell.Run" ascii wide nocase
        $fromchar = "fromCharCode" ascii wide nocase
        $eval = "eval(" ascii wide nocase
        $active = "ActiveXObject" ascii wide nocase

    condition:
        2 of ($adodb, $wsh, $http, $save, $exec, $fromchar, $eval, $active)
}