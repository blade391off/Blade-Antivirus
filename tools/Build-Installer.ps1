[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$ZipPath = "",
    [string]$OutPath = "",
    [switch]$Sign,
    [string]$PfxPath = "",
    [string]$PfxPassword = "blade",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($scriptDir)) {
        $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $RepoRoot = Split-Path -Parent $scriptDir
    if ([string]::IsNullOrWhiteSpace($RepoRoot)) { $RepoRoot = (Get-Location).Path }
}

if ([string]::IsNullOrWhiteSpace($ZipPath)) {
    $ZipPath = Join-Path $RepoRoot "BladeAntivirus-1.5.zip"
}
if ([string]::IsNullOrWhiteSpace($OutPath)) {
    $OutPath = Join-Path $RepoRoot "BladeAntivirus-Installer.exe"
}
if ([string]::IsNullOrWhiteSpace($PfxPath)) {
    $PfxPath = Join-Path $RepoRoot "blade_sign.pfx"
}

if (-not (Test-Path -LiteralPath $ZipPath)) {
    throw "Payload zip not found: $ZipPath"
}

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path -LiteralPath $csc)) {
    $csc = (Get-ChildItem "C:\Windows\Microsoft.NET\Framework*\v4*\csc.exe" -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName)
}
if ([string]::IsNullOrWhiteSpace($csc) -or -not (Test-Path -LiteralPath $csc)) {
    throw "csc.exe (.NET Framework v4.x) not found."
}

$manifestPath = Join-Path $RepoRoot "installer.manifest"
$iconPath = Join-Path $RepoRoot "logo.ico"
$srcPath = Join-Path $RepoRoot "installer.cs"
$zipName = [System.IO.Path]::GetFileName($ZipPath)
# installer.cs embeds under the fixed logical name "BladeAntivirus-1.5.zip".
$resourceArg = '{0},BladeAntivirus-1.5.zip' -f $ZipPath

$args = @(
    "/nologo",
    "/target:winexe",
    "/platform:anycpu",
    "/optimize+",
    "/win32manifest:$manifestPath",
    "/out:$OutPath",
    "/resource:$resourceArg",
    "/reference:System.dll",
    "/reference:System.Core.dll",
    "/reference:System.Windows.Forms.dll",
    "/reference:Microsoft.CSharp.dll"
)
if (Test-Path -LiteralPath $iconPath) {
    $args += "/win32icon:$iconPath"
}
$args += $srcPath

Write-Host "Compiling installer with $csc ..."
& $csc @args
if ($LASTEXITCODE -ne 0) {
    throw "csc.exe failed with exit code $LASTEXITCODE"
}

# Verify embedded resource bytes match the zip on disk byte-for-byte.
$asm = [System.Reflection.Assembly]::LoadFrom($OutPath)
$stream = $asm.GetManifestResourceStream("BladeAntivirus-1.5.zip")
if ($null -eq $stream) {
    throw "Embedded resource 'BladeAntivirus-1.5.zip' not found in compiled installer."
}
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $embeddedHash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLowerInvariant()
} finally {
    $sha.Dispose()
    $stream.Dispose()
}
$diskHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($embeddedHash -ne $diskHash) {
    throw "Embedded zip SHA-256 ($embeddedHash) does not match disk zip ($diskHash)."
}
Write-Host "Embedded zip SHA-256 verified: $embeddedHash"

# Verify embedded RT_MANIFEST contains requireAdministrator via Windows API.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ManifestReader {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr FindResource(IntPtr hModule, IntPtr lpName, IntPtr lpType);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr LockResource(IntPtr hResData);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool FreeLibrary(IntPtr hModule);
}
"@
$LOAD_LIBRARY_AS_DATAFILE = 0x00000002
$hMod = [ManifestReader]::LoadLibraryEx($OutPath, [IntPtr]::Zero, [uint32]$LOAD_LIBRARY_AS_DATAFILE)
if ($hMod -eq [IntPtr]::Zero) { throw "LoadLibraryEx failed for manifest check." }
try {
    $hRes = [ManifestReader]::FindResource($hMod, [IntPtr]1, [IntPtr]24)
    if ($hRes -eq [IntPtr]::Zero) { throw "RT_MANIFEST not embedded in installer." }
    $size = [ManifestReader]::SizeofResource($hMod, $hRes)
    $hData = [ManifestReader]::LoadResource($hMod, $hRes)
    $ptr = [ManifestReader]::LockResource($hData)
    $bytes = New-Object byte[] $size
    [System.Runtime.InteropServices.Marshal]::Copy($ptr, $bytes, 0, [int]$size)
    $xml = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($xml -notmatch 'requireAdministrator') {
        throw "Embedded manifest does not require administrator: $xml"
    }
    Write-Host "Embedded manifest verified: requireAdministrator."
} finally {
    [void][ManifestReader]::FreeLibrary($hMod)
}

if ($Sign) {
    $signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
    if (-not (Test-Path -LiteralPath $signtool)) {
        $signtool = (Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
                     Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName)
    }
    if (-not (Test-Path -LiteralPath $signtool)) {
        throw "signtool.exe not found."
    }
    & $signtool sign /f $PfxPath /p $PfxPassword /fd SHA256 /tr $TimestampUrl /td SHA256 $OutPath
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed with exit code $LASTEXITCODE"
    }
    $sigInfo = Get-AuthenticodeSignature -FilePath $OutPath
    if ($null -eq $sigInfo.SignerCertificate -or $null -eq $sigInfo.TimeStamperCertificate) {
        throw "Installer signature or timestamp certificate is missing after signing."
    }
    Write-Host "Signed $OutPath (timestamped: $($sigInfo.TimeStamperCertificate.Subject))."
}

Write-Host "Installer ready: $OutPath"
