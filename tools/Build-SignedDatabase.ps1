[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$PfxPath = "",
    [string]$PfxPassword = "blade",
    [switch]$SkipDownload,
    [switch]$Publish,
    [string]$ReleaseTag = "database-latest",
    [string]$GitHubRepo = "blade391off/Blade-Antivirus"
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

if ([string]::IsNullOrWhiteSpace($PfxPath)) {
    $PfxPath = Join-Path $RepoRoot "blade_sign.pfx"
}
if (-not (Test-Path -LiteralPath $PfxPath)) {
    throw "Signing certificate not found: $PfxPath"
}

$dbDir = Join-Path $RepoRoot "database"
$hashesPath = Join-Path $dbDir "hashes.txt"
$sigPath = Join-Path $dbDir "hashes.txt.sig"
$urlTxtPath = Join-Path $dbDir "url.txt"
$versionPath = Join-Path $dbDir "version.json"

$eicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
$hexRegex = [regex]"[0-9a-fA-F]{64}"

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("blade-db-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $sourceFiles = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $hashesPath) { $sourceFiles.Add($hashesPath) }
    if (Test-Path -LiteralPath $urlTxtPath) { $sourceFiles.Add($urlTxtPath) }

    if (-not $SkipDownload) {
        $upstreamUrls = @(
            "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
            "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt"
        )
        foreach ($u in $upstreamUrls) {
            $dest = Join-Path $tempDir ([System.IO.Path]::GetFileName($u))
            Write-Host "Downloading $u ..."
            & curl.exe -fSL --retry 3 --connect-timeout 20 -o $dest $u
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dest)) {
                throw "Failed to download upstream feed: $u (curl exit $LASTEXITCODE)"
            }
            $sourceFiles.Add($dest)
        }
    }

    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $readCount = 0L

    foreach ($file in $sourceFiles) {
        Write-Host "Reading $file ..."
        foreach ($line in [System.IO.File]::ReadLines($file)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $m = $hexRegex.Match($line)
            if ($m.Success) {
                [void]$set.Add($m.Value.ToLowerInvariant())
                $readCount++
            }
        }
    }

    [void]$set.Add($eicarSha256)

    $sorted = New-Object string[] $set.Count
    $set.CopyTo($sorted)
    [Array]::Sort($sorted, [System.StringComparer]::Ordinal)

    Write-Host ("Collected {0} unique SHA-256 hashes (from {1} raw entries)." -f $sorted.Length, $readCount)

    $lf = "`n"
    $content = [string]::Join($lf, $sorted) + $lf
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($content)

    [System.IO.File]::WriteAllBytes($hashesPath, $bytes)

    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PfxPath, $PfxPassword, $flags)
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if ($null -eq $rsa) { throw "Private key unavailable in PFX." }
        try {
            $sig = $rsa.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                                 [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } finally {
            $rsa.Dispose()
        }

        $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        if ($null -eq $pub) { throw "Public key unavailable in PFX." }
        try {
            $ok = $pub.VerifyData($bytes, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                                  [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            if (-not $ok) { throw "Self-verification of the generated signature failed!" }
        } finally {
            $pub.Dispose()
        }
    } finally {
        $cert.Dispose()
    }

    [System.IO.File]::WriteAllBytes($sigPath, $sig)

    $fileSha = [System.Security.Cryptography.SHA256]::Create()
    try { $fileHashHex = ([BitConverter]::ToString($fileSha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $fileSha.Dispose() }

    $meta = [ordered]@{
        version     = (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmss")
        updatedAt   = (Get-Date).ToUniversalTime().ToString("o")
        hashCount   = $sorted.Length
        sha256      = $fileHashHex
        signature   = "hashes.txt.sig (RSA-2048 PKCS#1 v1.5 / SHA-256 detached)"
    } | ConvertTo-Json
    [System.IO.File]::WriteAllText($versionPath, $meta + "`n", $utf8NoBom)

    Write-Host ("Wrote {0} ({1:N0} bytes, {2} hashes)." -f $hashesPath, $bytes.Length, $sorted.Length)
    Write-Host ("Wrote {0} ({1} bytes). Signature verified: OK." -f $sigPath, $sig.Length)

    if ($Publish) {
        $gh = Get-Command gh -ErrorAction SilentlyContinue
        if ($null -eq $gh) {
            throw "GitHub CLI (gh) is required for -Publish. Alternatively create release '$ReleaseTag' manually and upload database/hashes.txt and database/hashes.txt.sig."
        }
        & gh release view $ReleaseTag --repo $GitHubRepo *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Creating GitHub release $ReleaseTag in $GitHubRepo ..."
            & gh release create $ReleaseTag --repo $GitHubRepo --title "Signed Hash Database" --notes "Signed offline SHA-256 hash database for BladeAntivirus (hashes.txt + hashes.txt.sig)." --latest=false
            if ($LASTEXITCODE -ne 0) { throw "gh release create failed." }
        }
        & gh release upload $ReleaseTag $hashesPath $sigPath --clobber --repo $GitHubRepo
        if ($LASTEXITCODE -ne 0) { throw "gh release upload failed." }
        Write-Host "Published signed database to release $ReleaseTag."
    }
}
finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
