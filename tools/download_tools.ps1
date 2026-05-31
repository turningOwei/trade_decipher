# Reverse Engineering Tools Downloader
param(
    [string]$DownloadDir = "D:\trade\tools_download",
    [string]$GhidraDir = "D:\trade\ghidra",
    [string]$X64dbgDir = "D:\trade\x64dbg",
    [string]$JdkDir = "C:\Program Files\Java\jdk-21"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "===== RE Tools Downloader =====" -ForegroundColor Cyan

# Create download directory
if (-not (Test-Path $DownloadDir)) {
    New-Item -ItemType Directory -Path $DownloadDir -Force | Out-Null
}

# Tool URLs (verified working)
$Urls = @{
    JDK = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.3%2B9/OpenJDK21U-jdk_x64_windows_hotspot_21.0.3_9.zip"
    Ghidra = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.0.4_build/ghidra_12.0.4_PUBLIC_20260303.zip"
    X64dbg = "https://github.com/x64dbg/x64dbg/releases/download/2026.04.20/snapshot_2026-04-20_19-04.zip"
}

# Download function using curl.exe (not PowerShell alias)
function Download-File {
    param($Url, $OutFile, $Name)

    Write-Host "Downloading: $Name" -ForegroundColor Yellow
    Write-Host "  URL: $Url"

    if (Test-Path $OutFile) {
        $Size = [math]::Round((Get-Item $OutFile).Length / 1MB, 2)
        Write-Host "  Already exists ($Size MB)" -ForegroundColor Green
        return $true
    }

    # Use curl.exe directly (Windows includes it since Win10 1803)
    $CurlExe = "curl.exe"

    try {
        # -L follow redirects, -o output file, -s silent, --progress-bar shows progress
        $Process = Start-Process -FilePath $CurlExe -ArgumentList "-L", "-o", $OutFile, "-#", $Url -NoNewWindow -Wait -PassThru

        if ($Process.ExitCode -eq 0 -and (Test-Path $OutFile)) {
            $Size = [math]::Round((Get-Item $OutFile).Length / 1MB, 2)
            Write-Host "  Done: $Size MB" -ForegroundColor Green
            return $true
        }
        Write-Host "  Failed: exit code $($Process.ExitCode)" -ForegroundColor Red
        return $false
    }
    catch {
        Write-Host "  Failed: $_" -ForegroundColor Red
        return $false
    }
}

# Download all
$JdkZip = Join-Path $DownloadDir "openjdk-21.zip"
$GhidraZip = Join-Path $DownloadDir "ghidra.zip"
$X64dbgZip = Join-Path $DownloadDir "x64dbg.zip"

Write-Host ""
Download-File -Url $Urls.JDK -OutFile $JdkZip -Name "Adoptium JDK 21.0.3 (~200MB)"
Download-File -Url $Urls.Ghidra -OutFile $GhidraZip -Name "Ghidra 12.0.4 (~300MB)"
Download-File -Url $Urls.X64dbg -OutFile $X64dbgZip -Name "x64dbg snapshot (~50MB)"

# Extract function
function Extract-Zip {
    param($ZipFile, $DestDir, $Name)

    Write-Host "Extracting: $Name" -ForegroundColor Yellow
    Write-Host "  ZIP: $ZipFile"
    Write-Host "  To: $DestDir"

    if (Test-Path $DestDir) {
        Write-Host "  Already exists, skipping" -ForegroundColor Green
        return $false
    }

    try {
        Expand-Archive -Path $ZipFile -DestinationPath $DestDir -Force
        Write-Host "  Done" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "  Failed: $_" -ForegroundColor Red
        return $false
    }
}

# Install
Write-Host ""
Write-Host "===== Installing =====" -ForegroundColor Cyan

# JDK
if (Test-Path $JdkZip) {
    $TempDir = Join-Path $DownloadDir "temp_jdk"
    if (-not (Test-Path $JdkDir)) {
        Extract-Zip -ZipFile $JdkZip -DestDir $TempDir -Name "JDK"

        $JdkInner = Get-ChildItem -Path $TempDir -Directory | Where-Object { $_.Name -like "jdk-21*" } | Select-Object -First 1
        if ($JdkInner) {
            $Parent = Split-Path $JdkDir -Parent
            if (-not (Test-Path $Parent)) {
                New-Item -ItemType Directory -Path $Parent -Force | Out-Null
            }
            Move-Item -Path $JdkInner.FullName -Destination $JdkDir -Force
            Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "JDK 21: $JdkDir" -ForegroundColor Green
        }
    }
}

# Ghidra
if (Test-Path $GhidraZip) {
    $TempDir = Join-Path $DownloadDir "temp_ghidra"
    if (-not (Test-Path $GhidraDir)) {
        Extract-Zip -ZipFile $GhidraZip -DestDir $TempDir -Name "Ghidra"

        $GhidraInner = Get-ChildItem -Path $TempDir -Directory | Select-Object -First 1
        if ($GhidraInner) {
            Move-Item -Path $GhidraInner.FullName -Destination $GhidraDir -Force
            Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "Ghidra: $GhidraDir" -ForegroundColor Green
        }
    }
}

# x64dbg
if (Test-Path $X64dbgZip) {
    if (-not (Test-Path $X64dbgDir)) {
        Extract-Zip -ZipFile $X64dbgZip -DestDir $X64dbgDir -Name "x64dbg"
    }
}

# JAVA_HOME
Write-Host ""
Write-Host "===== Environment =====" -ForegroundColor Cyan

if (Test-Path $JdkDir) {
    Write-Host "Setting JAVA_HOME..." -ForegroundColor Yellow

    try {
        [Environment]::SetEnvironmentVariable("JAVA_HOME", $JdkDir, "Machine")
        $Path = [Environment]::GetEnvironmentVariable("Path", "Machine")
        $JdkBin = "$JdkDir\bin"
        if (-not $Path.Contains($JdkBin)) {
            [Environment]::SetEnvironmentVariable("Path", "$Path;$JdkBin", "Machine")
        }
        Write-Host "JAVA_HOME set (system)" -ForegroundColor Green
    }
    catch {
        [Environment]::SetEnvironmentVariable("JAVA_HOME", $JdkDir, "User")
        $Path = [Environment]::GetEnvironmentVariable("Path", "User")
        $JdkBin = "$JdkDir\bin"
        if (-not $Path.Contains($JdkBin)) {
            [Environment]::SetEnvironmentVariable("Path", "$Path;$JdkBin", "User")
        }
        Write-Host "JAVA_HOME set (user)" -ForegroundColor Green
    }
}

# Verify
Write-Host ""
Write-Host "===== Verify =====" -ForegroundColor Cyan

if (Test-Path "$JdkDir\bin\java.exe") {
    Write-Host "JDK 21:" -ForegroundColor Yellow
    & "$JdkDir\bin\java.exe" -version 2>&1 | ForEach-Object { Write-Host "  $_" }
}

if (Test-Path "$GhidraDir\ghidraRun.bat") {
    Write-Host "Ghidra: OK" -ForegroundColor Green
}

if (Test-Path "$X64dbgDir\x64dbg.exe" -or (Test-Path "$X64dbgDir\release\x64dbg.exe")) {
    Write-Host "x64dbg: OK" -ForegroundColor Green
}

Write-Host ""
Write-Host "===== Done =====" -ForegroundColor Cyan