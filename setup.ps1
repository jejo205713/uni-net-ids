# UniNetGuard-IDS // Aura-IDS
# Windows Setup & Dependency Installer
#
# Handles: Python, Npcap, virtual environment, dependencies,
#          ML model training, raw socket capability, and network interface.
#
# Usage:
#   Normal (recommended):
#     .\setup.ps1
#
#   With admin privileges (enables full packet capture):
#     .\setup.ps1 -WithAdmin
#
#   Skip Npcap check (if you only want to test simulation mode):
#     .\setup.ps1 -SkipNpcap
#
#   Verbose mode (show all output):
#     .\setup.ps1 -Verbose

param(
    [switch]$WithAdmin,
    [switch]$SkipNpcap,
    [switch]$SkipTrain,      # Skip ML training (if model already exists)
    [switch]$VerboseOutput
)

$ErrorActionPreference = "Continue"
if (-not $VerboseOutput) { $VerbosePreference = "SilentlyContinue" }

$HOST.UI.RawUI.WindowTitle = "UniNetGuard-IDS // Aura-IDS Setup"

# ─────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────

function Write-Banner {
    param([string]$msg)
    Write-Host ""
    Write-Host ("  " + "=" * 58) -ForegroundColor Cyan
    Write-Host ("  " + $msg) -ForegroundColor White
    Write-Host ("  " + "=" * 58) -ForegroundColor Cyan
    Write-Host ""
}

function Write-Step {
    param([int]$num, [int]$total, [string]$msg)
    Write-Host ""
    Write-Host ("  [$num/$total] " + $msg) -ForegroundColor Yellow
}

function Write-Success { param([string]$msg) Write-Host ("    [OK] " + $msg) -ForegroundColor Green }
function Write-Warn    { param([string]$msg) Write-Host ("    [WARN] " + $msg) -ForegroundColor Yellow }
function Write-Fail   { param([string]$msg) Write-Host ("    [FAIL] " + $msg) -ForegroundColor Red }
function Write-Info   { param([string]$msg) Write-Host ("    " + $msg) -ForegroundColor Gray }

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $prin = [Security.Principal.WindowsPrincipal]$id
        return $prin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-PythonPath {
    # Search common Windows Python install locations
    $candidates = @(
        # On PATH
        "python",
        "python3",
        "py",
        # User installs (most common on modern Windows)
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
        # System-wide installs
        "$env:ProgramFiles\Python313\python.exe",
        "$env:ProgramFiles\Python312\python.exe",
        "$env:ProgramFiles\Python311\python.exe",
        "$env:ProgramFiles\Python310\python.exe",
        # 32-bit on 64-bit Windows
        "${env:ProgramFiles(x86)}\Python313\python.exe",
        "${env:ProgramFiles(x86)}\Python312\python.exe",
        "${env:ProgramFiles(x86)}\Python311\python.exe",
        "${env:ProgramFiles(x86)}\Python310\python.exe",
        # Common manual installs
        "C:\Python313\python.exe",
        "C:\Python312\python.exe",
        "C:\Python311\python.exe",
        "C:\Python310\python.exe"
    )

    foreach ($p in $candidates) {
        try {
            if ((Test-Path $p) -or (Get-Command $p -ErrorAction SilentlyContinue)) {
                $ver = & $p --version 2>&1 | Out-String
                if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3\.([0-9]+)") {
                    $minor = [int]$matches[1]
                    # Accept Python 3.9+ (Python 3.9 is minimum for all modern packages)
                    if ($minor -ge 9) {
                        $cleanVer = $ver.Trim()
                        return @{ Path = $p; Version = $cleanVer }
                    }
                }
            }
        } catch { continue }
    }
    return $null
}

function Get-NpcapInfo {
    $paths = @(
        "$env:ProgramFiles\Npcap",
        "${env:ProgramFiles(x86)}\Npcap",
        "C:\Program Files\Npcap",
        "C:\Program Files (x86)\Npcap"
    )
    foreach ($path in $paths) {
        if (Test-Path "$path\npcap.dll") {
            $ver = $null
            try {
                $ver = (Get-Item "$path\npcap.dll" -ErrorAction SilentlyContinue).VersionInfo.FileVersion
            } catch { }
            return @{ Path = $path; Version = if ($ver) { $ver } else { "unknown" } }
        }
    }
    return $null
}

function Get-NpcapServiceStatus {
    try {
        $svc = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
        if ($svc) { return $svc.Status.ToString() }
        # Try by display name
        $svc = Get-Service -DisplayName "*Npcap*" -ErrorAction SilentlyContinue
        if ($svc) { return $svc.Status.ToString() }
    } catch { }
    return $null
}

function Test-NpcapWinPcapMode {
    try {
        # Method 1: Check for wpcap.dll in Npcap install directory
        $npcapPaths = @("$env:ProgramFiles\Npcap", "${env:ProgramFiles(x86)}\Npcap")
        foreach ($path in $npcapPaths) {
            if (Test-Path "$path\wpcap.dll") {
                return $true
            }
        }
        # Method 2: Check System32/SysWOW64 for wpcap.dll (WinPcap compat layer from Npcap)
        if ((Test-Path "$env:SystemRoot\System32\wpcap.dll") -or
            (Test-Path "$env:SystemRoot\SysWOW64\wpcap.dll")) {
            return $true
        }
        # Method 3: Check registry for WinPcap API mode flag
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\npcap\Parameters"
        if (Test-Path $regPath) {
            $val = Get-ItemProperty -Path $regPath -Name "WinPcapCompatible" -ErrorAction SilentlyContinue
            if ($val -and $val.WinPcapCompatible -eq 1) {
                return $true
            }
        }
    } catch { }
    return $false
}

function Get-NetworkInterfaces {
    $result = @()
    try {
        $adapters = Get-NetAdapter | Where-Object {
            $_.Status -eq "Up" -and
            $_.InterfaceDescription -notmatch "Loopback|isatap|Teredo|Bluetooth"
        }
        foreach ($adapter in $adapters) {
            $result += [PSCustomObject]@{
                Name        = $adapter.Name
                Interface   = $adapter.InterfaceDescription
                MacAddress  = $adapter.MacAddress
                Status      = $adapter.Status
                Speed       = $adapter.LinkSpeed
            }
        }
    } catch { }
    return $result
}

function Write-NpcapInstallGuide {
    Write-Host ""
    Write-Host "  +========================================================+" -ForegroundColor Yellow
    Write-Host "  |           Npcap Installation Required                 |" -ForegroundColor Yellow
    Write-Host "  +========================================================+" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  1. Download Npcap from:" -ForegroundColor White
    Write-Host "     https://npcap.com/#download" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  2. Run the Npcap installer AS ADMINISTRATOR" -ForegroundColor White
    Write-Host ""
    Write-Host "  3. During installation, make sure to CHECK:" -ForegroundColor White
    Write-Host "     [*] Install Npcap SDK" -ForegroundColor Cyan
    Write-Host "     [*] WinPcap API-compatible Mode (REQUIRED)" -ForegroundColor Cyan
    Write-Host "         Without this, Scapy CANNOT capture packets!" -ForegroundColor Yellow
    Write-Host "     [ ] Restrict Npcap driver upgrade (safe to uncheck)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  4. REBOOT your PC after installation" -ForegroundColor White
    Write-Host "     (The Npcap driver only loads after a reboot)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  5. Re-run this setup script after reboot." -ForegroundColor White
    Write-Host ""
    $dl = Read-Host "  Open Npcap download page now? (y/n, default=y)"
    if ($dl -ne "n") {
        Start-Process "https://npcap.com/#download"
    }
}

function Write-NpcapWinPcapWarning {
    Write-Host ""
    Write-Warn "Npcap is installed, but WinPcap API-compatible mode may NOT be enabled!"
    Write-Host "  This mode is REQUIRED for Scapy to capture packets on Windows." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  To fix:" -ForegroundColor White
    Write-Host "  1. Open 'Add or Remove Programs'" -ForegroundColor Gray
    Write-Host "  2. Find 'Npcap' and click Change/Uninstall" -ForegroundColor Gray
    Write-Host "  3. Re-run installer and CHECK 'WinPcap API-compatible Mode'" -ForegroundColor Gray
    Write-Host "     https://npcap.com/#download" -ForegroundColor Cyan
    Write-Host ""
    $svc = Get-NpcapServiceStatus
    if ($svc -eq "Running") {
        Write-Success "Npcap service is running."
    } elseif ($null -ne $svc) {
        Write-Warn "Npcap service status: $svc (should be Running)"
    } else {
        Write-Warn "Could not determine Npcap service status."
    }
}

function Start-ReRunAsAdmin {
    if (-not (Test-IsAdmin)) {
        Write-Host ""
        Write-Host "  Re-launching with Administrator privileges..." -ForegroundColor Cyan
        Write-Host ""
        $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { Join-Path (Get-Location) "setup.ps1" }
        $psArgs = @(
            "-ExecutionPolicy", "Bypass",
            "-NoExit",
            "-Command",
            "cd '$((Get-Location).Path)'; .\setup.ps1"
        )
        if ($WithAdmin)   { $psArgs += "-WithAdmin" }
        if ($SkipNpcap)   { $psArgs += "-SkipNpcap" }
        if ($SkipTrain)   { $psArgs += "-SkipTrain" }
        if ($VerboseOutput) { $psArgs += "-VerboseOutput" }
        Start-Process powershell.exe -ArgumentList $psArgs -Verb RunAs
        exit 0
    }
}

function New-Venv {
    param([string]$Path, [string]$Python)

    Write-Info "Checking for existing virtual environment..."
    if (Test-Path $Path) {
        Write-Info "Removing existing virtual environment: $Path"
        Remove-Item $Path -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Info "Creating virtual environment at: $Path"
    Write-Info "Running: $Python -m venv $Path"

    $output = & $Python -m venv $Path 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  venv output: $output" -ForegroundColor Gray
        throw "Failed to create virtual environment. Exit code: $LASTEXITCODE"
    }

    Write-Success "Virtual environment created: $Path"
    return Join-Path $Path "Scripts\python.exe"
}

function Invoke-PipInstall {
    param([string]$Python, [string]$ReqFile)

    Write-Info "Installing dependencies from: $ReqFile"
    Write-Info "Running: pip install -r requirements.txt (this may take a few minutes)..."

    # First upgrade pip
    Write-Info "Upgrading pip..."
    & $Python -m pip install --upgrade pip --quiet --no-warn-script-location 2>&1 | Out-Null

    # Then install requirements
    $exitCode = 0
    $output = & $Python -m pip install -r $ReqFile --no-warn-script-location 2>&1 | Out-String
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        Write-Host "  pip install output (last 30 lines):" -ForegroundColor Gray
        $output -split "`n" | Select-Object -Last 30 | ForEach-Object {
            Write-Host "    $_" -ForegroundColor Gray
        }
        throw "pip install failed with exit code: $exitCode"
    }
    Write-Success "Dependencies installed"
}

function New-DesktopShortcut {
    param([string]$VenvPath)

    $desktop = [Environment]::GetFolderPath("Desktop")
    $shortcutPath = Join-Path $desktop "Aura-IDS (UniNetGuard).lnk"
    $projectDir = (Get-Location).Path

    # Build a cmd command that cd's to the project, activates venv, runs the app
    $cmdLine = "cmd /c cd /d `"$projectDir`" && .\`"$VenvPath\Scripts\Activate.ps1`" && python run.py && pause"

    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $shortcut = $WshShell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = "cmd.exe"
        $shortcut.Arguments = "/c $cmdLine"
        $shortcut.Description = "UniNetGuard-IDS // Aura-IDS Dashboard"
        $shortcut.WorkingDirectory = $projectDir
        $shortcut.Save()
        Write-Success "Desktop shortcut created: $shortcutPath"
    } catch {
        Write-Warn "Could not create desktop shortcut: $_"
    }
}

function Add-WindowsDefenderExclusion {
    $folder = (Get-Location).Path
    try {
        $current = Get-MpPreference -ErrorAction SilentlyContinue
        if ($null -ne $current -and ($current.ExclusionPath -contains $folder)) {
            Write-Info "Windows Defender exclusion already set"
            return
        }
        Add-MpPreference -ExclusionPath $folder -ErrorAction Stop | Out-Null
        Write-Success "Added Windows Defender exclusion for: $folder"
    } catch {
        Write-Info "Could not add Defender exclusion (admin may be needed): $_"
    }
}

function Write-FirewallRule {
    try {
        $ruleName = "UniNetGuard-IDS-Aura-IDS-5050"
        $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-NetFirewallRule -DisplayName $ruleName `
                -Direction Inbound -Protocol TCP -LocalPort 5050 `
                -Action Allow -Profile Any -ErrorAction Stop | Out-Null
            Write-Success "Firewall rule created: allow TCP 5050"
        } else {
            Write-Info "Firewall rule already exists"
        }
    } catch {
        Write-Info "Could not create firewall rule (admin may be needed): $_"
    }
}

# ─────────────────────────────────────────────────────────
# PRE-FLIGHT: Re-launch as admin if -WithAdmin flag is set
# ─────────────────────────────────────────────────────────
if ($WithAdmin) {
    Start-ReRunAsAdmin
}

# ─────────────────────────────────────────────────────────
# MAIN SETUP
# ─────────────────────────────────────────────────────────
Write-Banner "UniNetGuard-IDS  //  Aura-IDS  |  Windows Setup"

Write-Host "  Platform:   Windows" -ForegroundColor Gray
Write-Host "  Admin:      $(if (Test-IsAdmin) { 'YES' } else { 'NO' })" -ForegroundColor $(if (Test-IsAdmin) { 'Green' } else { 'Yellow' })
Write-Host "  Location:   $(Get-Location)" -ForegroundColor Gray
Write-Host ""

$STEP = 1
$TOTAL = 9

# ── Step 1: Check / Install Python ──────────────────────────
Write-Step $STEP $TOTAL "Checking Python installation..."
$STEP++

$py = Get-PythonPath
if (-not $py) {
    Write-Fail "Python 3.9+ not found."
    Write-Host ""
    Write-Host "  Please download Python from:" -ForegroundColor White
    Write-Host "    https://www.python.org/downloads/" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  IMPORTANT: During the installer, CHECK:" -ForegroundColor White
    Write-Host "    [*] Add Python to PATH" -ForegroundColor Cyan
    Write-Host "    [*] Install pip" -ForegroundColor Cyan
    Write-Host "    [*] Install for all users" -ForegroundColor Gray
    Write-Host ""
    $dl = Read-Host "  Open Python download page now? (y/n, default=y)"
    if ($dl -ne "n") {
        Start-Process "https://www.python.org/downloads/"
    }
    Write-Host ""
    Write-Host "  After installing Python, re-run this script." -ForegroundColor Yellow
    exit 1
}
Write-Success "Found: $($py.Path)"
Write-Info "Version: $($py.Version)"

# Verify pip works
try {
    $pipVer = & $py.Path -m pip --version 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Write-Info "pip: $($pipVer.Trim())"
    } else {
        Write-Warn "pip check failed — you may need to reinstall Python"
    }
} catch {
    Write-Warn "Could not run pip: $_"
}

# ── Step 2: Check / Install Npcap ────────────────────────────
Write-Step $STEP $TOTAL "Checking Npcap installation..."
$STEP++

if (-not $SkipNpcap) {
    $npcap = Get-NpcapInfo
    if (-not $npcap) {
        Write-Fail "Npcap is NOT installed."
        Write-NpcapInstallGuide
        Write-Host ""
        Write-Host "  After installing Npcap and rebooting, run this script again." -ForegroundColor Yellow
        exit 1
    }
    Write-Success "Npcap found at: $($npcap.Path)"
    Write-Info "Version: $($npcap.Version)"

    # Check service
    $svcStatus = Get-NpcapServiceStatus
    if ($svcStatus -eq "Running") {
        Write-Success "Npcap service: Running"
    } elseif ($null -ne $svcStatus) {
        Write-Warn "Npcap service status: $svcStatus (should be Running)"
        Write-Info "Try: Start-Service npcap"
    } else {
        Write-Warn "Npcap service not found — it may need a reboot"
    }

    # Check WinPcap API mode
    $winpcapMode = Test-NpcapWinPcapMode
    if (-not $winpcapMode) {
        Write-NpcapWinPcapWarning
        $cont = Read-Host "  Continue anyway? Simulation mode will still work. (y/n, default=y)"
        if ($cont -eq "n") {
            Write-Host "  Re-install Npcap with WinPcap API mode, then re-run." -ForegroundColor Yellow
            exit 1
        }
    } else {
        Write-Success "WinPcap API-compatible mode: Enabled"
    }
} else {
    Write-Success "Npcap check skipped"
    Write-Info "Running in simulation-only mode (no real packet capture)"
}

# ── Step 3: Show Network Interfaces ──────────────────────────
Write-Step $STEP $TOTAL "Detecting network interfaces..."
$STEP++

$adapters = Get-NetworkInterfaces
if ($adapters.Count -gt 0) {
    Write-Success "Found $($adapters.Count) active interface(s):"
    foreach ($a in $adapters) {
        Write-Host "    - $($a.Name)" -ForegroundColor White
        Write-Host "      $($a.Interface)" -ForegroundColor Gray
        Write-Host "      $($a.Speed) | $($a.MacAddress)" -ForegroundColor DarkGray
    }
    Write-Info "The IDS auto-selects the first interface."
    Write-Info "Override: `$env:SNIFF_INTERFACE='Wi-Fi'; python run.py"
} else {
    Write-Warn "No active network interfaces detected."
    Write-Info "Interfaces will be auto-detected by Scapy at runtime."
}

# ── Step 4: Create Virtual Environment ────────────────────────
Write-Step $STEP $TOTAL "Creating Python virtual environment..."
$STEP++

$VENV = ".venv"
try {
    $VENV_PY = New-Venv -Path $VENV -Python $py.Path
} catch {
    Write-Fail "Virtual environment creation failed: $_"
    Write-Host ""
    Write-Host "  Try manually:" -ForegroundColor White
    Write-Host "    $($py.Path) -m venv .venv" -ForegroundColor Gray
    Write-Host "    .\.venv\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "    pip install -r requirements.txt" -ForegroundColor Gray
    exit 1
}

# ── Step 5: Install Dependencies ────────────────────────────────
Write-Step $STEP $TOTAL "Installing Python dependencies..."
$STEP++

$reqFile = Join-Path (Get-Location) "requirements.txt"
if (-not (Test-Path $reqFile)) {
    Write-Fail "requirements.txt not found in: $(Get-Location)"
    exit 1
}

try {
    Invoke-PipInstall -Python $VENV_PY -ReqFile $reqFile
} catch {
    Write-Fail "Dependency installation failed: $_"
    Write-Host ""
    Write-Host "  Try installing manually:" -ForegroundColor White
    Write-Host "    .\$VENV\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "    pip install -r requirements.txt" -ForegroundColor Gray
    exit 1
}

# ── Step 6: Generate Training Data ────────────────────────────
Write-Step $STEP $TOTAL "Generating synthetic IDS training data..."
$STEP++

$genScript = Join-Path (Get-Location) "ml_core\generate_data.py"
if (Test-Path $genScript) {
    Write-Info "Running ml_core\generate_data.py..."
    $genOut = & $VENV_PY $genScript 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        $dataFile = Join-Path (Get-Location) "data\ids_dataset.csv"
        if (Test-Path $dataFile) {
            $size = (Get-Item $dataFile).Length / 1KB
            Write-Success "Dataset generated: data\ids_dataset.csv ($([math]::Round($size, 1)) KB)"
        } else {
            Write-Success "Dataset generated"
        }
    } else {
        Write-Warn "Dataset generation failed (exit code: $LASTEXITCODE)"
        Write-Host $genOut -ForegroundColor Gray
    }
} else {
    Write-Info "generate_data.py not found — skipping"
}

# ── Step 7: Train ML Model ────────────────────────────────────
Write-Step $STEP $TOTAL "Training Random Forest classifier..."
$STEP++

$modelPath = Join-Path (Get-Location) "ml_core\model.pkl"
if (Test-Path $modelPath) {
    Write-Info "model.pkl already exists — skipping training"
    Write-Success "Model found: ml_core\model.pkl"
} elseif (-not $SkipTrain) {
    $trainScript = Join-Path (Get-Location) "ml_core\train.py"
    if (Test-Path $trainScript) {
        Write-Info "Training model (this takes ~15-30 seconds)..."
        $trainOut = & $VENV_PY $trainScript 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0 -and (Test-Path $modelPath)) {
            $size = (Get-Item $modelPath).Length / 1KB
            Write-Success "Model trained: ml_core\model.pkl ($([math]::Round($size, 1)) KB)"
        } else {
            Write-Warn "Model training may have failed."
            Write-Host $trainOut -ForegroundColor Gray
        }
    } else {
        Write-Info "train.py not found — skipping"
    }
} else {
    Write-Info "Training skipped (user request)"
}

# ── Step 8: Configure System ──────────────────────────────────
Write-Step $STEP $TOTAL "Configuring system settings..."
$STEP++

Add-WindowsDefenderExclusion
Write-FirewallRule

# ── Step 9: Admin / Capability Summary ────────────────────────
Write-Step $STEP $TOTAL "Final capability check..."
$STEP++

if (Test-IsAdmin) {
    Write-Success "Running as Administrator — full packet capture enabled"
} else {
    Write-Warn "NOT running as Administrator."
    Write-Host ""
    Write-Host "  The IDS WILL start, but real packet capture requires admin." -ForegroundColor Yellow
    Write-Host "  Simulation mode activates automatically after ~5 seconds." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  To enable real capture, run:" -ForegroundColor White
    Write-Host "    .\setup.ps1 -WithAdmin" -ForegroundColor Cyan
}

# ─────────────────────────────────────────────────────────
# DONE
# ─────────────────────────────────────────────────────────
Write-Host ""
Write-Host "  +==================================================+" -ForegroundColor Green
Write-Host "  |            Setup Complete!                     |" -ForegroundColor Green
Write-Host "  +==================================================+" -ForegroundColor Green
Write-Host ""

Write-Host "  HOW TO RUN:" -ForegroundColor White
Write-Host ""
Write-Host "    1. Activate the virtual environment:" -ForegroundColor Gray
Write-Host "       .\.venv\Scripts\Activate.ps1" -ForegroundColor White
Write-Host ""
Write-Host "    2. Start the IDS:" -ForegroundColor Gray
Write-Host "       python run.py" -ForegroundColor White
Write-Host ""
Write-Host "    3. Open in browser:" -ForegroundColor Gray
Write-Host "       http://localhost:5050" -ForegroundColor Cyan
Write-Host ""
Write-Host "    4. Click START IDS in the dashboard." -ForegroundColor White
Write-Host ""

$mkShort = Read-Host "  Create a desktop shortcut? (y/n, default=n)"
if ($mkShort -eq "y" -or $mkShort -eq "Y") {
    New-DesktopShortcut -VenvPath $VENV
}

Write-Host ""
Write-Host "  DIAGNOSTICS:" -ForegroundColor White
Write-Host "    http://localhost:5050/api/health   (pipeline status)" -ForegroundColor Gray
Write-Host "    http://localhost:5050/api/stats    (statistics)" -ForegroundColor Gray
Write-Host ""
Write-Host "  CUSTOM INTERFACE:" -ForegroundColor White
Write-Host "    `$env:SNIFF_INTERFACE='Wi-Fi'; python run.py" -ForegroundColor Gray
Write-Host "    `$env:SNIFF_FILTER='tcp port 80'; python run.py" -ForegroundColor Gray
Write-Host ""
Write-Host "  TROUBLESHOOTING:" -ForegroundColor White
Write-Host "    'OFFLINE' in dashboard:      Refresh browser" -ForegroundColor Gray
Write-Host "    No packets / admin needed:   Re-run PowerShell AS ADMINISTRATOR" -ForegroundColor Gray
Write-Host "    Port 5050 in use:            `$env:PORT=5051; python run.py" -ForegroundColor Gray
Write-Host ""
