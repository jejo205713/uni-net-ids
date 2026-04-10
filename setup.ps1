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

$ErrorActionPreference = "Stop"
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
    $candidates = @(
        "python",
        "python3",
        "py",
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:ProgramFiles\Python313\python.exe",
        "$env:ProgramFiles\Python312\python.exe",
        "$env:ProgramFiles\Python311\python.exe",
        "$env:ProgramFiles (x86)\Python313\python.exe",
        "$env:ProgramFiles (x86)\Python312\python.exe",
        "$env:ProgramFiles (x86)\Python311\python.exe",
        "C:\Python313\python.exe",
        "C:\Python312\python.exe",
        "C:\Python311\python.exe"
    )
    foreach ($p in $candidates) {
        try {
            $null = Get-Command $p -ErrorAction SilentlyContinue
            $ver = & $p --version 2>&1
            if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3\.(1[1-9]|[2-9][0-9])") {
                return @{ Path = $p; Version = $ver.Trim() }
            }
        } catch { continue }
    }
    return $null
}

function Get-NpcapInfo {
    $paths = @("$env:ProgramFiles\Npcap", "${env:ProgramFiles(x86)}\Npcap")
    foreach ($path in $paths) {
        if (Test-Path "$path\npcap.dll") {
            $ver = $null
            try { $ver = (Get-Item "$path\npcap.dll").VersionInfo.FileVersion } catch { }
            return @{ Path = $path; Version = $ver }
        }
    }
    return $null
}

function Get-NpcapServiceStatus {
    try {
        $svc = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
        if ($svc) { return $svc.Status }
        # Also try by display name
        $svc = Get-Service -DisplayName "*Npcap*" -ErrorAction SilentlyContinue
        if ($svc) { return $svc.Status }
    } catch { }
    return $null
}

function Test-NpcapWinPcapMode {
    # Check if WinPcap API-compatible mode is enabled by looking at the registry
    try {
        $key = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\npcap\Parameters" -ErrorAction SilentlyContinue
        if ($key) {
            # WinPcap API mode is typically indicated by an InstallType or similar value
            # The presence of wpcap.dll alongside npcap.dll indicates compatibility mode
            $npcapPath = $key.InstallPath
            if ($npcapPath -and (Test-Path "$npcapPath\wpcap.dll")) {
                return $true
            }
        }
        # Alternative: check if wpcap.dll exists in System32 or Npcap folder
        if ((Test-Path "$env:SystemRoot\System32\wpcap.dll") -or (Test-Path "$env:SystemRoot\SysWOW64\wpcap.dll")) {
            return $true
        }
    } catch { }
    return $false
}

function Get-NetworkInterfaces {
    # Returns list of Npcap-capable network interfaces
    $result = @()
    try {
        $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback|isatap|Teredo" }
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
    Write-Host "  ╔═══════════════════════════════════════════════════════╗" -ForegroundColor Yellow
    Write-Host "  ║            Npcap Installation Required               ║" -ForegroundColor Yellow
    Write-Host "  ╚═══════════════════════════════════════════════════════╝" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  1. Download Npcap from: https://npcap.com/#download" -ForegroundColor White
    Write-Host "     Download the latest Windows installer (.exe)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  2. Run the installer AS ADMINISTRATOR" -ForegroundColor White
    Write-Host ""
    Write-Host "  3. During installation, make sure to CHECK:" -ForegroundColor White
    Write-Host "     [✓] Install Npcap SDK" -ForegroundColor Cyan
    Write-Host "     [✓] WinPcap API-compatible Mode (REQUIRED)" -ForegroundColor Cyan
    Write-Host "         Without this, Scapy cannot capture packets!" -ForegroundColor Yellow
    Write-Host "     [ ] Restrict Npcap driver upgrade (safe to leave unchecked)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  4. After installation, REBOOT your PC" -ForegroundColor White
    Write-Host "     (Required for the Npcap driver to load)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  5. Re-run this setup script after reboot." -ForegroundColor White
    Write-Host ""
    Write-Host "  Download page will open in 3 seconds..." -ForegroundColor Gray
    Start-Sleep -Seconds 3
    Start-Process "https://npcap.com/#download"
}

function Write-NpcapWinPcapWarning {
    Write-Host ""
    Write-Warn "Npcap is installed, but WinPcap API-compatible mode may not be enabled!"
    Write-Host "  This is required for Scapy to capture packets on Windows." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  To fix, re-install Npcap and CHECK 'WinPcap API-compatible Mode':" -ForegroundColor White
    Write-Host "    https://npcap.com/#download" -ForegroundColor Cyan
    Write-Host ""
    $svc = Get-NpcapServiceStatus
    if ($svc -eq "Running") {
        Write-Success "Npcap service is running."
    } else {
        Write-Warn "Npcap service status: $svc (should be Running)"
    }
}

function Start-ReRunAsAdmin {
    if (-not (Test-IsAdmin)) {
        Write-Host ""
        Write-Host "  Re-launching with Administrator privileges..." -ForegroundColor Cyan
        $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { Join-Path (Get-Location) "setup.ps1" }
        $arg = "-ExecutionPolicy Bypass -File `"$scriptPath`""
        if ($WithAdmin)   { $arg += " -WithAdmin" }
        if ($SkipNpcap)   { $arg += " -SkipNpcap" }
        if ($SkipTrain)   { $arg += " -SkipTrain" }
        Start-Process powershell.exe -ArgumentList $arg -Verb RunAs
        exit 0
    }
}

function New-Venv {
    param([string]$Path, [string]$Python)
    if (Test-Path $Path) {
        Remove-Item $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Info "Creating virtual environment: $Path"
    & $Python -m venv $Path
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
    return Join-Path $Path "Scripts\python.exe"
}

function Invoke-PipInstall {
    param([string]$Python, [string]$ReqFile)
    Write-Info "Installing dependencies from: $ReqFile"
    $out = & $Python -m pip install -r $ReqFile --quiet --no-warn-script-location 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  pip output:" -ForegroundColor Gray
        $out | Select-Object -First 20 | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
        throw "pip install failed"
    }
    Write-Success "Dependencies installed"
}

function New-DesktopShortcut {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $shortcutPath = Join-Path $desktop "Aura-IDS (UniNetGuard).lnk"
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) { $scriptPath = Join-Path (Get-Location) "setup.ps1" }

    $psCmd = "powershell.exe -ExecutionPolicy Bypass -Command `"cd '$((Get-Location)'"'; .\.venv\Scripts\Activate.ps1; python run.py`""
    $target = "cmd.exe"
    $args = "/c $psCmd"

    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $shortcut = $WshShell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $target
        $shortcut.Arguments = $args
        $shortcut.Description = "UniNetGuard-IDS // Aura-IDS Dashboard"
        $shortcut.WorkingDirectory = Get-Location
        $shortcut.Save()
        Write-Success "Desktop shortcut created: $shortcutPath"
        Write-Info "Note: The shortcut runs as your current user."
        Write-Info "For packet capture, you still need to run PowerShell as Admin."
    } catch {
        Write-Warn "Could not create desktop shortcut: $_"
    }
}

function Add-WindowsDefenderExclusion {
    # Add project folder to Windows Defender exclusions to prevent AV interference
    $folder = (Get-Location).Path
    try {
        $current = Get-MpPreference -ErrorAction SilentlyContinue
        if ($current.ExclusionPath -contains $folder) {
            Write-Info "Windows Defender exclusion already set for project folder"
            return
        }
        Add-MpPreference -ExclusionPath $folder -ErrorAction SilentlyContinue
        Write-Success "Added Windows Defender exclusion for: $folder"
    } catch {
        Write-Info "Could not add Defender exclusion (may need admin): $_"
    }
}

function Write-FirewallRule {
    try {
        $ruleName = "UniNetGuard-IDS Aura-IDS"
        $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-NetFirewallRule -DisplayName $ruleName `
                -Direction Inbound -Protocol TCP -LocalPort 5050 `
                -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null
            Write-Success "Firewall rule created: allow TCP port 5050"
        } else {
            Write-Info "Firewall rule already exists"
        }
    } catch {
        Write-Info "Could not create firewall rule: $_"
    }
}

# ─────────────────────────────────────────────────────────
# PRE-FLIGHT: Re-launch as admin if requested
# ─────────────────────────────────────────────────────────
if ($WithAdmin) { Start-ReRunAsAdmin }

# ─────────────────────────────────────────────────────────
# MAIN SETUP
# ─────────────────────────────────────────────────────────
Write-Banner "UniNetGuard-IDS  //  Aura-IDS  |  Windows Setup"

$STEP = 1
$TOTAL = 9

# ── Step 1: Check / Install Python ──────────────────────────
Write-Step $STEP $TOTAL "Checking Python installation..."
$STEP++

$py = Get-PythonPath
if (-not $py) {
    Write-Fail "Python 3.11+ not found."
    Write-Host ""
    Write-Host "  Please install Python 3.11 or 3.12 from:" -ForegroundColor White
    Write-Host "    https://www.python.org/downloads/" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  During installation, CHECK:" -ForegroundColor White
    Write-Host "    [✓] Add Python to PATH" -ForegroundColor Cyan
    Write-Host "    [✓] Install pip" -ForegroundColor Cyan
    Write-Host "    [✓] Install for all users (optional)" -ForegroundColor Gray
    Write-Host ""
    $dl = Read-Host "  Open Python download page now? (y/n)"
    if ($dl -eq "y" -or $dl -eq "Y") {
        Start-Process "https://www.python.org/downloads/"
    }
    exit 1
}
Write-Success "Found: $($py.Path)"
Write-Info "Version: $($py.Version)"

# Verify pip works
$pipCheck = & $py.Path -m pip --version 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Warn "pip not available — upgrading Python may help"
}

# ── Step 2: Check / Install Npcap ────────────────────────────
Write-Step $STEP $TOTAL "Checking Npcap installation..."
$STEP++

if (-not $SkipNpcap) {
    $npcap = Get-NpcapInfo
    if (-not $npcap) {
        Write-Fail "Npcap is NOT installed."
        Write-NpcapInstallGuide
        exit 1
    }
    Write-Success "Npcap found at: $($npcap.Path)"
    if ($npcap.Version) { Write-Info "Version: $($npcap.Version)" }

    # Check Npcap service
    $svcStatus = Get-NpcapServiceStatus
    if ($svcStatus -eq "Running") {
        Write-Success "Npcap service: Running"
    } elseif ($svcStatus) {
        Write-Warn "Npcap service status: $svcStatus"
        Write-Info "Try starting it: Start-Service npcap"
    } else {
        Write-Warn "Could not determine Npcap service status"
    }

    # Check WinPcap API-compatible mode
    $winpcapMode = Test-NpcapWinPcapMode
    if (-not $winpcapMode) {
        Write-NpcapWinPcapWarning
        Write-Host "  Continue anyway? Simulation mode will work without Npcap." -ForegroundColor Yellow
        $cont = Read-Host "  (y/n, default=n)"
        if ($cont -ne "y" -and $cont -ne "Y") {
            Write-Host "  Re-install Npcap with WinPcap API mode, then re-run." -ForegroundColor Yellow
            exit 1
        }
    } else {
        Write-Success "WinPcap API-compatible mode: Enabled"
    }
} else {
    Write-Success "Npcap check skipped (simulation mode only)"
}

# ── Step 3: Show Network Interfaces ──────────────────────────
Write-Step $STEP $TOTAL "Detecting network interfaces..."
$STEP++

$adapters = Get-NetworkInterfaces
if ($adapters.Count -gt 0) {
    Write-Success "Found $($adapters.Count) active interface(s):"
    $adapters | ForEach-Object {
        Write-Host ("    • " + $_.Name) -ForegroundColor White
        Write-Host ("      " + $_.Interface) -ForegroundColor Gray
        Write-Host ("      " + $_.Speed + "  |  " + $_.MacAddress) -ForegroundColor Gray
    }
    Write-Info "The IDS will auto-select the first interface."
    Write-Info "Override with: `$env:SNIFF_INTERFACE='Adapter Name' ; python run.py"
} else {
    Write-Warn "No active network interfaces detected."
    Write-Info "Interfaces will be auto-detected at runtime by Scapy."
}

# ── Step 4: Create Virtual Environment ────────────────────────
Write-Step $STEP $TOTAL "Creating Python virtual environment..."
$STEP++

$VENV = ".venv"
try {
    $VENV_PY = New-Venv -Path $VENV -Python $py.Path
    Write-Success "Virtual environment created: $VENV"
} catch {
    Write-Fail "Virtual environment creation failed: $_"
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
    Write-Fail "Dependency installation failed"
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
    & $VENV_PY $genScript 2>&1 | ForEach-Object { Write-Verbose $_ }
    if ($LASTEXITCODE -eq 0) {
        Write-Success "Dataset generated: data\ids_dataset.csv"
    } else {
        Write-Warn "Dataset generation returned non-zero exit code"
    }
} else {
    Write-Info "generate_data.py not found, skipping..."
}

# ── Step 7: Train ML Model ────────────────────────────────────
Write-Step $STEP $TOTAL "Training Random Forest classifier..."
$STEP++

$modelPath = Join-Path (Get-Location) "ml_core\model.pkl"
if (Test-Path $modelPath) {
    Write-Info "model.pkl already exists, skipping training."
    Write-Success "Model found: $modelPath"
} elseif (-not $SkipTrain) {
    $trainScript = Join-Path (Get-Location) "ml_core\train.py"
    if (Test-Path $trainScript) {
        Write-Info "Running ml_core\train.py (this may take ~30 seconds)..."
        & $VENV_PY $trainScript 2>&1 | ForEach-Object { Write-Verbose $_ }
        if ($LASTEXITCODE -eq 0 -and (Test-Path $modelPath)) {
            Write-Success "Model trained and saved: ml_core\model.pkl"
        } else {
            Write-Warn "Model training may have failed. Check ml_core\model.pkl"
        }
    } else {
        Write-Info "train.py not found, skipping..."
    }
} else {
    Write-Info "Training skipped (user request)"
}

# ── Step 8: Configure System ──────────────────────────────────
Write-Step $STEP $TOTAL "Configuring system settings..."
$STEP++

# Windows Defender exclusion
Add-WindowsDefenderExclusion

# Firewall rule
Write-FirewallRule

# ── Step 9: Admin / Capability Check ────────────────────────
Write-Step $STEP $TOTAL "Checking raw socket capabilities..."
$STEP++

if (Test-IsAdmin) {
    Write-Success "Running as Administrator — raw socket access enabled"
} else {
    Write-Warn "NOT running as Administrator."
    Write-Host ""
    Write-Host "  Without admin rights, the IDS WILL start but will NOT" -ForegroundColor Yellow
    Write-Host "  capture real packets. The UI will show 'Waiting to capture'" -ForegroundColor Yellow
    Write-Host "  and the simulation mode will auto-activate after 5 seconds." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  To enable full packet capture, re-run with admin:" -ForegroundColor White
    Write-Host "    .\setup.ps1 -WithAdmin" -ForegroundColor Cyan
    Write-Host ""
}

# ─────────────────────────────────────────────────────────
# DONE
# ─────────────────────────────────────────────────────────
Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║          Setup Complete!                    ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""

if (Test-IsAdmin) {
    Write-Host "  HOW TO RUN THE IDS:" -ForegroundColor White
    Write-Host ""
    Write-Host "    1. Activate the virtual environment:" -ForegroundColor Gray
    Write-Host "       .\$VENV\Scripts\Activate.ps1" -ForegroundColor White
    Write-Host ""
    Write-Host "    2. Start the IDS:" -ForegroundColor Gray
    Write-Host "       python run.py" -ForegroundColor White
    Write-Host ""
    Write-Host "    3. Open in browser:" -ForegroundColor Gray
    Write-Host "       http://localhost:5050" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "    4. Click START IDS in the dashboard to begin capture." -ForegroundColor White
    Write-Host ""
    $mkShort = Read-Host "  Create a desktop shortcut? (y/n, default=n)"
    if ($mkShort -eq "y" -or $mkShort -eq "Y") {
        New-DesktopShortcut
    }
} else {
    Write-Host "  RUNNING WITHOUT PACKET CAPTURE:" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "    1. Activate:   .\$VENV\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "    2. Start:      python run.py" -ForegroundColor Gray
    Write-Host "    3. Open:      http://localhost:5050" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "    The IDS runs in SIMULATION MODE — packets are auto-generated." -Foreground White
    Write-Host "    Click START IDS in the dashboard." -Foreground White
    Write-Host ""
    Write-Host "  To enable REAL packet capture, re-run as Admin:" -Foreground Yellow
    Write-Host "    .\setup.ps1 -WithAdmin" -ForegroundColor Cyan
    Write-Host ""
}

Write-Host "  DIAGNOSTIC ENDPOINTS:" -ForegroundColor White
Write-Host "    http://localhost:5050/api/health   (pipeline status)" -ForegroundColor Gray
Write-Host "    http://localhost:5050/api/stats    (packet statistics)" -ForegroundColor Gray
Write-Host "    http://localhost:5050/api/log      (threat log)" -ForegroundColor Gray
Write-Host ""

Write-Host "  CUSTOM INTERFACE:" -ForegroundColor White
Write-Host "    `$env:SNIFF_INTERFACE='Wi-Fi' ; python run.py" -ForegroundColor Gray
Write-Host "    `$env:SNIFF_FILTER='tcp port 80' ; python run.py   (BPF filter)" -ForegroundColor Gray
Write-Host ""

Write-Host "  TROUBLESHOOTING:" -ForegroundColor White
Write-Host "    Dashboard shows 'OFFLINE':     Refresh browser (check Socket.IO)" -ForegroundColor Gray
Write-Host "    No packets despite START:       Re-run PowerShell AS ADMINISTRATOR" -ForegroundColor Gray
Write-Host "    Port 5050 in use:                `$env:PORT=5051 ; python run.py" -ForegroundColor Gray
Write-Host "    Still not working:              Check logs at http://localhost:5050/api/health" -ForegroundColor Gray
Write-Host ""
