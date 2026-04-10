#!/usr/bin/env bash
set -e

VENV_DIR=".venv"
PYTHON="${PYTHON:-python3}"

echo ""
echo "  ╔══════════════════════════════════════╗"
echo "  ║    UniNetGuard-IDS  //  Aura-IDS    ║"
echo "  ║         Local Setup v2.0            ║"
echo "  ╚══════════════════════════════════════╝"
echo ""

# ── 1. Virtual environment ────────────────────────────────
if [ ! -d "$VENV_DIR" ]; then
    echo "[1/5] Creating virtual environment..."
    $PYTHON -m venv "$VENV_DIR"
else
    echo "[1/5] Virtual environment already exists."
fi

# Activate venv
if [ -f "$VENV_DIR/bin/activate" ]; then
    source "$VENV_DIR/bin/activate"
elif [ -f "$VENV_DIR/Scripts/activate" ]; then
    source "$VENV_DIR/Scripts/activate"
fi

# ── 2. Install dependencies ────────────────────────────────
echo "[2/5] Installing Python dependencies..."
pip install --upgrade pip -q
pip install -r requirements.txt -q
echo "      Done."

# ── 3. Generate dataset ───────────────────────────────────
echo "[3/5] Generating synthetic training dataset..."
$PYTHON ml_core/generate_data.py
echo "      Done."

# ── 4. Train model ────────────────────────────────────────
echo "[4/5] Training Random Forest classifier..."
$PYTHON ml_core/train.py
echo "      Done."

# ── 5. Raw socket capabilities ─────────────────────────────
echo "[5/5] Granting raw socket capabilities..."
PYTHON_BIN="$(command -v $PYTHON)"
if [ -z "$PYTHON_BIN" ]; then
    PYTHON_BIN="$(which python3)"
fi

if [ -n "$PYTHON_BIN" ] && [ -f "$PYTHON_BIN" ]; then
    if command -v sudo > /dev/null 2>&1; then
        sudo setcap cap_net_raw,cap_net_admin=eip "$PYTHON_BIN" 2>/dev/null && \
            echo "      cap_net_raw granted to $PYTHON_BIN" || \
            echo "      WARNING: setcap failed — run with sudo or as root"
    else
        echo "      sudo not available — skipping setcap."
        echo "      Run as root:  setcap cap_net_raw,cap_net_admin=eip $PYTHON_BIN"
    fi
else
    echo "      Could not locate Python binary — skipping setcap."
fi

echo ""
echo "  ✓  Setup complete."
echo ""
echo "  Activate the environment and start:"
echo "    source .venv/bin/activate"
echo "    python3 run.py"
echo ""
echo "  Then open: http://localhost:5050"
echo ""
echo "  Network interface:"
echo "    Auto-detected. Override with:  SNIFF_INTERFACE=eth0 python3 run.py"
echo "    Find interfaces with:  ip link show"
echo ""
