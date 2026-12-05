
set -e

export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd "$(dirname "$0")" && pwd)"

function setup() {
    echo "[*] Checking dependencies..."
    command -v python3 >/dev/null || { echo "[!] python3 required"; exit 1; }
    command -v pip3     >/dev/null || { echo "[!] pip3 required"; exit 1; }
    command -v go       >/dev/null || { echo "[!] go required"; exit 1; }

    echo "[*] Installing Python deps..."
    if [ -n "${VIRTUAL_ENV:-}" ]; then
        python3 -m pip install --quiet dnspython pysocks
    else
        if ! python3 -m pip install --user --quiet dnspython pysocks 2>/dev/null; then
            echo "[!] --user install failed. Create a venv."
            exit 1
        fi
    fi

    echo "[*] Building Go sender..."
    cd "$DIR"
    [ -f go.mod ] || go mod init ghostsender
    go get golang.org/x/net/proxy
    go mod tidy
    go build -o gosend .
    chmod +x ghost.py
    echo "[+] Setup complete."
}

function cleanup() {
    echo "[*] Cleaning artifacts..."
    cd "$DIR" 2>/dev/null || true
    rm -f gosend sender ghost.py setup.sh sender.go go.mod go.sum
    rm -rf __pycache__ .cache *.log *.pyc 2>/dev/null || true

    HISTFILE="${HISTFILE:-$HOME/.bash_history}"
    if [ -f "$HISTFILE" ]; then
        BACKUP="$(mktemp)"
        cp "$HISTFILE" "$BACKUP" 2>/dev/null || true
        if grep -vE '(ghost|ghostsender|sender|setup\.sh|dnspython|pysocks|golang\.org/x/net/proxy)' \
               "$HISTFILE" > "$HISTFILE.tmp" && mv "$HISTFILE.tmp" "$HISTFILE"; then
            echo "[+] History scrubbed."
        else
            echo "[!] History scrub failed; restoring from backup"
            cp "$BACKUP" "$HISTFILE" 2>/dev/null || true
        fi
        shred -u "$BACKUP" 2>/dev/null || rm -f "$BACKUP"
    fi

    if command -v go >/dev/null; then
        GOMODCACHE="$(go env GOMODCACHE 2>/dev/null || true)"
        if [ -n "$GOMODCACHE" ] && [ -d "$GOMODCACHE" ]; then
            rm -rf "$GOMODCACHE"/golang.org/x/net* 2>/dev/null || true
            echo "[+] Go module cache pruned for golang.org/x/net"
        fi
    fi
    echo "[+] Cleanup complete."
}

case "$1" in
    setup)   setup ;;
    cleanup) cleanup ;;
    *) echo "Usage: $0 {setup|cleanup}"; exit 1 ;;
esac
