#!/bin/bash
# setup.sh — Install all tools needed for Istanbul CTF 2026
# Run once on your Kali/Ubuntu machine before the event

echo "=== Istanbul CTF 2026 — Tool Setup ==="
echo ""

# Update
sudo apt update -qq

echo "[*] Core forensics tools..."
sudo apt install -y \
    volatility3 \
    autopsy \
    sleuthkit \
    wireshark \
    tshark \
    binwalk \
    foremost \
    scalpel \
    testdisk \
    exiftool \
    steghide \
    zsteg \
    stegseek \
    hashcat \
    john \
    sqlite3 \
    ent \
    xxd \
    strings \
    curl \
    wget \
    python3-pip \
    git

echo "[*] Python libraries..."
pip3 install python-evtx volatility3 2>/dev/null

echo "[*] Zeek (network analysis)..."
sudo apt install -y zeek 2>/dev/null || echo "Zeek: install manually from zeek.org"

echo "[*] NetworkMiner..."
echo "Download NetworkMiner manually: https://www.netresec.com/?page=NetworkMiner"

echo "[*] Chainsaw (Windows log hunting)..."
if ! command -v chainsaw &>/dev/null; then
    wget -q https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_x86_64-unknown-linux-gnu.tar.gz -O /tmp/chainsaw.tar.gz
    tar -xzf /tmp/chainsaw.tar.gz -C /tmp/
    sudo mv /tmp/chainsaw/chainsaw /usr/local/bin/
    echo "Chainsaw installed."
fi

echo "[*] rockyou.txt wordlist..."
if [ ! -f ~/rockyou.txt ]; then
    [ -f /usr/share/wordlists/rockyou.txt.gz ] && \
        gunzip -k /usr/share/wordlists/rockyou.txt.gz && \
        cp /usr/share/wordlists/rockyou.txt ~/rockyou.txt || \
        echo "Download rockyou.txt from: https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"
fi

echo "[*] CyberChef local install..."
if [ ! -d ~/cyberchef ]; then
    wget -q https://github.com/gchq/CyberChef/releases/latest/download/CyberChef_v10.zip -O /tmp/cyberchef.zip
    mkdir -p ~/cyberchef
    unzip -q /tmp/cyberchef.zip -d ~/cyberchef/
    echo "CyberChef: open ~/cyberchef/CyberChef_*.html in browser"
fi

echo "[*] Making scripts executable..."
chmod +x triage.sh memory.sh net.sh disk.sh stego.sh logs.sh 2>/dev/null

echo ""
echo "=== SETUP COMPLETE ==="
echo ""
echo "USAGE:"
echo "  ./triage.sh <any_file>     — First step on every unknown file"
echo "  ./memory.sh <dump.raw>     — Full memory analysis"
echo "  ./disk.sh <image.dd>       — Full disk analysis"
echo "  ./net.sh <traffic.pcap>    — Full network analysis"
echo "  ./stego.sh <file>          — Full stego sweep"
echo "  ./logs.sh <file_or_dir>    — Windows EVTX + Linux log analysis"
echo ""
echo "BOOKMARKS (save these now):"
echo "  CyberChef:     https://gchq.github.io/CyberChef/"
echo "  CrackStation:  https://crackstation.net/"
echo "  dcode.fr:      https://www.dcode.fr/en"
echo "  Forensically:  https://29a.ch/photo-forensics/"
echo "  Unicode Stego: https://330k.github.io/misc_tools/unicode_steganography.html"
echo "  CTF Time:      https://ctftime.org/writeups"
echo ""
echo "WORKFLOW:"
echo "  1. Get file → ./triage.sh file"
echo "  2. Identify type → run matching specialized script"
echo "  3. If stuck 30 min → search 'CTF [tool_name] [category] writeup' on Google"
echo "  4. Never skip strings + grep flag{ — catches 20% of CTF flags instantly"
