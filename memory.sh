#!/bin/bash
# memory.sh — Full Volatility 3 automated sweep
# Usage: ./memory.sh <memory_dump>
# Output: ./mem_output/ folder

FILE="$1"
OUT="./mem_output"
[ -z "$FILE" ] && echo "Usage: $0 <memory_dump>" && exit 1

mkdir -p "$OUT"
echo "Memory dump: $FILE"
echo "Output dir: $OUT"
echo ""

run() {
    local NAME="$1"
    shift
    echo "[*] Running: $NAME"
    vol -f "$FILE" "$@" > "$OUT/${NAME}.txt" 2>/dev/null
    echo "    Saved: $OUT/${NAME}.txt ($(wc -l < "$OUT/${NAME}.txt") lines)"
}

# OS detection
echo "=== STEP 1: OS DETECTION ==="
vol -f "$FILE" windows.info > "$OUT/os_info.txt" 2>/dev/null
vol -f "$FILE" linux.banner >> "$OUT/os_info.txt" 2>/dev/null
cat "$OUT/os_info.txt"

echo ""
echo "=== STEP 2: PROCESSES ==="
run "pslist"        windows.pslist
run "pstree"        windows.pstree
run "psscan"        windows.psscan
run "cmdline"       windows.cmdline
run "consoles"      windows.consoles
run "cmdscan"       windows.cmdscan

echo ""
echo "=== STEP 3: NETWORK ==="
run "netstat"       windows.netstat
run "netscan"       windows.netscan

echo ""
echo "=== STEP 4: MALWARE DETECTION ==="
run "malfind"       windows.malfind
run "dlllist"       windows.dlllist
run "ldrmodules"    windows.ldrmodules

echo ""
echo "=== STEP 5: PERSISTENCE ==="
run "registry_run"  windows.registry.printkey --key "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
run "registry_run2" windows.registry.printkey --key "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
run "svcscan"       windows.svcscan
run "scheduled"     windows.cmdline

echo ""
echo "=== STEP 6: CREDENTIALS ==="
run "hashdump"      windows.hashdump
run "lsadump"       windows.lsadump

echo ""
echo "=== STEP 7: STRING FLAG HUNT ==="
echo "[*] Searching strings for flags..."
strings "$FILE" | grep -iE "flag\{|CTF\{" > "$OUT/flag_strings.txt"
strings -el "$FILE" | grep -iE "flag\{|CTF\{" >> "$OUT/flag_strings.txt"   # Unicode
echo "    Flag candidates: $(wc -l < "$OUT/flag_strings.txt")"
cat "$OUT/flag_strings.txt"

echo ""
echo "=== SUMMARY: SUSPICIOUS PROCESSES ==="
echo "[Processes not running from System32 or Program Files]"
grep -v -iE "system32|program files|windows\\\\|ntoskrnl" "$OUT/cmdline.txt" | grep -v "^$" | grep -v "^Vol" | grep -v "^Offset" | head -30

echo ""
echo "=== SUMMARY: SUSPICIOUS NETWORK ==="
echo "[Non-standard port connections]"
grep -vE ":80 |:443 |:53 |:135 |:139 |:445 |:3389 |:0 " "$OUT/netstat.txt" | grep "ESTABLISHED\|CLOSE_WAIT" | head -20

echo ""
echo "Done. All output in: $OUT/"
echo "Next: check mem_output/malfind.txt for shellcode, mem_output/cmdline.txt for attacker commands"
