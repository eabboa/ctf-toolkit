#!/bin/bash
# logs.sh — Windows EVTX + Linux log automated analysis
# Usage: ./logs.sh <file_or_directory>

TARGET="$1"
OUT="./log_output"
[ -z "$TARGET" ] && echo "Usage: $0 <evtx_file | log_file | directory>" && exit 1

mkdir -p "$OUT"
echo "Target: $TARGET"
echo ""

# ---- Windows EVTX ----
analyze_evtx() {
    local EVTX="$1"
    local NAME=$(basename "$EVTX" .evtx)
    echo "=== EVTX: $EVTX ==="
    
    # Convert to XML
    evtx_dump "$EVTX" > "$OUT/${NAME}.xml" 2>/dev/null || \
    python3 -c "
import Evtx.Evtx as evtx
import Evtx.Views as e_views
with evtx.Evtx('$EVTX') as log:
    print(e_views.XML_HEADER)
    print('<Events>')
    for record in log.records():
        print(record.xml())
    print('</Events>')
" > "$OUT/${NAME}.xml" 2>/dev/null

    if [ -s "$OUT/${NAME}.xml" ]; then
        echo "[*] Event ID frequency:"
        grep -oE "<EventID[^>]*>[0-9]+</EventID>" "$OUT/${NAME}.xml" | \
            grep -oE "[0-9]+" | sort | uniq -c | sort -rn | head -20

        echo ""
        echo "[*] Critical event IDs:"
        for EID in 4624 4625 4648 4720 4732 7045 4688 4698 1102 4104 4634 4647; do
            COUNT=$(grep -c "EventID.*>$EID<\|>$EID</EventID>" "$OUT/${NAME}.xml" 2>/dev/null)
            [ "$COUNT" -gt 0 ] && echo "  Event $EID: $COUNT occurrences"
        done

        echo ""
        echo "[*] Log cleared events (1102):"
        grep -A5 ">1102<" "$OUT/${NAME}.xml" | head -20

        echo ""
        echo "[*] New services (7045):"
        grep -B2 -A10 ">7045<" "$OUT/${NAME}.xml" | head -40

        echo ""
        echo "[*] Failed logins (4625) — source IPs:"
        grep -B2 -A20 ">4625<" "$OUT/${NAME}.xml" | \
            grep -iE "IpAddress|WorkstationName|TargetUserName" | head -30

        echo ""
        echo "[*] PowerShell script blocks (4104):"
        grep -B2 -A30 ">4104<" "$OUT/${NAME}.xml" | \
            grep -iE "ScriptBlock|Data" | grep -v "^--$" | head -50

        echo ""
        echo "[*] FLAG HUNT:"
        grep -iE "flag\{|CTF\{" "$OUT/${NAME}.xml" | head -10

        echo ""
        echo "[*] Suspicious processes (4688):"
        grep -B2 -A15 ">4688<" "$OUT/${NAME}.xml" | \
            grep -iE "NewProcessName|CommandLine|ParentProcessName" | \
            grep -iE "powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl|wget|nc|ncat|python" | head -30

    else
        echo "Could not parse $EVTX. Try: pip install python-evtx"
    fi
}

# ---- Linux Log Analysis ----
analyze_linux_log() {
    local LOG="$1"
    echo "=== LOG: $LOG ==="
    
    echo "[*] Failed SSH/login attempts:"
    grep -iE "failed|invalid|authentication failure" "$LOG" | \
        grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | sort | uniq -c | sort -rn | head -20

    echo ""
    echo "[*] Successful logins:"
    grep -iE "accepted|session opened" "$LOG" | tail -20

    echo ""
    echo "[*] Privilege escalation (sudo):"
    grep "sudo" "$LOG" | tail -20

    echo ""
    echo "[*] New user/group creation:"
    grep -iE "useradd|adduser|groupadd|usermod" "$LOG" | head -10

    echo ""
    echo "[*] Cron jobs:"
    grep -iE "cron|CRON" "$LOG" | grep -v "^$" | tail -20
}

# ---- Web Log Analysis ----
analyze_web_log() {
    local LOG="$1"
    echo "=== WEB LOG: $LOG ==="

    echo "[*] Top requested URIs:"
    awk '{print $7}' "$LOG" 2>/dev/null | sort | uniq -c | sort -rn | head -20

    echo ""
    echo "[*] HTTP error codes:"
    awk '{print $9}' "$LOG" 2>/dev/null | sort | uniq -c | sort -rn | head -10

    echo ""
    echo "[*] Attack signatures:"
    grep -iE "\.\./|etc/passwd|cmd=|exec=|system\(|phpinfo|base64_decode|eval\(|union.*select|<script|javascript:" "$LOG" | \
        head -30 | tee "$OUT/web_attacks.txt"

    echo ""
    echo "[*] Large responses (potential exfiltration, >100KB):"
    awk '$10 > 100000 {print $0}' "$LOG" | head -10

    echo ""
    echo "[*] Top source IPs:"
    awk '{print $1}' "$LOG" 2>/dev/null | sort | uniq -c | sort -rn | head -10

    echo ""
    echo "[*] FLAG HUNT:"
    grep -iE "flag\{|CTF\{" "$LOG" | head -10
}

# ---- Dispatch ----
if [ -f "$TARGET" ]; then
    EXT="${TARGET##*.}"
    case "$EXT" in
        evtx) analyze_evtx "$TARGET" ;;
        log|txt) 
            grep -qiE "apache|nginx|GET|POST" "$TARGET" && analyze_web_log "$TARGET" || analyze_linux_log "$TARGET"
            ;;
        *) 
            echo "Unknown file type. Trying generic analysis..."
            strings "$TARGET" | grep -iE "flag\{|CTF\{" | head -20
            grep -iE "flag\{|CTF\{" "$TARGET" | head -20
            ;;
    esac
elif [ -d "$TARGET" ]; then
    echo "Directory mode — scanning all log files..."
    find "$TARGET" -name "*.evtx" | while read F; do analyze_evtx "$F"; done
    find "$TARGET" -name "*.log" | while read F; do
        grep -qiE "apache|nginx|GET|POST" "$F" && analyze_web_log "$F" || analyze_linux_log "$F"
    done
    echo ""
    echo "FLAG HUNT — all files:"
    grep -r -iE "flag\{|CTF\{" "$TARGET" 2>/dev/null | head -20
fi

echo ""
echo "Done. Output in: $OUT/"
echo ""
echo "Chainsaw (fast Sigma-based hunt):"
echo "  chainsaw hunt $TARGET --rules sigma/ --mapping mapping.yml -o $OUT/chainsaw.json"
