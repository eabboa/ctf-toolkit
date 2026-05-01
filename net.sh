#!/bin/bash
# net.sh — PCAP automated analysis
# Usage: ./net.sh <file.pcap>

FILE="$1"
OUT="./net_output"
[ -z "$FILE" ] && echo "Usage: $0 <pcap_file>" && exit 1

mkdir -p "$OUT/objects"
echo "PCAP: $FILE"
echo "Output: $OUT/"
echo ""

echo "=== STEP 1: PROTOCOL OVERVIEW ==="
tshark -r "$FILE" -q -z io,phs 2>/dev/null | head -40

echo ""
echo "=== STEP 2: TOP CONVERSATIONS ==="
tshark -r "$FILE" -q -z conv,tcp 2>/dev/null | head -20

echo ""
echo "=== STEP 3: FLAG HUNT (strings) ==="
strings "$FILE" | grep -iE "flag\{|CTF\{" | sort -u | tee "$OUT/flag_strings.txt"

echo ""
echo "=== STEP 4: HTTP REQUESTS ==="
tshark -r "$FILE" -Y "http.request" -T fields \
    -e http.request.method -e http.host -e http.request.uri \
    2>/dev/null | sort -u | tee "$OUT/http_requests.txt" | head -30

echo ""
echo "=== STEP 5: HTTP POST DATA (credentials/uploads) ==="
tshark -r "$FILE" -Y "http.request.method == POST" -T fields \
    -e http.host -e http.request.uri -e urlencoded-form.value \
    2>/dev/null | tee "$OUT/http_posts.txt" | head -20

echo ""
echo "=== STEP 6: DNS QUERIES (exfiltration check) ==="
tshark -r "$FILE" -Y "dns.qry.name" -T fields -e dns.qry.name \
    2>/dev/null | sort | uniq -c | sort -rn | tee "$OUT/dns_queries.txt" | head -30

echo ""
echo "=== STEP 7: LONG DNS SUBDOMAINS (exfiltration) ==="
echo "[Subdomains longer than 20 chars = suspicious]"
tshark -r "$FILE" -Y "dns.qry.name" -T fields -e dns.qry.name \
    2>/dev/null | awk 'length($0) > 20' | sort -u | tee "$OUT/dns_suspicious.txt" | head -20

echo ""
echo "=== STEP 8: CREDENTIALS ==="
tshark -r "$FILE" -Y "http.authbasic" -T fields -e http.authbasic \
    2>/dev/null | tee "$OUT/http_creds.txt"
tshark -r "$FILE" -Y "ftp.request.command == USER || ftp.request.command == PASS" \
    -T fields -e ftp.request.arg 2>/dev/null | tee -a "$OUT/http_creds.txt"

echo ""
echo "=== STEP 9: SUSPICIOUS PORTS ==="
echo "[C2 common ports: 4444, 1337, 8888, 31337, 9001]"
for PORT in 4444 1337 8888 31337 9001 6666 2222; do
    COUNT=$(tshark -r "$FILE" -Y "tcp.port == $PORT" 2>/dev/null | wc -l)
    [ "$COUNT" -gt 0 ] && echo "  Port $PORT: $COUNT packets" && \
        tshark -r "$FILE" -Y "tcp.port == $PORT" -T fields -e ip.src -e ip.dst 2>/dev/null | sort -u
done

echo ""
echo "=== STEP 10: EXPORT HTTP OBJECTS ==="
tshark -r "$FILE" --export-objects "http,$OUT/objects" 2>/dev/null
OBJ_COUNT=$(ls "$OUT/objects" 2>/dev/null | wc -l)
echo "Exported $OBJ_COUNT files to $OUT/objects/"
[ "$OBJ_COUNT" -gt 0 ] && ls -la "$OUT/objects/"

echo ""
echo "=== STEP 11: ICMP DATA (covert channel) ==="
tshark -r "$FILE" -Y "icmp" -T fields -e data.data 2>/dev/null | \
    grep -v "^$" | while read hex; do
        echo "$hex" | xxd -r -p 2>/dev/null | strings
    done | grep -iE "flag\{|CTF\{|[a-zA-Z]{4,}" | head -20 | tee "$OUT/icmp_data.txt"

echo ""
echo "Done. Key files:"
echo "  $OUT/http_requests.txt  — All HTTP endpoints"
echo "  $OUT/http_posts.txt     — POST data / credentials"  
echo "  $OUT/dns_suspicious.txt — Possible DNS exfil"
echo "  $OUT/objects/           — Extracted files from HTTP"
echo "  $OUT/flag_strings.txt   — Direct flag hits"
echo ""
echo "Manual next steps:"
echo "  1. Open Wireshark → File → Export Objects → HTTP (for anything missed)"
echo "  2. Right-click any suspicious stream → Follow → TCP Stream"
echo "  3. Decrypt TLS if key provided: Edit → Preferences → Protocols → TLS"
