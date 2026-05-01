#!/bin/bash
# triage.sh — Run this FIRST on ANY unknown file
# Usage: ./triage.sh <file>

FILE="$1"
[ -z "$FILE" ] && echo "Usage: $0 <file>" && exit 1

echo "=========================================="
echo "TRIAGE: $FILE"
echo "=========================================="

echo -e "\n[1] FILE TYPE"
file "$FILE"

echo -e "\n[2] MAGIC BYTES (first 32)"
xxd "$FILE" | head -4

echo -e "\n[3] STRINGS — FLAG HUNT"
strings "$FILE" | grep -iE "flag\{|CTF\{|ctf\{" | head -20

echo -e "\n[4] STRINGS — INTERESTING"
strings "$FILE" | grep -iE "password|passwd|secret|key|token|admin|root|flag|hidden" | head -30

echo -e "\n[5] BINWALK — EMBEDDED FILES"
binwalk "$FILE"

echo -e "\n[6] EXIF METADATA"
exiftool "$FILE" 2>/dev/null || echo "exiftool not available or not applicable"

echo -e "\n[7] ENTROPY (high entropy = encrypted/compressed)"
ent "$FILE" 2>/dev/null || echo "install 'ent' for entropy: sudo apt install ent"

echo -e "\n[8] FILE SIZE"
wc -c "$FILE"

echo -e "\n=========================================="
echo "Triage complete. Next: memory.sh / disk.sh / net.sh / stego.sh"
echo "=========================================="
