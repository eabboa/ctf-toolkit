#!/bin/bash
TARGET=$1
echo "=== FILE TYPE ==="
file $TARGET
echo "=== MAGIC BYTES ==="
xxd $TARGET | head -5
echo "=== STRINGS (flag hunt) ==="
strings $TARGET | grep -iE "flag\{|ctf\{|CTF\{"
echo "=== BINWALK ==="
binwalk $TARGET
echo "=== EXIF ==="
exiftool $TARGET 2>/dev/null
echo "=== SIZE ==="
ls -lah $TARGET