#!/bin/bash
# stego.sh — Full steganography & encoding sweep
# Usage: ./stego.sh <file>

FILE="$1"
OUT="./stego_output"
[ -z "$FILE" ] && echo "Usage: $0 <file>" && exit 1

mkdir -p "$OUT"
EXT="${FILE##*.}"
echo "File: $FILE"
echo "Extension: .$EXT"
echo ""

echo "=== STEP 1: BASIC RECON ==="
file "$FILE"
exiftool "$FILE" 2>/dev/null | grep -iE "comment|description|artist|author|software|gps|warning|error"
echo "Size: $(wc -c < "$FILE") bytes"

echo ""
echo "=== STEP 2: STRING FLAG HUNT ==="
strings "$FILE" | grep -iE "flag\{|CTF\{" | tee "$OUT/string_flags.txt"
[ -s "$OUT/string_flags.txt" ] && echo "FLAGS FOUND IN STRINGS ^^^" || echo "No flags in strings."

echo ""
echo "=== STEP 3: BINWALK ==="
binwalk "$FILE" | tee "$OUT/binwalk.txt"
EMBEDDED=$(grep -c "0x" "$OUT/binwalk.txt" 2>/dev/null)
if [ "$EMBEDDED" -gt 1 ]; then
    echo "[!] Embedded files detected — running extraction..."
    binwalk -e "$FILE" -C "$OUT/extracted/" 2>/dev/null
    echo "Extracted to: $OUT/extracted/"
    find "$OUT/extracted/" -type f 2>/dev/null
fi

echo ""
echo "=== STEP 4: STEGHIDE (JPEG/WAV) ==="
if echo "$EXT" | grep -iqE "jpg|jpeg|wav|bmp|au"; then
    echo "[*] Trying blank password..."
    steghide extract -sf "$FILE" -p "" -f -q 2>/dev/null && echo "[!] EXTRACTED with blank password!"
    echo "[*] Trying common passwords..."
    for PASS in "flag" "ctf" "password" "secret" "admin" "1234" "steganography" "hidden"; do
        RESULT=$(steghide extract -sf "$FILE" -p "$PASS" -f -q 2>&1)
        echo "$RESULT" | grep -v "^$" && echo "[!] Password: $PASS"
    done
    echo "[*] Brute force with rockyou (stegseek)..."
    stegseek "$FILE" /usr/share/wordlists/rockyou.txt "$OUT/steghide_out.txt" 2>/dev/null || \
    stegseek "$FILE" ~/rockyou.txt "$OUT/steghide_out.txt" 2>/dev/null || \
    echo "stegseek not found or rockyou not at default path"
fi

echo ""
echo "=== STEP 5: ZSTEG (PNG/BMP) ==="
if echo "$EXT" | grep -iqE "png|bmp"; then
    echo "[*] Running zsteg (all methods)..."
    zsteg -a "$FILE" 2>/dev/null | grep -iE "flag\{|CTF\{|text|ascii" | tee "$OUT/zsteg.txt" | head -30
    [ -s "$OUT/zsteg.txt" ] && echo "[!] zsteg found something!" || echo "Nothing from zsteg."
fi

echo ""
echo "=== STEP 6: ENCODING DETECTION ON STRINGS ==="
echo "[*] Checking for base64 in strings..."
strings "$FILE" | grep -E "^[A-Za-z0-9+/]{20,}={0,2}$" | while read LINE; do
    DECODED=$(echo "$LINE" | base64 -d 2>/dev/null | strings)
    [ -n "$DECODED" ] && echo "Base64 decoded: $DECODED"
done | grep -iE "flag|CTF|{" | tee "$OUT/base64_hits.txt"

echo ""
echo "[*] Checking for hex strings..."
strings "$FILE" | grep -E "^[0-9a-fA-F]{20,}$" | while read LINE; do
    DECODED=$(echo "$LINE" | xxd -r -p 2>/dev/null | strings)
    [ -n "$DECODED" ] && echo "Hex decoded: $DECODED"
done | grep -iE "flag|CTF|{" | tee "$OUT/hex_hits.txt"

echo ""
echo "=== STEP 7: METADATA DEEP DUMP ==="
exiftool "$FILE" 2>/dev/null | tee "$OUT/exif.txt"
echo ""
echo "Comments/hidden fields:"
grep -iE "comment|description|xmp|iptc|user|note" "$OUT/exif.txt"

echo ""
echo "=== STEP 8: HEX INSPECTION (look for appended data) ==="
echo "[Last 64 bytes — data appended after file end:]"
tail -c 128 "$FILE" | xxd
echo ""
echo "[Checking for appended ZIP/RAR after image:]"
binwalk "$FILE" | grep -iE "zip|rar|7z|gzip|tar"

echo ""
echo "=== STEP 9: SPECTROGRAM HINT (audio files) ==="
if echo "$EXT" | grep -iqE "mp3|wav|ogg|flac"; then
    echo "[!] Audio file detected."
    echo "Manual step: Open in Audacity → Spectrogram view → look for text patterns"
    echo "Also try: mp3stego, hideme, sonic visualizer"
    command -v sox &>/dev/null && sox "$FILE" -n spectrogram -o "$OUT/spectrogram.png" && echo "Spectrogram saved: $OUT/spectrogram.png"
fi

echo ""
echo "=== SUMMARY ==="
echo "Flag hits:"
cat "$OUT/string_flags.txt" "$OUT/base64_hits.txt" "$OUT/hex_hits.txt" "$OUT/zsteg.txt" 2>/dev/null | grep -iE "flag\{|CTF\{" | sort -u
echo ""
echo "All output in: $OUT/"
echo ""
echo "If still stuck — try CyberChef Magic: https://gchq.github.io/CyberChef/#recipe=Magic(3,false,false,'')"
