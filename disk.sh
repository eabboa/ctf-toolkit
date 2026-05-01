#!/bin/bash
# disk.sh — Disk image automated analysis
# Usage: ./disk.sh <disk.dd>

FILE="$1"
OUT="./disk_output"
[ -z "$FILE" ] && echo "Usage: $0 <disk_image>" && exit 1

mkdir -p "$OUT/carved"
echo "Disk image: $FILE"
echo "Output: $OUT/"
echo ""

echo "=== STEP 1: IMAGE INFO ==="
file "$FILE"
echo ""
mmls "$FILE" 2>/dev/null | tee "$OUT/partitions.txt" || fdisk -l "$FILE" 2>/dev/null | tee "$OUT/partitions.txt"

echo ""
echo "=== STEP 2: FILE SYSTEM INFO ==="
fsstat "$FILE" 2>/dev/null | tee "$OUT/fsstat.txt" | head -30

echo ""
echo "=== STEP 3: ALL FILES (including deleted) ==="
fls -r "$FILE" 2>/dev/null | tee "$OUT/all_files.txt" | wc -l
echo "Total file entries. Deleted files:"
grep "^\*" "$OUT/all_files.txt" | tee "$OUT/deleted_files.txt" | wc -l

echo ""
echo "=== STEP 4: FLAG HUNT IN FILENAMES ==="
grep -iE "flag|secret|hidden|password|key|ctf" "$OUT/all_files.txt" | tee "$OUT/suspicious_names.txt"

echo ""
echo "=== STEP 5: BINWALK — EMBEDDED FILES ==="
binwalk "$FILE" | tee "$OUT/binwalk.txt"
echo "[Run 'binwalk -e $FILE' to extract if anything found above]"

echo ""
echo "=== STEP 6: FILE CARVING (foremost) ==="
echo "[Carving deleted/unallocated files...]"
foremost -i "$FILE" -o "$OUT/carved" -T 2>/dev/null
echo "Carved files:"
find "$OUT/carved" -type f | head -30

echo ""
echo "=== STEP 7: UNALLOCATED SPACE — STRING HUNT ==="
echo "[Extracting unallocated blocks...]"
blkls "$FILE" 2>/dev/null > "$OUT/unallocated.raw"
strings "$OUT/unallocated.raw" | grep -iE "flag\{|CTF\{" | tee "$OUT/unalloc_flags.txt"
echo "Flag candidates in unallocated space: $(wc -l < "$OUT/unalloc_flags.txt")"

echo ""
echo "=== STEP 8: TIMELINE ==="
echo "[Building filesystem timeline...]"
fls -r -m "/" "$FILE" 2>/dev/null > "$OUT/bodyfile.txt"
mactime -b "$OUT/bodyfile.txt" -d 2>/dev/null > "$OUT/timeline.csv"
echo "Timeline: $OUT/timeline.csv ($(wc -l < "$OUT/timeline.csv") events)"
echo "Most recent activity:"
tail -20 "$OUT/timeline.csv"

echo ""
echo "=== STEP 9: ALTERNATE DATA STREAMS (NTFS) ==="
fls -r "$FILE" 2>/dev/null | grep ":" | tee "$OUT/ads.txt"
[ -s "$OUT/ads.txt" ] && echo "ADS found! Extract with: icat $FILE INODE:STREAM" || echo "No ADS detected"

echo ""
echo "=== STEP 10: STRINGS ON FULL IMAGE ==="
echo "[Hunting flags in raw image...]"
strings "$FILE" | grep -iE "flag\{|CTF\{" | tee "$OUT/raw_flags.txt"
strings -el "$FILE" | grep -iE "flag\{|CTF\{" >> "$OUT/raw_flags.txt"
echo "Raw flag hits: $(wc -l < "$OUT/raw_flags.txt")"
cat "$OUT/raw_flags.txt"

echo ""
echo "Done. Key outputs:"
echo "  $OUT/deleted_files.txt  — Deleted file inodes (extract with: icat $FILE INODE > file)"
echo "  $OUT/timeline.csv       — Filesystem timeline (open in spreadsheet)"
echo "  $OUT/carved/            — Carved files by type"
echo "  $OUT/ads.txt            — Alternate Data Streams (NTFS)"
echo "  $OUT/raw_flags.txt      — Direct flag hits"
echo ""
echo "To extract a deleted file: icat $FILE <inode_number> > recovered_file"
echo "To open in Autopsy: create new case → add $FILE as data source"
