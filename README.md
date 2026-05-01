Any unknown file → triage.sh       (30 seconds, always first)
     ↓
Memory dump (.raw/.mem/.vmem) → memory.sh    (auto-runs 15+ Volatility plugins)

Disk image (.dd/.img/.e01)    → disk.sh      (carving + timeline + ADS + strings)

PCAP (.pcap/.pcapng)          → net.sh       (HTTP objects + DNS exfil + creds + C2 ports)

Image/audio/text              → stego.sh     (steghide + zsteg + binwalk + base64 detect)

.evtx / .log files            → logs.sh      (critical Event IDs + attack signatures)
