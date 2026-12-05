# Exports

This folder is intentionally empty.

No files were exported from the capture: exported objects could contain live malware (see `Notes/01_acquisition_notes.md`, section 5, and the report's Section 7). Wireshark's **File → Export Objects** was never used.

Analysis outputs are kept as text instead:

- `Notes/02_analysis_findings.md` – the full analysis record
- `Notes/streams/http_stream_whitepepper_frames24500-24601.txt` – transcript of the plain-HTTP C2 exchange (copied as text; do not open as HTML)
- `Screenshots/` – screenshots 11–31

Anything placed here is excluded from the repository by `.gitignore`, except this file and `.gitkeep`.
