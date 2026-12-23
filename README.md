# ForensiX – Multi-Format Steganography and Digital Forensics Toolkit

ForensiX supports message hiding and extraction for PNG/BMP images, PCM WAV
audio, and TXT/DOCX documents. Every file uploaded in a Hide Message or Extract
Message workflow is automatically identified and analyzed. The report is
read-only and can be downloaded as JSON, even when the file is unsupported for
steganography.

## Installation

Use Python 3.10 or newer, then install the project dependencies:

```powershell
py -3 -m pip install -r requirements.txt
```

## Run the application

From the project directory:

```powershell
py -3 main.py
```

Choose an image, audio, or document workflow and upload a file. Its **File
Metadata Report** appears automatically with basic file information,
format-specific metadata, possible forensic observations, and a JSON download.
Unsupported steganography formats still receive a report and a separate
message explaining why hiding or extraction is unavailable. The report also
shows the first 16 bytes in hexadecimal, identifies the format from its
signature, and compares that result with the filename extension.

The report also checks for bytes following the expected structural end of
JPEG, PNG, GIF, PDF, and WAV files. It parses JPEG markers, PNG chunks and CRC,
GIF blocks, the latest valid PDF `startxref`/`%%EOF` revision (ignoring trailing
whitespace), and the WAV RIFF size declaration. When extra bytes are found, the
report includes their offset, size, and a short hexadecimal preview. Other
formats are marked as unsupported for this check; malformed or incomplete
files are reported separately. Appended bytes are an observation for further
investigation, not proof of hidden or malicious content. This check is skipped
for files larger than 50 MiB.

An unrecognized signature or an extension mismatch is an observation for
review, not a conclusion that a file is malicious. Empty files have no header
bytes and are reported as having an unknown or unsupported signature.

## Metadata coverage

Signature-based detection and specialized parsers are provided for common
raster images (PNG, JPEG, BMP, GIF, TIFF, and WEBP), SVG, WAV and common tagged
audio formats (MP3, FLAC, AAC, OGG, and M4A), DOCX/XLSX/PPTX, PDF, ZIP/TAR/GZIP,
JSON, XML, CSV, and common text files. Video formats (MP4, AVI, MKV, MOV, and
WEBM), legacy Office documents, RAR/7Z, and unknown formats receive basic
identification and file information when recognized; internal metadata is
marked unavailable when no safe specialized parser is configured.

Archive contents are never extracted. At most 1000 entries and 100 names are
reported. Format-specific parsing is skipped above 50 MiB; archive and
structured-data parsing have a separate 10 MiB limit. The SHA-256 hash and
basic file information are still reported when format-specific parsing is
limited. ZIP-based Office subtype detection is also bounded to 10 MiB; for
larger packages the report identifies the ZIP signature and marks the Office
subtype as unverified. Browser uploads do not provide the source file's
filesystem creation or modification timestamps.

Missing or inconsistent metadata is not, by itself, evidence that a file is
malicious or has been altered. Plain-text files generally have no standard
embedded document metadata. Observations are possible indicators that require
further investigation, not conclusions about authenticity or tampering.

## Tests

Run the test suite from the project directory:

```powershell
py -3 -m pytest -q
```
