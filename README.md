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
Metadata Report** appears automatically as one consolidated table with
categories, unique parameters, values, and status remarks. The report includes
basic file information, format-specific metadata, header and appended-data
checks, and forensic observations. A JSON download is also available.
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

## Advanced forensic analysis

Advanced analysis is integrated into the existing Image, Audio, and Document
Steganography sections. Basic metadata, header, and appended-data analysis
still runs automatically when a file is uploaded. Select **Run Advanced
Analysis** to run the corresponding optional analyzer on that same upload;
results persist while the uploaded file stays unchanged. Its findings are added
to the same consolidated table without repeating common file properties. The
**Download Consolidated Report** action exports the table as Markdown. No extra
navigation destinations or uploads are needed.

### Image

Supports PNG, JPEG, BMP, GIF, TIFF, and WEBP raster images. Reports dimensions,
pixel and grayscale intensity statistics, per-channel RGB statistics and
histograms, LSB counts and transitions, channel previews, and selectable bit
planes for each RGB channel. Statistical patterns are observations only; they
do not establish that an image contains hidden data. Analysis is limited to
50 MiB and 16 million pixels. Animated images are analyzed using their first
frame.

### Audio

Supports uncompressed PCM WAV with 8-, 16-, or 32-bit samples. Reports sample
rate, channels, duration, waveform statistics, clipping observations, an FFT
frequency spectrum, an STFT spectrogram, and sample LSB statistics. Waveform
and charts are downsampled for display. Processing is limited to 50 MiB and
8 million sample values. SNR is not estimated without a clean reference or a
validated noise-only segment.

### Documents

Supports PDF, DOCX, and TXT. Reports available document metadata, extracted
text, zero-width and confusable Unicode characters, unusual whitespace, and
format-specific structure such as PDF page/object/attachment/JavaScript
indicators and DOCX comments, revision markers, hidden-text formatting,
embedded objects, and external relationships. Text is limited to 2 million
characters; PDF inspection is capped at 1,000 pages and 2,000 indexed objects.
DOCX package and XML parsing also have entry-count and size limits. Embedded
files and PDF streams are not extracted or decompressed, and scripts, macros,
and JavaScript are never executed. PDF attachment sizes are shown only when
declared in the file; otherwise they are unavailable.

Forensic indicators require human review and are not malware verdicts or proof
of tampering. All three modules reuse the existing dependencies; no additional
packages are required.

## Tests

Run the test suite from the project directory:

```powershell
py -3 -m pytest -q
```
