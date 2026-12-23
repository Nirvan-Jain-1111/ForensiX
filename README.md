# ForensiX – Multi-Format Steganography and Digital Forensics Toolkit

ForensiX supports message hiding and extraction for PNG/BMP images, PCM WAV
audio, and TXT/DOCX documents. Its Metadata Analysis section reads available
file metadata and exports a JSON report without modifying the uploaded file.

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

Select **Metadata Analysis**, upload a PNG, BMP, WAV, TXT, or DOCX file, and
choose **Analyze metadata**. The report displays file properties and available
metadata, lists observations that may warrant further investigation, and
provides a JSON download.

Missing or inconsistent metadata is not, by itself, evidence that a file is
malicious or has been altered. Plain-text files generally have no standard
embedded document metadata. Browser uploads also do not provide the source
file's filesystem creation or modification timestamps.

## Tests

Run the test suite from the project directory:

```powershell
py -3 -m pytest -q
```
