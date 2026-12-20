"""Zero-width text steganography for TXT and DOCX documents.

The hidden frame is:
    8-byte ForensiX identifier | 1-byte version | 8-byte payload length |
    32-byte SHA-256 digest | UTF-8 payload

The frame is read most-significant bit first. Zero Width Space encodes 0 and
Zero Width Non-Joiner encodes 1. The length marks the end of the payload.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from docx import Document
from docx.document import Document as DocumentObject
from docx.opc.exceptions import PackageNotFoundError
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table, _Cell
from docx.text.paragraph import Paragraph
from lxml.etree import XMLSyntaxError


_MAGIC = b"FORENSIX"
_VERSION = 1
_LENGTH_FORMAT = ">Q"
_ZERO_WIDTH_SPACE = "\u200b"
_ZERO_WIDTH_NON_JOINER = "\u200c"
_ZERO_WIDTH_CHARS = frozenset((_ZERO_WIDTH_SPACE, _ZERO_WIDTH_NON_JOINER))
_ZERO_WIDTH_RUN = re.compile("[\u200b\u200c]+")
_BITS_TO_ZERO_WIDTH = str.maketrans(
    {"0": _ZERO_WIDTH_SPACE, "1": _ZERO_WIDTH_NON_JOINER}
)
_ZERO_WIDTH_TO_BITS = str.maketrans(
    {_ZERO_WIDTH_SPACE: "0", _ZERO_WIDTH_NON_JOINER: "1"}
)
_FRAME_HEADER_SIZE = (
    len(_MAGIC) + 1 + struct.calcsize(_LENGTH_FORMAT) + hashlib.sha256().digest_size
)
_MAGIC_BITS = "".join(f"{byte:08b}" for byte in _MAGIC)
_DOCX_REQUIRED_PARTS = {"[Content_Types].xml", "word/document.xml"}
_HEADER_FOOTER_NAMES = (
    "header",
    "first_page_header",
    "even_page_header",
    "footer",
    "first_page_footer",
    "even_page_footer",
)


class DocumentSteganographyError(Exception):
    """Base class for expected document steganography errors."""


class UnsupportedDocumentFormatError(DocumentSteganographyError):
    """Raised when the document extension or actual content is unsupported."""


class InvalidDocumentError(DocumentSteganographyError):
    """Raised when a TXT or DOCX document cannot be decoded."""


class NoHiddenMessageError(DocumentSteganographyError):
    """Raised when no valid ForensiX frame exists in the document."""


class CorruptedHiddenMessageError(DocumentSteganographyError):
    """Raised when a ForensiX frame is incomplete or fails its integrity check."""


class DocumentIntegrityError(DocumentSteganographyError):
    """Raised if embedding changes the document's visible text."""


@dataclass(frozen=True)
class DocumentInfo:
    """Visible document text and basic information for the user interface."""

    file_format: str
    visible_text: str
    paragraph_count: int | None
    word_count: int


def _decode_txt(document_bytes: bytes) -> str:
    """Decode common text encodings while rejecting binary-looking TXT files."""
    try:
        if document_bytes.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
            text = document_bytes.decode("utf-8-sig" if document_bytes.startswith(b"\xef") else "utf-16")
        else:
            try:
                text = document_bytes.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    text = document_bytes.decode("cp1252")
                except UnicodeDecodeError:
                    text = document_bytes.decode("latin-1")
    except UnicodeDecodeError as error:
        raise InvalidDocumentError("The TXT file could not be decoded as text.") from error

    if "\x00" in text:
        raise UnsupportedDocumentFormatError(
            "The file contains binary data and is not a supported TXT document."
        )
    return text


def _open_docx(document_bytes: bytes):
    """Validate the ZIP package and parse it without executing document content."""
    try:
        with ZipFile(BytesIO(document_bytes)) as package:
            package_parts = set(package.namelist())
    except BadZipFile as error:
        raise InvalidDocumentError("The DOCX file is corrupted or incomplete.") from error

    if not _DOCX_REQUIRED_PARTS.issubset(package_parts):
        raise UnsupportedDocumentFormatError(
            "The file is not a valid Microsoft Word DOCX document."
        )

    try:
        return Document(BytesIO(document_bytes))
    except (BadZipFile, KeyError, OSError, PackageNotFoundError, ValueError, XMLSyntaxError) as error:
        raise InvalidDocumentError("The DOCX file is corrupted or incomplete.") from error


def _load_document(document_bytes: bytes, filename: str):
    """Check the extension against file contents, then decode TXT or DOCX."""
    if not isinstance(document_bytes, bytes):
        raise TypeError("document_bytes must be bytes")

    extension = Path(filename).suffix.lower()
    if extension not in {".txt", ".docx"}:
        raise UnsupportedDocumentFormatError(
            "Unsupported document format. Upload a TXT or DOCX file."
        )
    if extension == ".txt":
        if document_bytes.startswith((b"PK\x03\x04", b"%PDF-")):
            raise UnsupportedDocumentFormatError(
                "The file contents do not match a plain TXT document."
            )
        return "TXT", _decode_txt(document_bytes)

    if not document_bytes.startswith(b"PK"):
        raise UnsupportedDocumentFormatError(
            "The file contents do not match a DOCX document."
        )
    return "DOCX", _open_docx(document_bytes)


def _iter_block_items(parent):
    """Yield paragraphs and tables in their original order within a container."""
    if isinstance(parent, DocumentObject):
        element = parent.element.body
    elif isinstance(parent, _Cell):
        element = parent._tc
    else:
        element = parent._element

    for child in element.iterchildren():
        if isinstance(child, CT_P):
            yield Paragraph(child, parent)
        elif isinstance(child, CT_Tbl):
            yield Table(child, parent)


def _iter_paragraphs(parent):
    """Walk paragraphs recursively, including paragraphs inside nested tables."""
    for block in _iter_block_items(parent):
        if isinstance(block, Paragraph):
            yield block
        else:
            for row in block.rows:
                for cell in row.cells:
                    yield from _iter_paragraphs(cell)


def _document_stories(document):
    """Return the body and unique headers/footers in this DOCX."""
    yield document
    seen_stories = set()
    for section in document.sections:
        for name in _HEADER_FOOTER_NAMES:
            story = getattr(section, name)
            if story.is_linked_to_previous:
                continue
            story_id = id(story._element)
            if story_id not in seen_stories:
                seen_stories.add(story_id)
                yield story


def _visible_text(text: str) -> str:
    """Remove only the marker characters; all ordinary visible text is retained."""
    return "".join(character for character in text if character not in _ZERO_WIDTH_CHARS)


def _container_preview(parent) -> str:
    """Format paragraphs and table rows as readable text without rebuilding them."""
    sections = []
    for block in _iter_block_items(parent):
        if isinstance(block, Paragraph):
            sections.append(_visible_text(block.text))
        else:
            for row in block.rows:
                cells = [
                    _container_preview(cell).replace("\n", " / ")
                    for cell in row.cells
                ]
                sections.append(" | ".join(cells))
    return "\n".join(sections)


def _docx_preview(document) -> tuple[str, int, list[str]]:
    """Collect readable text, paragraph count, and run text for DOCX content."""
    preview_sections = [_container_preview(document)]
    paragraph_count = sum(1 for _ in _iter_paragraphs(document))
    text_runs = [
        run.text
        for paragraph in _iter_paragraphs(document)
        for run in paragraph.runs
    ]

    for story in list(_document_stories(document))[1:]:
        story_text = _container_preview(story)
        if story_text:
            preview_sections.append(story_text)
        paragraph_count += sum(1 for _ in _iter_paragraphs(story))
        text_runs.extend(
            run.text
            for paragraph in _iter_paragraphs(story)
            for run in paragraph.runs
        )

    return "\n".join(preview_sections), paragraph_count, text_runs


def inspect_document(document_bytes: bytes, filename: str) -> DocumentInfo:
    """Validate a TXT/DOCX file and return visible text and basic statistics."""
    file_format, content = _load_document(document_bytes, filename)
    if file_format == "TXT":
        preview = _visible_text(content)
        paragraph_count = None
    else:
        preview, paragraph_count, _ = _docx_preview(content)

    return DocumentInfo(
        file_format=file_format,
        visible_text=preview,
        paragraph_count=paragraph_count,
        word_count=len(preview.split()),
    )


def _make_frame(message: str) -> bytes:
    """Build the versioned identifier, length, digest, and UTF-8 message frame."""
    payload = message.encode("utf-8")
    return (
        _MAGIC
        + bytes((_VERSION,))
        + struct.pack(_LENGTH_FORMAT, len(payload))
        + hashlib.sha256(payload).digest()
        + payload
    )


def _encode_zero_width(frame: bytes) -> str:
    """Turn frame bytes into a run of invisible zero-width binary characters."""
    bits = "".join(f"{byte:08b}" for byte in frame)
    return bits.translate(_BITS_TO_ZERO_WIDTH)


def _embed_docx(document, encoded_message: str) -> bytes:
    """Append a new text run to an existing paragraph and save a DOCX copy."""
    target_paragraph = next(_iter_paragraphs(document), None)
    if target_paragraph is None:
        target_paragraph = document.add_paragraph()
    target_paragraph.add_run(encoded_message)

    output = BytesIO()
    document.save(output)
    return output.getvalue()


def embed_message(document_bytes: bytes, filename: str, message: str) -> bytes:
    """Hide a message in a new TXT/DOCX byte stream without changing visible text."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")

    original_info = inspect_document(document_bytes, filename)
    encoded_message = _encode_zero_width(_make_frame(message))
    if original_info.file_format == "TXT":
        _, original_text = _load_document(document_bytes, filename)
        output_bytes = (encoded_message + original_text).encode("utf-8")
    else:
        _, document = _load_document(document_bytes, filename)
        output_bytes = _embed_docx(document, encoded_message)

    output_info = inspect_document(output_bytes, filename)
    if output_info.visible_text != original_info.visible_text:
        raise DocumentIntegrityError(
            "The visible document text changed while embedding the message."
        )
    return output_bytes


def _bits_to_bytes(bits: str) -> bytes:
    """Convert a byte-aligned string of binary digits back to bytes."""
    if len(bits) % 8:
        raise CorruptedHiddenMessageError("The hidden document data is incomplete.")
    return bytes(int(bits[offset : offset + 8], 2) for offset in range(0, len(bits), 8))


def _decode_frame(bits: str, start: int) -> str:
    """Read one frame at a candidate identifier and validate its checksum."""
    header_end = start + _FRAME_HEADER_SIZE * 8
    if len(bits) < header_end:
        raise CorruptedHiddenMessageError("The hidden ForensiX header is incomplete.")

    header = _bits_to_bytes(bits[start:header_end])
    version_offset = len(_MAGIC)
    length_offset = version_offset + 1
    digest_offset = length_offset + struct.calcsize(_LENGTH_FORMAT)
    if header[version_offset] != _VERSION:
        raise CorruptedHiddenMessageError("The hidden ForensiX version is unsupported.")

    payload_length = struct.unpack(
        _LENGTH_FORMAT, header[length_offset:digest_offset]
    )[0]
    payload_start = header_end
    payload_end = payload_start + payload_length * 8
    if len(bits) < payload_end:
        raise CorruptedHiddenMessageError("The hidden ForensiX message is incomplete.")

    payload = _bits_to_bytes(bits[payload_start:payload_end])
    expected_digest = header[digest_offset : digest_offset + hashlib.sha256().digest_size]
    if hashlib.sha256(payload).digest() != expected_digest:
        raise CorruptedHiddenMessageError(
            "The hidden ForensiX message failed its integrity check."
        )
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CorruptedHiddenMessageError(
            "The hidden message is not valid UTF-8 text."
        ) from error


def _extract_from_text_runs(text_runs) -> str:
    """Find a framed payload inside zero-width character runs."""
    found_zero_width_run = False
    corruption_error = None
    for text in text_runs:
        for match in _ZERO_WIDTH_RUN.finditer(text):
            found_zero_width_run = True
            bits = match.group().translate(_ZERO_WIDTH_TO_BITS)
            candidate = bits.find(_MAGIC_BITS)
            while candidate >= 0:
                try:
                    return _decode_frame(bits, candidate)
                except CorruptedHiddenMessageError as error:
                    corruption_error = error
                    candidate = bits.find(_MAGIC_BITS, candidate + 1)

    if corruption_error is not None:
        raise CorruptedHiddenMessageError(
            f"A ForensiX marker was found, but its hidden data is damaged: "
            f"{corruption_error}"
        ) from corruption_error
    if found_zero_width_run:
        raise NoHiddenMessageError(
            "No valid ForensiX message was found in the document."
        )
    raise NoHiddenMessageError("No ForensiX hidden message was found in the document.")


def extract_message(document_bytes: bytes, filename: str) -> str:
    """Find, validate, and return a hidden UTF-8 message from TXT or DOCX."""
    file_format, content = _load_document(document_bytes, filename)
    if file_format == "TXT":
        text_runs = [content]
    else:
        _, _, text_runs = _docx_preview(content)
    return _extract_from_text_runs(text_runs)
