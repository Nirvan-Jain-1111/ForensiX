from io import BytesIO
import re

from docx import Document
import pytest

from steganography.document_stego import (
    CorruptedHiddenMessageError,
    DocumentInfo,
    InvalidDocumentError,
    NoHiddenMessageError,
    UnsupportedDocumentFormatError,
    embed_message,
    extract_message,
    inspect_document,
)


_ZERO_WIDTH_RUN = re.compile("[\u200b\u200c]+")


def _docx_bytes(
    include_content: bool = True,
    unrelated_zero_width: bool = False,
) -> bytes:
    document = Document()
    if include_content:
        document.add_paragraph("A visible paragraph.")
        table = document.add_table(rows=1, cols=2)
        table.cell(0, 0).text = "Left cell"
        table.cell(0, 1).text = "Right cell"
        document.sections[0].header.paragraphs[0].text = "Header text"
        document.sections[0].footer.paragraphs[0].text = "Footer text"
    if unrelated_zero_width:
        document.add_paragraph("\u200b\u200c\u200b")

    output = BytesIO()
    document.save(output)
    return output.getvalue()


def test_txt_message_round_trip_preserves_visible_text_and_original_bytes() -> None:
    original_bytes = "Title\nVisible text stays exactly the same.\n".encode("utf-8")
    original_info = inspect_document(original_bytes, "notes.txt")

    stego_bytes = embed_message(original_bytes, "notes.txt", "forensic note")

    assert extract_message(stego_bytes, "notes_stego.txt") == "forensic note"
    assert inspect_document(stego_bytes, "notes_stego.txt").visible_text == (
        original_info.visible_text
    )
    assert inspect_document(original_bytes, "notes.txt").visible_text == (
        original_info.visible_text
    )


def test_docx_message_round_trip_preserves_text_tables_and_headers() -> None:
    original_bytes = _docx_bytes()
    original_info = inspect_document(original_bytes, "evidence.docx")

    stego_bytes = embed_message(original_bytes, "evidence.docx", "document evidence")
    stego_info = inspect_document(stego_bytes, "evidence_stego.docx")

    assert extract_message(stego_bytes, "evidence_stego.docx") == "document evidence"
    assert stego_info.visible_text == original_info.visible_text
    assert "Left cell | Right cell" in stego_info.visible_text
    assert "Header text" in stego_info.visible_text
    assert "Footer text" in stego_info.visible_text
    assert isinstance(stego_info, DocumentInfo)
    assert inspect_document(original_bytes, "evidence.docx").visible_text == (
        original_info.visible_text
    )


@pytest.mark.parametrize(
    "message",
    [
        "  spaces, punctuation! #tag / path: C:\\evidence  ",
        "English, 日本語, العربية, Ελληνικά, हिन्दी",
    ],
)
def test_extracts_special_characters_and_multiple_languages(message: str) -> None:
    stego_bytes = embed_message(b"Visible text", "sample.txt", message)

    assert extract_message(stego_bytes, "sample.txt") == message


def test_empty_message_and_empty_txt_document() -> None:
    stego_bytes = embed_message(b"", "empty.txt", "")

    assert inspect_document(stego_bytes, "empty.txt").visible_text == ""
    assert extract_message(stego_bytes, "empty.txt") == ""


def test_empty_docx_document_accepts_a_message() -> None:
    original_bytes = _docx_bytes(include_content=False)
    original_info = inspect_document(original_bytes, "empty.docx")

    stego_bytes = embed_message(original_bytes, "empty.docx", "hidden in blank file")

    assert extract_message(stego_bytes, "empty.docx") == "hidden in blank file"
    assert inspect_document(stego_bytes, "empty.docx").visible_text == (
        original_info.visible_text
    )


@pytest.mark.parametrize(
    ("document_bytes", "filename"),
    [(b"Ordinary text", "ordinary.txt"), (_docx_bytes(), "ordinary.docx")],
)
def test_document_without_hidden_message_is_reported(
    document_bytes: bytes, filename: str
) -> None:
    with pytest.raises(NoHiddenMessageError, match="No .*ForensiX"):
        extract_message(document_bytes, filename)


def test_detects_incomplete_hidden_frame() -> None:
    original_text = "Visible"
    stego_text = embed_message(original_text.encode(), "sample.txt", "message").decode(
        "utf-8"
    )
    match = _ZERO_WIDTH_RUN.match(stego_text)
    assert match is not None
    incomplete_text = match.group()[:-1] + stego_text[match.end() :]

    with pytest.raises(CorruptedHiddenMessageError, match="incomplete"):
        extract_message(incomplete_text.encode("utf-8"), "sample.txt")


def test_rejects_modified_payload_integrity_check() -> None:
    stego_text = embed_message(b"visible", "sample.txt", "integrity").decode("utf-8")
    match = _ZERO_WIDTH_RUN.match(stego_text)
    assert match is not None
    hidden_chars = list(match.group())
    hidden_chars[-1] = "\u200b" if hidden_chars[-1] == "\u200c" else "\u200c"
    corrupted_text = "".join(hidden_chars) + stego_text[match.end() :]

    with pytest.raises(CorruptedHiddenMessageError, match="integrity check"):
        extract_message(corrupted_text.encode("utf-8"), "sample.txt")


def test_unrelated_zero_width_characters_are_not_treated_as_a_message() -> None:
    document_bytes = _docx_bytes(unrelated_zero_width=True)

    with pytest.raises(NoHiddenMessageError):
        extract_message(document_bytes, "unrelated.docx")


def test_rejects_unsupported_extensions_and_mismatched_contents() -> None:
    with pytest.raises(UnsupportedDocumentFormatError):
        inspect_document(b"%PDF-1.7", "report.pdf")
    with pytest.raises(UnsupportedDocumentFormatError):
        inspect_document(b"%PDF-1.7", "report.txt")


def test_reports_corrupt_docx_packages() -> None:
    with pytest.raises(InvalidDocumentError):
        inspect_document(b"PK\x03\x04truncated", "broken.docx")

