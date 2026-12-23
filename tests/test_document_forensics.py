from datetime import datetime
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from docx import Document
from pypdf import PdfWriter
from pypdf.actions import JavaScript
from pypdf.generic import DictionaryObject, NameObject, NumberObject
import pytest

from forensics.document_forensics import analyze_document_file
from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)


def _docx_bytes_with_findings() -> bytes:
    document = Document()
    document.add_paragraph("Public text")
    document.comments.add_comment("Reviewer note", author="Reviewer")
    document.core_properties.title = "Incident notes"
    document.core_properties.author = "Forensics analyst"
    document.core_properties.created = datetime(2024, 1, 2, 3, 4)
    output = BytesIO()
    document.save(output)

    source_bytes = output.getvalue()
    with ZipFile(BytesIO(source_bytes), "r") as source:
        parts = {item.filename: source.read(item.filename) for item in source.infolist()}
    revision_markup = (
        '<w:p><w:ins w:id="7" w:author="Analyst"><w:r><w:t>'
        "inserted\u200b</w:t></w:r></w:ins><w:del w:id=\"8\" "
        'w:author="Analyst"><w:r><w:delText>deleted</w:delText></w:r>'
        "</w:del><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden</w:t></w:r></w:p>"
    ).encode("utf-8")
    parts["word/document.xml"] = parts["word/document.xml"].replace(
        b"</w:body>", revision_markup + b"</w:body>"
    )
    result = BytesIO()
    with ZipFile(result, "w", compression=ZIP_DEFLATED) as package:
        for name, content in parts.items():
            package.writestr(name, content)
        package.writestr("word/embeddings/object.bin", b"sample object")
    return result.getvalue()


def _pdf_bytes_with_attachment_and_javascript() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    attachment = b"attachment data must not be extracted"
    writer.add_attachment("evidence.txt", attachment)
    attachment_tree = writer._root_object["/Names"]["/EmbeddedFiles"]
    file_specification = attachment_tree["/Names"][1]
    embedded_stream = file_specification["/EF"]["/F"].get_object()
    embedded_stream[NameObject("/Params")] = DictionaryObject(
        {NameObject("/Size"): NumberObject(len(attachment))}
    )
    writer.add_metadata(
        {"/Title": "Evidence report", "/Author": "Forensics analyst"}
    )
    writer.add_open_action(JavaScript("app.alert('not executed')"))
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def test_txt_reports_hidden_unicode_and_whitespace_observations() -> None:
    text = (
        "normal text\u200b with \u0430 lookalike\u00a0and"
        "        a long space run\n"
    )

    result = analyze_document_file("notes.txt", text.encode("utf-8"))
    analysis = result.report.to_dict()["analysis"]
    text_analysis = analysis["text_analysis"]

    assert analysis["structure"]["encoding"] == "UTF-8"
    assert text_analysis["zero_width_character_counts"]["ZERO WIDTH SPACE"] == 1
    assert text_analysis["confusable_character_counts"][0]["character"] == "\u0430"
    assert text_analysis["unusual_whitespace_counts"]
    assert text_analysis["long_space_run_count"] == 1
    assert text_analysis["extracted_text_preview"] == text


def test_docx_reports_comments_revisions_hidden_text_and_embedded_objects() -> None:
    result = analyze_document_file(
        "case.docx", _docx_bytes_with_findings()
    )
    analysis = result.report.to_dict()["analysis"]
    structure = analysis["structure"]

    assert structure["tracked_change_counts"]["ins"] == 1
    assert structure["tracked_change_counts"]["del"] == 1
    assert structure["hidden_run_marker_count"] == 1
    assert structure["comment_count"] == 1
    assert structure["embedded_object_count"] == 1
    assert structure["embedded_objects"][0]["size_bytes"] == len(b"sample object")
    assert result.report.metadata_report.metadata["Title"] == "Incident notes"
    assert result.report.metadata_report.metadata["Author"] == "Forensics analyst"
    assert result.report.metadata_report.metadata["Created"].startswith("2024-01-02")
    assert analysis["text_analysis"]["zero_width_character_counts"][
        "ZERO WIDTH SPACE"
    ] == 1
    assert any("not extracted" in item for item in result.report.observations)


def test_pdf_reports_attachments_and_javascript_without_executing_them() -> None:
    result = analyze_document_file(
        "evidence.pdf", _pdf_bytes_with_attachment_and_javascript()
    )
    structure = result.report.to_dict()["analysis"]["structure"]

    assert structure["page_count"] == 1
    assert structure["embedded_file_count_listed"] == 1
    assert structure["embedded_files"][0]["name"] == "evidence.txt"
    assert structure["embedded_files"][0]["size_bytes"] == len(
        b"attachment data must not be extracted"
    )
    assert structure["javascript_action_count"] >= 1
    assert structure["javascript_executed"] is False
    assert structure["stream_contents_decompressed"] is False
    assert result.report.metadata_report.metadata["Title"] == "Evidence report"
    assert result.report.metadata_report.metadata["Author"] == "Forensics analyst"


def test_rejects_unsupported_and_corrupt_documents() -> None:
    with pytest.raises(UnsupportedForensicFormatError):
        analyze_document_file("image.png", b"\x89PNG\r\n\x1a\n")

    with pytest.raises(ForensicAnalysisError):
        analyze_document_file("broken.docx", b"PK\x03\x04truncated")

    with pytest.raises(ForensicAnalysisError):
        analyze_document_file("broken.pdf", b"%PDF-1.7")


def test_applies_document_file_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "forensics.document_forensics.MAX_DOCUMENT_FILE_BYTES", 4
    )

    with pytest.raises(ForensicResourceLimitError):
        analyze_document_file("notes.txt", b"this text is too long")
