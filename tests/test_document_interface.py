from io import BytesIO
from pathlib import Path

from docx import Document
import pytest
from streamlit.testing.v1 import AppTest

from steganography.document_stego import inspect_document


_APP_PATH = Path(__file__).parents[1] / "interface" / "app.py"


def _document_bytes(extension: str) -> bytes:
    if extension == ".txt":
        return "Visible TXT content stays unchanged.\n".encode("utf-8")

    document = Document()
    document.add_paragraph("Visible DOCX content stays unchanged.")
    output = BytesIO()
    document.save(output)
    return output.getvalue()


@pytest.mark.parametrize(
    ("extension", "mime_type"),
    [
        (".txt", "text/plain"),
        (
            ".docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
    ],
)
def test_document_hide_compare_and_extract_ui(
    extension: str, mime_type: str
) -> None:
    filename = f"source{extension}"
    original_bytes = _document_bytes(extension)
    app = AppTest.from_file(str(_APP_PATH), default_timeout=15).run()
    app.sidebar.radio[0].set_value("Document Steganography").run()
    app.file_uploader[0].set_value((filename, original_bytes, mime_type)).run()

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert not any(
        "Document information:" in item.label for item in app.expander
    )
    assert not any(
        item.label in {"Filename", "File format", "File size", "Paragraphs", "Words"}
        for item in app.metric
    )
    app.text_area[1].set_value("Document interface round trip").run()
    next(button for button in app.button if button.label == "Hide Message").click().run()

    assert not app.exception
    stego_bytes = app.session_state["document_compare_stego_bytes"]
    assert not any(
        "Document information:" in item.label for item in app.expander
    )
    stego_filename = app.session_state["document_compare_stego_filename"]
    assert stego_bytes != original_bytes
    assert app.session_state["document_compare_original_bytes"] == original_bytes
    assert inspect_document(stego_bytes, stego_filename).visible_text == (
        inspect_document(original_bytes, filename).visible_text
    )

    app.file_uploader[1].set_value(
        (stego_filename, stego_bytes, mime_type)
    ).run()
    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    next(
        button for button in app.button if button.label == "Extract Message"
    ).click().run()

    assert not app.exception
    assert any(
        item.value == "Document interface round trip" for item in app.text_area
    )


def test_pdf_gets_metadata_report_but_no_document_steganography() -> None:
    app = AppTest.from_file(str(_APP_PATH), default_timeout=15).run()
    app.sidebar.radio[0].set_value("Document Steganography").run()
    pdf_bytes = b"%PDF-1.7\n"

    app.file_uploader[0].set_value(
        ("report.pdf", pdf_bytes, "application/pdf")
    ).run()

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert any(
        "PDF files can be analyzed, but message hiding" in item.value
        for item in app.info
    )

    app.file_uploader[1].set_value(
        ("report.pdf", pdf_bytes, "application/pdf")
    ).run()

    assert not app.exception
    assert any(
        "PDF files can be analyzed, but message extraction" in item.value
        for item in app.info
    )
