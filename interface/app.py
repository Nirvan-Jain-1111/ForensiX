"""Streamlit interface for ForensiX steganography and metadata analysis."""

from __future__ import annotations

from io import BytesIO
from inspect import signature
from pathlib import Path

import streamlit as st

from forensics.metadata_analysis import (
    MetadataAnalysisError,
    MetadataReport,
    analyze_metadata_file,
    detect_file_format,
)
from interface.forensics_views import render_optional_advanced_analysis
from steganography.image_lsb import (
    InsufficientCapacityError,
    InvalidStegoImageError,
    SteganographyError,
    embed_message,
    extract_message,
    get_max_message_bytes,
    load_supported_image,
)
from steganography.audio_lsb import (
    AudioData,
    AudioSteganographyError,
    InsufficientAudioCapacityError,
    InvalidStegoAudioError,
    embed_message as embed_audio_message,
    extract_message as extract_audio_message,
    get_available_samples,
    get_max_message_bytes as get_audio_max_message_bytes,
    load_wav,
    write_wav,
)
from steganography.document_stego import (
    CorruptedHiddenMessageError,
    DocumentInfo,
    DocumentSteganographyError,
    NoHiddenMessageError,
    embed_message as embed_document_message,
    extract_message as extract_document_message,
    inspect_document,
)

_IMAGE_WIDTH_SUPPORTED = "width" in signature(st.image).parameters


def _format_size(size: int) -> str:
    return f"{size:,} bytes"


def _render_metadata_report(
    filename: str, data: bytes, key_prefix: str
) -> MetadataReport | None:
    try:
        report = analyze_metadata_file(filename, data)
    except MetadataAnalysisError as error:
        st.error(f"Metadata report could not be generated: {error}")
        return None

    report_data = report.to_dict()
    st.subheader("File Metadata Report")
    st.subheader("Basic file information")
    st.table(
        report_data["basic_file_information"],
        alt=f"Basic file information for {filename}",
    )

    header_analysis = report_data["header_analysis"]
    st.subheader("File header analysis")
    st.table(
        [
            {"Field": "File name", "Value": header_analysis["filename"]},
            {"Field": "File extension", "Value": header_analysis["file_extension"]},
            {
                "Field": "Signature-detected format",
                "Value": header_analysis["detected_format"],
            },
            {
                "Field": "Header bytes (hex)",
                "Value": header_analysis["header_bytes_hex"],
            },
            {
                "Field": "Extension comparison",
                "Value": header_analysis["extension_comparison"],
            },
        ],
        alt=f"File header signature and extension comparison for {filename}",
    )
    st.caption(
        "An unknown signature is not, by itself, evidence that a file is "
        "malicious."
    )
    mismatch_warning = header_analysis["mismatch_warning"]
    if mismatch_warning != "Not Available":
        st.warning(mismatch_warning)

    appended_analysis = report_data["appended_data_analysis"]
    st.subheader("Appended data detection")

    def format_offset(value: int | None) -> str:
        return f"{value:,}" if value is not None else "Not Available"

    st.table(
        [
            {"Field": "File name", "Value": appended_analysis["filename"]},
            {
                "Field": "Detected file format",
                "Value": appended_analysis["detected_format"],
            },
            {"Field": "Appended data status", "Value": appended_analysis["status"]},
            {
                "Field": "Expected end marker or structure",
                "Value": appended_analysis["expected_end_marker"],
            },
            {
                "Field": "Actual file size (bytes)",
                "Value": format_offset(
                    appended_analysis["actual_file_size_bytes"]
                ),
            },
            {
                "Field": "Expected end position (byte offset)",
                "Value": format_offset(
                    appended_analysis["expected_end_position_bytes"]
                ),
            },
            {
                "Field": "Extra data size (bytes)",
                "Value": format_offset(
                    appended_analysis["extra_data_size_bytes"]
                ),
            },
            {
                "Field": "Starting byte offset of extra data",
                "Value": format_offset(
                    appended_analysis["extra_data_offset_bytes"]
                ),
            },
            {
                "Field": "Extra data preview (hex)",
                "Value": appended_analysis["extra_data_hex_preview"],
            },
        ],
        alt=f"Format-specific appended-data analysis for {filename}",
    )
    appended_status = appended_analysis["status"]
    appended_observation = appended_analysis["forensic_observation"]
    if appended_status == "Appended data detected":
        st.warning(
            appended_observation,
            title="Unexpected trailing data detected",
        )
    elif appended_status == "Malformed or incomplete file":
        st.warning(
            appended_observation,
            title="File ending could not be verified",
        )
    else:
        st.info(appended_observation)

    st.subheader("Format-specific metadata")
    st.table(
        [
            {"Field": field, "Value": value}
            for field, value in report_data["metadata"].items()
        ],
        alt=f"Available format-specific metadata for {filename}",
    )

    st.subheader("Forensic observations")
    if report.observations:
        for observation in report.observations:
            if observation in {mismatch_warning, appended_observation}:
                continue
            st.info(observation)
    else:
        st.info(
            "No notable metadata observations were generated. This does not "
            "establish that the file is authentic or unchanged."
        )

    st.download_button(
        "Download JSON report",
        data=report.to_json().encode("utf-8"),
        file_name=f"{Path(filename).stem}_metadata.json",
        mime="application/json",
        key=f"{key_prefix}_metadata_json",
    )
    return report


def _normalized_document_filename(filename: str, detected_format: str) -> str:
    extension = ".txt" if detected_format == "TXT" else ".docx"
    if Path(filename).suffix.lower() == extension:
        return filename
    return f"{Path(filename).stem}{extension}"


def _show_image_information(
    filename: str,
    image,
    file_size: int,
    image_format: str | None = None,
) -> None:
    width, height = image.size
    with st.expander(f"Image information: {filename}", expanded=True):
        columns = st.columns(3)
        columns[0].metric("Filename", filename)
        columns[1].metric("Image format", image_format or image.format or image.mode)
        columns[2].metric("Dimensions", f"{width} × {height}")

        columns = st.columns(3)
        columns[0].metric("Color mode", image.mode)
        columns[1].metric("Total pixels", f"{width * height:,}")
        columns[2].metric("File size", _format_size(file_size))

        st.metric("Maximum message capacity", f"{get_max_message_bytes(image):,} bytes")


def _clear_comparison(kind: str) -> None:
    for suffix in (
        "original_bytes",
        "filename",
        "stego_bytes",
        "stego_filename",
        "message_size",
    ):
        st.session_state.pop(f"{kind}_compare_{suffix}", None)


def _remember_comparison_source(kind: str, source_bytes: bytes, filename: str) -> None:
    state = st.session_state
    if (
        state.get(f"{kind}_compare_original_bytes") != source_bytes
        or state.get(f"{kind}_compare_filename") != filename
    ):
        state[f"{kind}_compare_original_bytes"] = source_bytes
        state[f"{kind}_compare_filename"] = filename
        state.pop(f"{kind}_compare_stego_bytes", None)
        state.pop(f"{kind}_compare_stego_filename", None)
        state.pop(f"{kind}_compare_message_size", None)


def _preview_image(image, caption: str, key: str) -> None:
    full_size = st.checkbox("Full-size preview", key=key)
    if _IMAGE_WIDTH_SUPPORTED:
        st.image(
            image,
            caption=caption,
            width="content" if full_size else "stretch",
        )
    else:
        st.image(image, caption=caption, use_column_width=not full_size)


def _render_image_comparison(
    original_image,
    original_filename: str,
    original_size: int,
    stego_image,
    stego_filename: str,
    stego_size: int,
    key_prefix: str,
) -> None:
    st.info(
        "LSB changes are usually too small to produce an obvious visual difference."
    )
    original_column, stego_column = st.columns(2)
    with original_column:
        st.subheader("Original image")
        _preview_image(
            original_image,
            original_filename,
            f"{key_prefix}_original_full_size",
        )
        _show_image_information(
            original_filename, original_image, original_size
        )
    with stego_column:
        st.subheader("Stego-image")
        _preview_image(
            stego_image,
            stego_filename,
            f"{key_prefix}_stego_full_size",
        )
        _show_image_information(
            stego_filename, stego_image, stego_size, image_format="PNG"
        )


def _render_hide_section() -> None:
    st.subheader("Hide Message")
    st.write("Choose a PNG or BMP image, then enter the text to hide.")
    uploaded_file = st.file_uploader(
        "Upload an image",
        key="hide_image",
    )
    if uploaded_file is None:
        _clear_comparison("image")
        return

    original_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, original_bytes, "image_hide"
    )
    render_optional_advanced_analysis(
        "image", uploaded_file.name, original_bytes, report, "image_hide"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, original_bytes)
    )
    if detected_format not in {"PNG", "BMP"}:
        st.info(
            f"{detected_format} files can be analyzed, but message hiding "
            "currently supports PNG and BMP images only."
        )
        _clear_comparison("image")
        return

    _remember_comparison_source("image", original_bytes, uploaded_file.name)
    try:
        image = load_supported_image(original_bytes)
    except SteganographyError as error:
        _clear_comparison("image")
        st.error(str(error))
        return

    _preview_image(image, uploaded_file.name, "hide_image_full_size")
    _show_image_information(uploaded_file.name, image, len(original_bytes))
    message = st.text_area("Secret message", key="secret_message")
    message_size = len(message.encode("utf-8"))
    capacity = get_max_message_bytes(image)
    st.caption(
        f"Message size: {message_size:,} UTF-8 bytes / {capacity:,} bytes available."
    )

    if st.button("Hide Message", type="primary"):
        try:
            stego_image = embed_message(image, message)
        except InsufficientCapacityError as error:
            st.error(str(error))
            return

        output = BytesIO()
        stego_image.save(output, format="PNG")
        output_bytes = output.getvalue()
        output_filename = f"{Path(uploaded_file.name).stem}_stego.png"
        stego_preview = load_supported_image(output_bytes)
        st.session_state["image_compare_stego_bytes"] = output_bytes
        st.session_state["image_compare_stego_filename"] = output_filename
        st.success("Message hidden. The original image was not modified.")
        _render_image_comparison(
            image,
            uploaded_file.name,
            len(original_bytes),
            stego_preview,
            output_filename,
            len(output_bytes),
            "image_hide_result",
        )
        st.download_button(
            "Download stego-image",
            data=output_bytes,
            file_name=output_filename,
            mime="image/png",
        )


def _render_extract_section() -> None:
    st.subheader("Extract Message")
    st.write("Upload a PNG or BMP image created with this toolkit.")
    uploaded_file = st.file_uploader(
        "Upload a stego-image",
        key="extract_image",
    )
    if uploaded_file is None:
        return

    image_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, image_bytes, "image_extract"
    )
    render_optional_advanced_analysis(
        "image", uploaded_file.name, image_bytes, report, "image_extract"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, image_bytes)
    )
    if detected_format not in {"PNG", "BMP"}:
        st.info(
            f"{detected_format} files can be analyzed, but message extraction "
            "currently supports PNG and BMP images only."
        )
        return

    try:
        image = load_supported_image(image_bytes)
    except SteganographyError as error:
        st.error(str(error))
        return

    _preview_image(image, uploaded_file.name, "extract_image_full_size")
    _show_image_information(uploaded_file.name, image, len(image_bytes))
    if st.button("Extract Message", type="primary"):
        try:
            message = extract_message(image)
        except InvalidStegoImageError as error:
            st.warning(str(error))
            return
        st.success("Message extracted.")
        st.text_area("Extracted message", value=message, height=180, disabled=True)


def _render_image_comparison_tab() -> None:
    st.subheader("Preview and Compare")
    original_bytes = st.session_state.get("image_compare_original_bytes")
    stego_bytes = st.session_state.get("image_compare_stego_bytes")
    if original_bytes is None or stego_bytes is None:
        st.info("Hide a message first to compare the original and stego-images.")
        return

    try:
        original_image = load_supported_image(original_bytes)
        stego_image = load_supported_image(stego_bytes)
    except SteganographyError as error:
        st.error(str(error))
        return

    _render_image_comparison(
        original_image,
        st.session_state["image_compare_filename"],
        len(original_bytes),
        stego_image,
        st.session_state["image_compare_stego_filename"],
        len(stego_bytes),
        "image_compare_tab",
    )


def _show_audio_information(
    filename: str, audio: AudioData, file_size: int
) -> None:
    with st.expander(f"Audio information: {filename}", expanded=True):
        columns = st.columns(3)
        columns[0].metric("Filename", filename)
        columns[1].metric("Audio format", "WAV (PCM)")
        columns[2].metric("Duration", f"{audio.duration_seconds:.2f} seconds")

        columns = st.columns(3)
        columns[0].metric("Sample rate", f"{audio.sample_rate:,} Hz")
        channel_label = "mono" if audio.channels == 1 else "stereo"
        columns[1].metric("Channels", f"{audio.channels} ({channel_label})")
        columns[2].metric(
            "Sample width",
            f"{audio.sample_width} bytes ({audio.sample_width * 8}-bit)",
        )

        columns = st.columns(3)
        columns[0].metric("Audio frames", f"{audio.frame_count:,}")
        columns[1].metric("Total samples", f"{audio.total_samples:,}")
        columns[2].metric("File size", _format_size(file_size))


def _show_audio_preview(audio_bytes: bytes) -> None:
    st.audio(audio_bytes, format="audio/wav")


def _render_audio_comparison() -> None:
    st.subheader("Listen and Compare")
    original_bytes = st.session_state.get("audio_compare_original_bytes")
    stego_bytes = st.session_state.get("audio_compare_stego_bytes")
    if original_bytes is None or stego_bytes is None:
        st.info("Hide a message first to compare the original and stego-audio.")
        return

    try:
        original_audio = load_wav(original_bytes)
        stego_audio = load_wav(stego_bytes)
    except AudioSteganographyError as error:
        st.error(str(error))
        return

    original_column, stego_column = st.columns(2)
    with original_column:
        st.subheader("Original audio")
        _show_audio_preview(original_bytes)
        _show_audio_information(
            st.session_state["audio_compare_filename"],
            original_audio,
            len(original_bytes),
        )
    with stego_column:
        st.subheader("Stego-audio")
        _show_audio_preview(stego_bytes)
        _show_audio_information(
            st.session_state["audio_compare_stego_filename"],
            stego_audio,
            len(stego_bytes),
        )


def _show_document_information(
    filename: str,
    document: DocumentInfo,
    file_size: int,
    message_size: int | None = None,
) -> None:
    with st.expander(f"Document information: {filename}", expanded=True):
        columns = st.columns(3)
        columns[0].metric("Filename", filename)
        columns[1].metric("File format", document.file_format)
        columns[2].metric("File size", _format_size(file_size))

        columns = st.columns(3)
        paragraph_count = (
            "N/A" if document.paragraph_count is None else f"{document.paragraph_count:,}"
        )
        columns[0].metric("Paragraphs", paragraph_count)
        columns[1].metric("Words", f"{document.word_count:,}")
        if message_size is not None:
            columns[2].metric("Hidden message size", _format_size(message_size))


def _preview_document(document: DocumentInfo, key: str) -> None:
    st.text_area(
        "Visible document text",
        value=document.visible_text,
        height=240,
        disabled=True,
        key=key,
    )


def _render_document_hide_section() -> None:
    st.subheader("Hide Message")
    st.write("Upload a TXT or DOCX document, then enter the text to hide.")
    uploaded_file = st.file_uploader(
        "Upload a document",
        key="hide_document",
    )
    if uploaded_file is None:
        _clear_comparison("document")
        return

    original_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, original_bytes, "document_hide"
    )
    render_optional_advanced_analysis(
        "document", uploaded_file.name, original_bytes, report, "document_hide"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, original_bytes)
    )
    if detected_format not in {"TXT", "DOCX"}:
        _clear_comparison("document")
        st.info(
            f"{detected_format} files can be analyzed, but message hiding "
            "currently supports TXT and DOCX documents only."
        )
        return
    document_filename = _normalized_document_filename(
        uploaded_file.name, detected_format
    )

    _remember_comparison_source("document", original_bytes, document_filename)
    try:
        original_info = inspect_document(original_bytes, document_filename)
    except DocumentSteganographyError as error:
        _clear_comparison("document")
        st.error(str(error))
        return

    _preview_document(original_info, "hide_document_preview")
    _show_document_information(
        uploaded_file.name, original_info, len(original_bytes)
    )
    message = st.text_area("Secret message", key="document_secret_message")
    message_bytes = len(message.encode("utf-8"))
    columns = st.columns(2)
    columns[0].metric("Message characters", f"{len(message):,}")
    columns[1].metric("Message size", _format_size(message_bytes))
    st.caption(
        "Zero-width encoding has no fixed document capacity; the file grows "
        "to accommodate the hidden data."
    )

    if st.button("Hide Message", type="primary"):
        try:
            stego_bytes = embed_document_message(
                original_bytes, document_filename, message
            )
            stego_filename = (
                f"{Path(document_filename).stem}_stego"
                f"{Path(document_filename).suffix.lower()}"
            )
            stego_info = inspect_document(stego_bytes, stego_filename)
        except DocumentSteganographyError as error:
            st.error(str(error))
            return

        st.session_state["document_compare_stego_bytes"] = stego_bytes
        st.session_state["document_compare_stego_filename"] = stego_filename
        st.session_state["document_compare_message_size"] = message_bytes
        st.success("Message hidden. The original document was not modified.")

        original_column, stego_column = st.columns(2)
        with original_column:
            st.subheader("Original document")
            _preview_document(original_info, "hide_document_original_result")
            _show_document_information(
                uploaded_file.name, original_info, len(original_bytes)
            )
        with stego_column:
            st.subheader("Stego document")
            _preview_document(stego_info, "hide_document_stego_result")
            _show_document_information(
                stego_filename,
                stego_info,
                len(stego_bytes),
                message_size=message_bytes,
            )

        mime_type = (
            "text/plain"
            if stego_info.file_format == "TXT"
            else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
        st.download_button(
            "Download modified document",
            data=stego_bytes,
            file_name=stego_filename,
            mime=mime_type,
        )
        st.caption(
            "Text editors or document-processing software may remove invisible "
            "characters. Keep the downloaded file unchanged for reliable extraction."
        )


def _render_document_extract_section() -> None:
    st.subheader("Extract Message")
    st.write("Upload a ForensiX TXT or DOCX document.")
    uploaded_file = st.file_uploader(
        "Upload a document",
        key="extract_document",
    )
    if uploaded_file is None:
        return

    document_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, document_bytes, "document_extract"
    )
    render_optional_advanced_analysis(
        "document", uploaded_file.name, document_bytes, report, "document_extract"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, document_bytes)
    )
    if detected_format not in {"TXT", "DOCX"}:
        st.info(
            f"{detected_format} files can be analyzed, but message extraction "
            "currently supports TXT and DOCX documents only."
        )
        return
    document_filename = _normalized_document_filename(
        uploaded_file.name, detected_format
    )

    try:
        document = inspect_document(document_bytes, document_filename)
    except DocumentSteganographyError as error:
        st.error(str(error))
        return

    _preview_document(document, "extract_document_preview")
    _show_document_information(
        uploaded_file.name, document, len(document_bytes)
    )
    if st.button("Extract Message", type="primary"):
        try:
            message = extract_document_message(
                document_bytes, document_filename
            )
        except NoHiddenMessageError as error:
            st.info(str(error))
            return
        except CorruptedHiddenMessageError as error:
            st.error(str(error))
            return
        st.success("Message extracted and integrity check passed.")
        st.text_area(
            "Extracted secret message",
            value=message,
            height=180,
            disabled=True,
        )


def _render_document_comparison() -> None:
    st.subheader("Preview and Compare")
    original_bytes = st.session_state.get("document_compare_original_bytes")
    stego_bytes = st.session_state.get("document_compare_stego_bytes")
    if original_bytes is None or stego_bytes is None:
        st.info("Hide a message first to compare the original and stego documents.")
        return

    original_filename = st.session_state["document_compare_filename"]
    stego_filename = st.session_state["document_compare_stego_filename"]
    try:
        original_info = inspect_document(original_bytes, original_filename)
        stego_info = inspect_document(stego_bytes, stego_filename)
    except DocumentSteganographyError as error:
        st.error(str(error))
        return

    st.info(
        "The secret is represented by zero-width Unicode characters. "
        "It is hidden, not encrypted."
    )
    original_column, stego_column = st.columns(2)
    with original_column:
        st.subheader("Original Document")
        _preview_document(original_info, "compare_document_original")
        _show_document_information(
            original_filename, original_info, len(original_bytes)
        )
    with stego_column:
        st.subheader("Stego Document")
        _preview_document(stego_info, "compare_document_stego")
        _show_document_information(
            stego_filename,
            stego_info,
            len(stego_bytes),
            message_size=st.session_state.get("document_compare_message_size"),
        )
    st.caption(
        "Some editors, copy-paste operations, and text-processing tools may "
        "remove zero-width characters and damage the hidden message."
    )


def _render_document_steganography() -> None:
    st.header("Document Steganography")
    st.caption(
        "TXT and DOCX documents are supported. PDF is not supported yet. "
        "Zero-width encoding hides text but does not encrypt it."
    )
    hide_tab, extract_tab, compare_tab = st.tabs(
        ["Hide Message", "Extract Message", "Preview and Compare"]
    )
    with hide_tab:
        _render_document_hide_section()
    with extract_tab:
        _render_document_extract_section()
    with compare_tab:
        _render_document_comparison()


def _render_audio_hide_section() -> None:
    st.subheader("Hide Message")
    st.write("Upload a PCM WAV file and enter the text to hide.")
    uploaded_file = st.file_uploader(
        "Upload WAV audio",
        key="hide_audio",
    )
    if uploaded_file is None:
        _clear_comparison("audio")
        return

    audio_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, audio_bytes, "audio_hide"
    )
    render_optional_advanced_analysis(
        "audio", uploaded_file.name, audio_bytes, report, "audio_hide"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, audio_bytes)
    )
    if detected_format != "WAV":
        _clear_comparison("audio")
        st.info(
            f"{detected_format} files can be analyzed, but message hiding "
            "currently supports WAV audio only."
        )
        return

    _remember_comparison_source("audio", audio_bytes, uploaded_file.name)
    try:
        audio = load_wav(audio_bytes)
    except AudioSteganographyError as error:
        _clear_comparison("audio")
        st.error(str(error))
        return

    _show_audio_preview(audio_bytes)
    _show_audio_information(uploaded_file.name, audio, len(audio_bytes))
    capacity = get_audio_max_message_bytes(audio)
    message = st.text_area("Secret message", key="audio_secret_message")
    message_size = len(message.encode("utf-8"))
    remaining = capacity - message_size
    st.metric("Total samples", f"{audio.total_samples:,}")
    st.metric("Samples available for message", f"{get_available_samples(audio):,}")
    st.metric("Maximum message capacity", f"{capacity:,} bytes")
    st.caption(f"Message size: {message_size:,} UTF-8 bytes.")
    if remaining >= 0:
        st.caption(f"Remaining capacity after embedding: {remaining:,} bytes.")
    else:
        st.error(f"Message exceeds capacity by {-remaining:,} bytes.")

    if st.button(
        "Embed Message",
        type="primary",
        disabled=message_size > capacity,
    ):
        try:
            modified_audio = embed_audio_message(audio, message)
            output_bytes = write_wav(modified_audio)
        except InsufficientAudioCapacityError as error:
            st.error(str(error))
            return
        except AudioSteganographyError as error:
            st.error(str(error))
            return

        output_filename = f"{Path(uploaded_file.name).stem}_stego.wav"
        st.session_state["audio_compare_stego_bytes"] = output_bytes
        st.session_state["audio_compare_stego_filename"] = output_filename
        st.success("Message hidden. The original audio file was not modified.")
        _show_audio_preview(output_bytes)
        _show_audio_information(
            output_filename,
            modified_audio,
            len(output_bytes),
        )
        st.download_button(
            "Download modified WAV",
            data=output_bytes,
            file_name=output_filename,
            mime="audio/wav",
        )


def _render_audio_extract_section() -> None:
    st.subheader("Extract Message")
    st.write("Upload a WAV file created with ForensiX.")
    uploaded_file = st.file_uploader(
        "Upload modified WAV audio",
        key="extract_audio",
    )
    if uploaded_file is None:
        return

    audio_bytes = uploaded_file.getvalue()
    report = _render_metadata_report(
        uploaded_file.name, audio_bytes, "audio_extract"
    )
    render_optional_advanced_analysis(
        "audio", uploaded_file.name, audio_bytes, report, "audio_extract"
    )
    detected_format = (
        report.detected_format
        if report is not None
        else detect_file_format(uploaded_file.name, audio_bytes)
    )
    if detected_format != "WAV":
        st.info(
            f"{detected_format} files can be analyzed, but message extraction "
            "currently supports WAV audio only."
        )
        return

    try:
        audio = load_wav(audio_bytes)
    except AudioSteganographyError as error:
        st.error(str(error))
        return

    _show_audio_preview(audio_bytes)
    _show_audio_information(uploaded_file.name, audio, len(audio_bytes))
    if st.button("Extract Message", type="primary"):
        try:
            message = extract_audio_message(audio)
        except InvalidStegoAudioError as error:
            st.warning(str(error))
            return
        st.success("Message extracted.")
        st.text_area("Extracted message", value=message, height=180, disabled=True)


def _render_audio_steganography() -> None:
    st.header("Audio Steganography")
    st.caption(
        "Hide or recover text in PCM WAV sample LSBs. LSB steganography hides "
        "messages; it does not encrypt them."
    )
    hide_tab, extract_tab, compare_tab = st.tabs(
        ["Hide Message", "Extract Message", "Listen and Compare"]
    )
    with hide_tab:
        _render_audio_hide_section()
    with extract_tab:
        _render_audio_extract_section()
    with compare_tab:
        _render_audio_comparison()


def _render_about() -> None:
    st.header("About ForensiX")
    st.write(
        "ForensiX is a Digital Forensics and Multi-Format Steganography Toolkit. "
        "Its image, audio, and document modules hide text in lossless image data, "
        "PCM WAV samples, or zero-width Unicode characters. Steganography is not "
        "encryption; encrypt sensitive text separately when confidentiality is "
        "required. Document editors may remove invisible characters."
    )


def main() -> None:
    app_name = "ForensiX – Digital Forensics and Multi-Format Steganography Toolkit"
    st.set_page_config(page_title=app_name, page_icon="🔎")
    st.title(app_name)
    section = st.sidebar.radio(
        "Navigation",
        [
            "Image Steganography",
            "Audio Steganography",
            "Document Steganography",
            "About ForensiX",
        ],
    )
    if section == "Image Steganography":
        st.header("Image Steganography")
        st.caption(
            "Hide or recover text in PNG/BMP images using RGB least-significant "
            "bits. Steganography hides data; it does not encrypt it."
        )
        hide_tab, extract_tab, compare_tab = st.tabs(
            ["Hide Message", "Extract Message", "Preview and Compare"]
        )
        with hide_tab:
            _render_hide_section()
        with extract_tab:
            _render_extract_section()
        with compare_tab:
            _render_image_comparison_tab()
    elif section == "Audio Steganography":
        _render_audio_steganography()
    elif section == "Document Steganography":
        _render_document_steganography()
    else:
        _render_about()


if __name__ == "__main__":
    main()
