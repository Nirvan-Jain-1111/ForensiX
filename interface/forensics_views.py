"""Streamlit views for the independent advanced forensic analyzers."""

from __future__ import annotations

from math import ceil
from pathlib import Path

import numpy as np
import streamlit as st

from forensics.audio_forensics import AudioForensicsResult, analyze_audio_file
from forensics.document_forensics import (
    analyze_document_file,
)
from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicReport,
    build_consolidated_forensic_report,
    build_consolidated_report_rows,
)
from forensics.image_forensics import ImageForensicsResult, analyze_image_file
from forensics.metadata_analysis import MetadataReport


def _render_consolidated_report_download(
    metadata_report: MetadataReport, advanced_report: ForensicReport | None, key: str
) -> None:
    report = build_consolidated_forensic_report(
        metadata_report, advanced_report
    )
    st.download_button(
        "Download Consolidated Report",
        data=report.to_markdown().encode("utf-8"),
        file_name=(
            f"{Path(metadata_report.filename).stem}_"
            "consolidated_forensic_report.md"
        ),
        mime="text/markdown",
        key=key,
    )


def _render_consolidated_report_table(
    metadata_report: MetadataReport, advanced_report: ForensicReport | None
) -> None:
    status_icons = {
        "Available": "✓",
        "Valid": "✓",
        "Consistent": "✓",
        "Generated": "✓",
        "Completed": "✓",
        "Not detected": "✓",
        "Detected": "⚠",
        "Review": "⚠",
        "Limited": "⚠",
        "Unavailable": "—",
        "Not applicable": "—",
        "Not run": "○",
        "Informational": "ℹ",
    }
    rows = build_consolidated_report_rows(metadata_report, advanced_report)
    display_rows = [
        {
            **row,
            "Status / Remarks": (
                f"{status_icons.get(row['Status / Remarks'], '•')} "
                f"{row['Status / Remarks']}"
            ),
        }
        for row in rows
    ]
    st.subheader("Consolidated forensic report")
    st.dataframe(
        display_rows,
        column_order=(
            "Category",
            "Parameter",
            "Value",
            "Status / Remarks",
        ),
        hide_index=True,
        height=560,
        row_height=44,
        alt="Unique file metadata and forensic findings with analysis status",
    )


def _render_analysis_error(error: ForensicAnalysisError) -> None:
    st.error(
        f"The uploaded file could not be analyzed: {error}",
        title="Analysis unavailable",
    )


def _render_image_analysis(result: ImageForensicsResult) -> None:
    analysis = result.report.analysis
    overview_tab, channels_tab, bitplanes_tab, lsb_tab = st.tabs(
        ["Overview", "RGB channels", "Bit planes", "LSB analysis"]
    )

    with overview_tab:
        st.caption(
            "Image properties and pixel statistics are included in the "
            "consolidated forensic report."
        )

    with channels_tab:
        st.subheader("RGB intensity histograms")
        histogram_channels = analysis["channels"]
        st.echarts_chart(
            {
                "legend": {"data": ["Red", "Green", "Blue"]},
                "tooltip": {"trigger": "axis"},
                "xAxis": {"type": "category", "name": "Intensity", "data": list(range(256))},
                "yAxis": {"type": "value", "name": "Pixel count"},
                "series": [
                    {
                        "name": channel_name,
                        "type": "line",
                        "showSymbol": False,
                        "data": histogram_channels[channel_name]["histogram"],
                    }
                    for channel_name in ("Red", "Green", "Blue")
                ],
            },
            alt="RGB intensity distributions across all 256 possible channel values",
        )
        channel_name = st.selectbox(
            "Channel to inspect",
            ["Red", "Green", "Blue"],
            key="advanced_image_channel",
        )
        st.image(
            result.channel_image(channel_name),
            caption=f"{channel_name} channel rendered as grayscale",
            alt=f"Grayscale view of the {channel_name.lower()} channel",
            width="stretch",
        )

    with bitplanes_tab:
        st.write(
            "Choose a color channel and bit position. Bit 0 is the least "
            "significant bit; bit 7 is the most significant."
        )
        plane_channel = st.selectbox(
            "RGB channel",
            ["Red", "Green", "Blue"],
            key="advanced_image_plane_channel",
        )
        plane_index = st.selectbox(
            "Bit plane",
            list(range(8)),
            format_func=lambda value: f"Bit {value}",
            key="advanced_image_plane_index",
        )
        st.image(
            result.bit_plane(plane_channel, plane_index),
            caption=f"{plane_channel} channel, bit {plane_index}",
            alt=(
                f"Black and white visualization of bit {plane_index} "
                f"in the {plane_channel.lower()} channel"
            ),
            width="stretch",
        )

    with lsb_tab:
        st.write(
            "An uneven LSB distribution or transition pattern is a statistical "
            "observation, not proof that a message is hidden."
        )
        st.caption(
            "Per-channel LSB counts and transitions are included in the "
            "consolidated forensic report."
        )


def _render_audio_analysis(result: AudioForensicsResult) -> None:
    overview_tab, waveform_tab, frequency_tab, lsb_tab = st.tabs(
        ["Overview", "Waveform", "Frequency and spectrogram", "LSB analysis"]
    )

    with overview_tab:
        st.caption(
            "Audio properties, amplitude statistics, and signal-to-noise "
            "observations are included in the consolidated forensic report."
        )

    with waveform_tab:
        st.subheader("Waveform")
        preview = result.waveform_preview
        if preview.shape[0] == 0:
            st.info("This WAV file contains no audio frames.")
        else:
            stride = max(1, ceil(preview.shape[0] / 1000))
            indices = np.arange(0, preview.shape[0], stride, dtype=np.int64)
            st.echarts_chart(
                {
                    "legend": {
                        "data": [
                            f"Channel {index + 1}"
                            for index in range(preview.shape[1])
                        ]
                    },
                    "tooltip": {"trigger": "axis"},
                    "xAxis": {
                        "type": "value",
                        "name": "Preview sample index",
                    },
                    "yAxis": {"type": "value", "name": "Normalized amplitude"},
                    "series": [
                        {
                            "name": f"Channel {channel_index + 1}",
                            "type": "line",
                            "showSymbol": False,
                            "data": [
                                [int(index), float(preview[index, channel_index])]
                                for index in indices
                            ],
                        }
                        for channel_index in range(preview.shape[1])
                    ],
                },
                alt="Downsampled audio waveform with normalized amplitude by channel",
            )

    with frequency_tab:
        st.subheader("Frequency spectrum")
        frequencies = result.frequency_hz
        magnitudes = result.frequency_magnitude
        if frequencies.size:
            group_size = max(1, ceil(frequencies.size / 1000))
            peak_indices = [
                start
                + int(np.argmax(magnitudes[start : start + group_size]))
                for start in range(0, frequencies.size, group_size)
            ]
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis"},
                    "xAxis": {"type": "value", "name": "Frequency (Hz)"},
                    "yAxis": {"type": "value", "name": "Magnitude"},
                    "series": [
                        {
                            "type": "line",
                            "showSymbol": False,
                            "data": [
                                [
                                    float(frequencies[index]),
                                    float(magnitudes[index]),
                                ]
                                for index in peak_indices
                            ],
                        }
                    ],
                },
                alt="Audio frequency spectrum, retaining the strongest bin per display range",
            )
        else:
            st.info("No frequency spectrum is available for an empty WAV file.")

        st.subheader("Short-time Fourier transform spectrogram")
        st.image(
            result.spectrogram_image,
            caption="Brighter regions have stronger relative spectral magnitude.",
            alt="Time-frequency spectrogram computed from the audio samples",
            width="stretch",
        )

    with lsb_tab:
        st.write(
            "LSB patterns can vary with the audio content and encoding. They do "
            "not establish that a message is hidden."
        )
        st.caption(
            "Per-channel LSB counts and transition rates are included in the "
            "consolidated forensic report."
        )


def render_optional_advanced_analysis(
    module: str,
    filename: str,
    data: bytes,
    metadata_report: MetadataReport | None,
    key_prefix: str,
) -> None:
    """Run and display a module only after the user requests it."""
    if metadata_report is None:
        return

    module_details = {
        "image": ("Advanced Image Forensics", "image"),
        "audio": ("Advanced Audio Forensics", "audio"),
        "document": ("Advanced Document Forensics", "document"),
    }
    try:
        module_name, display_name = module_details[module]
    except KeyError as error:
        raise ValueError(f"Unknown forensic module: {module}") from error

    result_key = f"{key_prefix}_advanced_forensic_result"
    source_key = f"{key_prefix}_advanced_forensic_sha256"
    if st.session_state.get(source_key) != metadata_report.sha256:
        st.session_state.pop(result_key, None)
        st.session_state[source_key] = metadata_report.sha256

    st.subheader(f"{module_name} (optional)")
    st.caption(
        "Run optional format-specific analysis to add its findings to the "
        "consolidated report."
    )
    run_analysis = st.button(
        "Run Advanced Analysis",
        key=f"{key_prefix}_run_advanced_analysis",
    )
    if run_analysis:
        try:
            with st.spinner(f"Running {display_name} analysis..."):
                if module == "image":
                    result = analyze_image_file(
                        filename, data, metadata_report=metadata_report
                    )
                elif module == "audio":
                    result = analyze_audio_file(
                        filename, data, metadata_report=metadata_report
                    )
                else:
                    result = analyze_document_file(
                        filename, data, metadata_report=metadata_report
                    )
        except ForensicAnalysisError as error:
            st.session_state.pop(result_key, None)
            _render_analysis_error(error)
        else:
            st.session_state[result_key] = result

    result = st.session_state.get(result_key)
    _render_consolidated_report_table(
        metadata_report,
        result.report if result is not None else None,
    )
    if result is not None:
        if module == "image":
            _render_image_analysis(result)
        elif module == "audio":
            _render_audio_analysis(result)

    _render_consolidated_report_download(
        metadata_report,
        result.report if result is not None else None,
        f"{key_prefix}_consolidated_report",
    )
