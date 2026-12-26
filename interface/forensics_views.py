"""Streamlit views for the independent advanced forensic analyzers."""

from __future__ import annotations

import json
from math import ceil
from pathlib import Path
from typing import Any

import numpy as np
import streamlit as st

from forensics.audio_forensics import AudioForensicsResult, analyze_audio_file
from forensics.document_forensics import (
    DocumentForensicsResult,
    analyze_document_file,
)
from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicReport,
    build_consolidated_forensic_report,
)
from forensics.image_forensics import ImageForensicsResult, analyze_image_file
from forensics.metadata_analysis import MetadataReport


def _render_observations(report: ForensicReport) -> None:
    observations = [
        *report.metadata_report.observations,
        *report.observations,
    ]
    st.subheader("Forensic observations")
    if observations:
        for observation in dict.fromkeys(observations):
            st.info(observation)
    else:
        st.info(
            "No notable statistical observations were generated. This does not "
            "establish that a file is authentic or unchanged."
        )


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


def _render_analysis_error(error: ForensicAnalysisError) -> None:
    st.error(
        f"The uploaded file could not be analyzed: {error}",
        title="Analysis unavailable",
    )


def _channel_statistics(result: ImageForensicsResult) -> list[dict[str, Any]]:
    channels = result.report.analysis["channels"]
    return [
        {
            "Channel": name,
            "Minimum": values["minimum"],
            "Maximum": values["maximum"],
            "Mean": round(values["mean"], 3),
            "Standard deviation": round(values["standard_deviation"], 3),
            "Most common intensity ratio": f"{values['dominant_intensity_ratio']:.1%}",
        }
        for name, values in channels.items()
    ]


def _render_image_analysis(result: ImageForensicsResult) -> None:
    analysis = result.report.analysis
    overview_tab, channels_tab, bitplanes_tab, lsb_tab = st.tabs(
        ["Overview", "RGB channels", "Bit planes", "LSB analysis"]
    )

    with overview_tab:
        st.subheader("Image properties")
        st.table(
            [
                {"Property": "Format", "Value": analysis["format"]},
                {
                    "Property": "Dimensions",
                    "Value": (
                        f"{analysis['dimensions']['width']} × "
                        f"{analysis['dimensions']['height']} pixels"
                    ),
                },
                {
                    "Property": "Total pixels",
                    "Value": f"{analysis['total_pixels']:,}",
                },
                {"Property": "Color mode", "Value": analysis["color_mode"]},
                {
                    "Property": "Distinct RGB colors",
                    "Value": str(analysis["distinct_rgb_colors"]),
                },
            ],
            alt="Image format, dimensions, and color properties",
        )
        st.subheader("Pixel intensity statistics")
        st.table(
            [
                {"Statistic": name.replace("_", " ").title(), "Value": value}
                for name, value in analysis["intensity_statistics"].items()
            ],
            alt="Overall grayscale pixel intensity statistics",
        )

    with channels_tab:
        st.subheader("RGB channel statistics")
        st.table(
            _channel_statistics(result),
            alt="Minimum, maximum, mean, spread, and dominant intensity for RGB",
        )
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
        st.table(
            [
                {
                    "Channel": name,
                    "Zero bits": values["lsb_zero_count"],
                    "One bits": values["lsb_one_count"],
                    "One ratio": f"{values['lsb_one_ratio']:.1%}",
                    "Adjacent transition rate": f"{values['lsb_transition_rate']:.1%}",
                }
                for name, values in analysis["channels"].items()
            ],
            alt="Least-significant-bit counts and transitions in each RGB channel",
        )

    _render_observations(result.report)


def _render_audio_analysis(result: AudioForensicsResult) -> None:
    analysis = result.report.analysis
    overview_tab, waveform_tab, frequency_tab, lsb_tab = st.tabs(
        ["Overview", "Waveform", "Frequency and spectrogram", "LSB analysis"]
    )

    with overview_tab:
        st.subheader("Audio properties")
        properties = analysis["audio_properties"]
        st.table(
            [
                {"Property": "Sample rate", "Value": f"{properties['sample_rate_hz']:,} Hz"},
                {"Property": "Channels", "Value": str(properties["channels"])},
                {
                    "Property": "Duration",
                    "Value": f"{properties['duration_seconds']:.3f} seconds",
                },
                {
                    "Property": "Sample width",
                    "Value": f"{properties['sample_width_bytes']} bytes",
                },
                {
                    "Property": "PCM bitrate",
                    "Value": f"{properties['pcm_bitrate_bits_per_second']:,} bits/s",
                },
                {"Property": "Frames", "Value": f"{properties['frame_count']:,}"},
            ],
            alt="Sample rate, channel count, duration, and PCM properties",
        )
        st.subheader("Amplitude and signal-to-noise observations")
        st.table(
            [
                {
                    "Channel": name,
                    "Minimum": values["minimum"],
                    "Maximum": values["maximum"],
                    "Mean": values["mean"],
                    "RMS amplitude": values["rms"],
                    "Near-full-scale samples": values["clipped_sample_count"],
                }
                for name, values in analysis["waveform_statistics"].items()
            ],
            alt="Per-channel amplitude range, mean, RMS, and clipping counts",
        )
        st.info(analysis["snr_note"])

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
        st.table(
            [
                {
                    "Channel": name,
                    "Zero bits": values["zero_count"],
                    "One bits": values["one_count"],
                    "One ratio": f"{values['one_ratio']:.1%}",
                    "Adjacent transition rate": f"{values['transition_rate']:.1%}",
                }
                for name, values in analysis["lsb_analysis"].items()
            ],
            alt="Least-significant-bit counts and transitions in each audio channel",
        )

    _render_observations(result.report)


def _render_document_analysis(result: DocumentForensicsResult) -> None:
    analysis = result.report.analysis
    overview_tab, text_tab, structure_tab = st.tabs(
        ["Overview", "Text and Unicode", "Document structure"]
    )
    structure = analysis["structure"]
    with overview_tab:
        st.subheader(f"{structure['document_type']} properties")
        st.table(
            [
                {
                    "Property": name.replace("_", " ").title(),
                    "Value": str(value),
                }
                for name, value in structure.items()
                if not isinstance(value, (dict, list))
            ],
            alt="Document metadata and structural summary",
        )

    with text_tab:
        text_analysis = analysis["text_analysis"]
        st.subheader("Extracted text")
        st.caption(
            "The preview is limited to 20,000 characters; the JSON report "
            "indicates whether it was truncated."
        )
        st.code(text_analysis["extracted_text_preview"] or "(No text extracted.)")
        st.subheader("Unicode and whitespace findings")
        st.table(
            [
                {
                    "Finding": "Zero-width character counts",
                    "Result": json.dumps(
                        text_analysis["zero_width_character_counts"],
                        ensure_ascii=False,
                    ),
                },
                {
                    "Finding": "Confusable character counts",
                    "Result": json.dumps(
                        text_analysis["confusable_character_counts"],
                        ensure_ascii=False,
                    ),
                },
                {
                    "Finding": "Unusual whitespace counts",
                    "Result": json.dumps(
                        text_analysis["unusual_whitespace_counts"],
                        ensure_ascii=False,
                    ),
                },
                {
                    "Finding": "Long space or tab runs",
                    "Result": str(text_analysis["long_space_run_count"]),
                },
                {
                    "Finding": "Non-whitespace control characters",
                    "Result": str(
                        text_analysis["control_character_occurrence_count"]
                    ),
                },
            ],
            alt="Zero-width, confusable, whitespace, and control-character findings",
        )

    with structure_tab:
        if structure.get("comments"):
            st.subheader("DOCX comments")
            st.table(
                structure["comments"],
                alt="Comment text and authors found in the DOCX",
            )
        if structure.get("embedded_objects"):
            st.subheader("DOCX embedded objects")
            st.table(
                structure["embedded_objects"],
                alt="Embedded DOCX object names, formats, and package sizes",
            )
        if structure.get("embedded_files"):
            st.subheader("PDF attachments")
            st.table(
                structure["embedded_files"],
                alt="PDF attachment names, detected types, and declared sizes",
            )
        if not any(
            structure.get(key)
            for key in ("comments", "embedded_objects", "embedded_files")
        ):
            st.info(
                "No comments or embedded objects were listed. This does not "
                "prove that the document has no other unusual content."
            )

    _render_observations(result.report)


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
        "Basic file information, metadata, header, and appended-data findings "
        "are already available above."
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
    if result is not None:
        if module == "image":
            _render_image_analysis(result)
        elif module == "audio":
            _render_audio_analysis(result)
        else:
            _render_document_analysis(result)

    _render_consolidated_report_download(
        metadata_report,
        result.report if result is not None else None,
        f"{key_prefix}_consolidated_report",
    )
