from io import BytesIO
import wave

import numpy as np
import pytest

from forensics.audio_forensics import analyze_audio_file
from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)


def _wav_bytes(
    samples: np.ndarray,
    *,
    sample_rate: int = 8000,
    sample_width: int = 2,
) -> bytes:
    output = BytesIO()
    with wave.open(output, "wb") as wav_file:
        wav_file.setnchannels(1 if samples.ndim == 1 else samples.shape[1])
        wav_file.setsampwidth(sample_width)
        wav_file.setframerate(sample_rate)
        if sample_width == 2:
            data = samples.astype("<i2").tobytes()
        elif sample_width == 1:
            data = samples.astype(np.uint8).tobytes()
        else:
            data = samples.astype("<i4").tobytes()
        wav_file.writeframes(data)
    return output.getvalue()


def test_analyzes_waveform_fft_spectrogram_and_sample_lsbs() -> None:
    sample_rate = 8000
    time_values = np.arange(4096, dtype=np.float64) / sample_rate
    samples = (np.sin(2 * np.pi * 1000 * time_values) * 20000).astype(np.int16)

    result = analyze_audio_file("tone.wav", _wav_bytes(samples))
    analysis = result.report.to_dict()["analysis"]

    assert analysis["audio_properties"]["sample_rate_hz"] == sample_rate
    assert analysis["audio_properties"]["frame_count"] == 4096
    assert analysis["waveform_statistics"]["Channel 1"]["rms"] > 0.4
    assert any(
        abs(frequency - 1000) < 10
        for frequency in analysis["frequency_analysis"]["dominant_frequencies_hz"]
    )
    assert analysis["frequency_analysis"]["spectrogram"]["frame_count"] > 1
    assert analysis["snr_db"] is None
    assert "clean reference" in analysis["snr_note"]
    assert result.waveform_preview.shape[0] <= 2000
    assert result.spectrogram_image.dtype == np.uint8
    assert analysis["lsb_analysis"]["Channel 1"]["zero_count"] + analysis[
        "lsb_analysis"
    ]["Channel 1"]["one_count"] == 4096
    assert len(result.report.metadata_report.sha256) == 64


def test_reports_corrupt_unsupported_and_resource_limited_audio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(UnsupportedForensicFormatError):
        analyze_audio_file("track.mp3", b"ID3\x04\x00\x00\x00\x00\x00\x00")

    with pytest.raises(ForensicAnalysisError):
        analyze_audio_file("broken.wav", b"RIFF\x04\x00\x00\x00WAVE")

    samples = np.zeros(32, dtype=np.int16)
    wav_data = _wav_bytes(samples)
    monkeypatch.setattr("forensics.audio_forensics.MAX_AUDIO_SAMPLES", 8)
    with pytest.raises(ForensicResourceLimitError):
        analyze_audio_file("large.wav", wav_data)


def test_handles_empty_pcm_wav_without_fft_failure() -> None:
    result = analyze_audio_file("empty.wav", _wav_bytes(np.array([], dtype=np.int16)))

    assert result.report.analysis["audio_properties"]["frame_count"] == 0
    assert result.frequency_hz.size == 0
    assert result.spectrogram_image.shape == (1, 1)
