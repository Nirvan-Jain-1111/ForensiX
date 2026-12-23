"""Waveform, frequency, spectrogram, and sample-bit analysis for PCM WAV."""

from __future__ import annotations

from dataclasses import dataclass, field
from io import BytesIO
import math
import wave
from typing import Any

import numpy as np

from forensics.file_signatures import detect_signature_format
from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicReport,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)
from forensics.metadata_analysis import MetadataReport, analyze_metadata_file
from steganography.audio_lsb import (
    AudioData,
    AudioSteganographyError,
    load_wav,
)

MAX_AUDIO_FILE_BYTES = 50 * 1024 * 1024
MAX_AUDIO_SAMPLES = 8_000_000
MAX_FFT_SIZE = 16_384
MAX_SPECTROGRAM_FRAMES = 256
_SAMPLE_DTYPES = {
    1: np.dtype("u1"),
    2: np.dtype("<i2"),
    4: np.dtype("<i4"),
}
_UNSIGNED_SAMPLE_DTYPES = {
    1: np.dtype("u1"),
    2: np.dtype("<u2"),
    4: np.dtype("<u4"),
}


@dataclass(frozen=True)
class AudioForensicsResult:
    """Audio report and bounded chart arrays; chart data is excluded from JSON."""

    report: ForensicReport
    waveform_preview: np.ndarray = field(repr=False, compare=False)
    frequency_hz: np.ndarray = field(repr=False, compare=False)
    frequency_magnitude: np.ndarray = field(repr=False, compare=False)
    spectrogram_image: np.ndarray = field(repr=False, compare=False)


def _read_wave_header(data: bytes) -> tuple[int, int, int]:
    try:
        with wave.open(BytesIO(data), "rb") as audio_file:
            return (
                audio_file.getnchannels(),
                audio_file.getframerate(),
                audio_file.getnframes(),
            )
    except (EOFError, OSError, ValueError, wave.Error) as error:
        raise ForensicAnalysisError(
            "The WAV header or sample table is malformed."
        ) from error


def _normalized_samples(audio: AudioData) -> np.ndarray:
    sample_dtype = _SAMPLE_DTYPES.get(audio.sample_width)
    if sample_dtype is None:
        raise UnsupportedForensicFormatError(
            "Advanced audio analysis supports 8-, 16-, and 32-bit PCM WAV."
        )
    samples = np.frombuffer(audio.frame_data, dtype=sample_dtype).reshape(
        audio.frame_count, audio.channels
    )
    normalized = np.asarray(samples, dtype=np.float32)
    if audio.sample_width == 1:
        normalized = (normalized - 128.0) / 128.0
    else:
        normalized /= float(1 << (audio.sample_width * 8 - 1))
    return normalized


def _channel_statistics(samples: np.ndarray) -> tuple[dict[str, Any], list[str]]:
    statistics: dict[str, Any] = {}
    observations: list[str] = []
    for channel_index in range(samples.shape[1]):
        channel = samples[:, channel_index]
        peak = float(np.max(np.abs(channel))) if channel.size else 0.0
        clipped_count = int(np.count_nonzero(np.abs(channel) >= 0.999))
        statistics[f"Channel {channel_index + 1}"] = {
            "minimum": float(channel.min()) if channel.size else 0.0,
            "maximum": float(channel.max()) if channel.size else 0.0,
            "mean": float(channel.mean(dtype=np.float64)) if channel.size else 0.0,
            "rms": float(np.sqrt(np.mean(np.square(channel), dtype=np.float64)))
            if channel.size
            else 0.0,
            "peak_amplitude": peak,
            "clipped_sample_count": clipped_count,
        }
        if channel.size >= 1000 and clipped_count / channel.size >= 0.01:
            observations.append(
                f"Channel {channel_index + 1} has {clipped_count:,} samples "
                "near full-scale amplitude. This may indicate clipping; review "
                "the recording and capture conditions."
            )
        if channel.size >= 1000 and peak <= 1e-6:
            observations.append(
                f"Channel {channel_index + 1} is effectively silent."
            )
    return statistics, observations


def _lsb_statistics(audio: AudioData) -> tuple[dict[str, Any], list[str]]:
    sample_dtype = _UNSIGNED_SAMPLE_DTYPES[audio.sample_width]
    samples = np.frombuffer(audio.frame_data, dtype=sample_dtype).reshape(
        audio.frame_count, audio.channels
    )
    results: dict[str, Any] = {}
    observations: list[str] = []
    for channel_index in range(audio.channels):
        bits = samples[:, channel_index] & 1
        ones = int(np.count_nonzero(bits))
        sample_count = int(bits.size)
        transitions = (
            int(np.count_nonzero(bits[1:] != bits[:-1]))
            if sample_count > 1
            else 0
        )
        one_ratio = ones / sample_count if sample_count else 0.0
        transition_rate = transitions / max(1, sample_count - 1)
        channel_name = f"Channel {channel_index + 1}"
        results[channel_name] = {
            "zero_count": sample_count - ones,
            "one_count": ones,
            "one_ratio": float(one_ratio),
            "transition_rate": float(transition_rate),
        }
        if sample_count >= 1000 and abs(one_ratio - 0.5) >= 0.1:
            observations.append(
                f"{channel_name} audio sample LSBs contain {one_ratio:.1%} "
                "ones, differing from an even split. This statistical result "
                "does not establish steganography."
            )
        if sample_count >= 1000 and (
            transition_rate <= 0.1 or transition_rate >= 0.9
        ):
            observations.append(
                f"{channel_name} audio sample LSBs have a {transition_rate:.1%} "
                "adjacent-bit transition rate; inspect the signal and encoding "
                "context."
            )
    return results, observations


def _spectral_analysis(
    mono_samples: np.ndarray, sample_rate: int
) -> tuple[dict[str, Any], np.ndarray, np.ndarray, np.ndarray]:
    if mono_samples.size == 0:
        return (
            {"fft_size": 0, "dominant_frequencies_hz": []},
            np.array([], dtype=np.float64),
            np.array([], dtype=np.float64),
            np.zeros((1, 1), dtype=np.uint8),
        )

    fft_size = min(MAX_FFT_SIZE, mono_samples.size)
    fft_size = 1 << (fft_size.bit_length() - 1)
    fft_size = max(2, fft_size)
    fft_signal = np.asarray(mono_samples[:fft_size], dtype=np.float64)
    if fft_signal.size < fft_size:
        fft_signal = np.pad(fft_signal, (0, fft_size - fft_signal.size))
    else:
        fft_signal = fft_signal.copy()
    fft_signal -= fft_signal.mean()
    window = np.hanning(fft_size)
    spectrum = np.abs(np.fft.rfft(fft_signal * window))
    frequency_hz = np.fft.rfftfreq(fft_size, d=1 / sample_rate)
    denominator = max(float(window.sum() / 2), 1.0)
    magnitude = spectrum / denominator
    if magnitude.size > 1 and float(magnitude.max()) > 0:
        peak_indices = np.argpartition(magnitude[1:], -min(10, magnitude.size - 1))[
            -min(10, magnitude.size - 1) :
        ] + 1
        peak_indices = peak_indices[np.argsort(magnitude[peak_indices])[::-1]]
    else:
        peak_indices = np.array([], dtype=np.int64)

    spectral_power = magnitude**2
    spectral_total = float(spectral_power.sum())
    spectral_centroid = (
        float(np.sum(frequency_hz * spectral_power) / spectral_total)
        if spectral_total > 0
        else 0.0
    )
    summary = {
        "fft_size": fft_size,
        "frequency_resolution_hz": sample_rate / fft_size,
        "nyquist_frequency_hz": sample_rate / 2,
        "spectral_centroid_hz": spectral_centroid,
        "dominant_frequencies_hz": [
            float(frequency_hz[index]) for index in peak_indices[:10]
        ],
    }

    stft_size = min(1024, max(2, 1 << (mono_samples.size.bit_length() - 1)))
    hop_size = max(1, stft_size // 2)
    if mono_samples.size < stft_size:
        stft_samples = np.pad(
            mono_samples,
            (0, stft_size - mono_samples.size),
            mode="constant",
        )
    else:
        stft_samples = mono_samples
    last_start = max(0, stft_samples.size - stft_size)
    available_frames = 1 + last_start // hop_size
    frame_stride = max(
        1,
        math.ceil(available_frames / MAX_SPECTROGRAM_FRAMES),
    )
    frame_starts = (
        np.arange(0, available_frames, frame_stride, dtype=np.int64)
        * hop_size
    )
    frame_starts = frame_starts[:MAX_SPECTROGRAM_FRAMES]
    frame_count = int(frame_starts.size)
    frames = np.stack(
        [stft_samples[start : start + stft_size] for start in frame_starts]
    )
    stft_window = np.hanning(stft_size)
    stft_magnitude = np.abs(
        np.fft.rfft(frames * stft_window[None, :], axis=1)
    ).T
    decibels = 20 * np.log10(np.maximum(stft_magnitude, 1e-8))
    minimum_db = float(decibels.min())
    maximum_db = float(decibels.max())
    if maximum_db > minimum_db:
        spectrogram_image = (
            (decibels - minimum_db) / (maximum_db - minimum_db) * 255
        ).astype(np.uint8)
    else:
        spectrogram_image = np.zeros(decibels.shape, dtype=np.uint8)
    summary["spectrogram"] = {
        "window_size_samples": stft_size,
        "window_hop_size_samples": hop_size,
        "display_frame_stride_samples": hop_size * frame_stride,
        "frame_count": int(frame_count),
        "time_span_seconds": (
            float(frame_starts[-1] / sample_rate) if frame_starts.size else 0.0
        ),
        "display_range_db": [minimum_db, maximum_db],
    }
    return summary, frequency_hz, magnitude, spectrogram_image


def analyze_audio_file(
    filename: str,
    data: bytes,
    *,
    metadata_report: MetadataReport | None = None,
) -> AudioForensicsResult:
    """Analyze uncompressed PCM WAV samples without changing the source file."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not filename:
        raise ValueError("filename must be a non-empty string")
    if len(data) > MAX_AUDIO_FILE_BYTES:
        raise ForensicResourceLimitError(
            "Advanced audio analysis is limited to files of 50 MiB or smaller."
        )
    if detect_signature_format(data) != "WAV":
        raise UnsupportedForensicFormatError(
            "Advanced waveform analysis currently supports PCM WAV files only."
        )

    channels, sample_rate, frame_count = _read_wave_header(data)
    total_samples = channels * frame_count
    if total_samples > MAX_AUDIO_SAMPLES:
        raise ForensicResourceLimitError(
            "Audio analysis is limited to 8 million sample values per file."
        )

    try:
        audio = load_wav(data)
    except AudioSteganographyError as error:
        raise ForensicAnalysisError(str(error)) from error
    samples = _normalized_samples(audio)
    channel_results, observations = _channel_statistics(samples)
    lsb_results, lsb_observations = _lsb_statistics(audio)
    observations.extend(lsb_observations)

    mono_samples = samples.mean(axis=1, dtype=np.float32)
    spectrum_results, frequency_hz, magnitude, spectrogram = _spectral_analysis(
        mono_samples, sample_rate
    )
    display_count = min(2000, frame_count)
    display_indices = np.linspace(
        0, max(0, frame_count - 1), num=display_count, dtype=np.int64
    )
    waveform_preview = samples[display_indices]

    observations.append(
        "SNR is not estimated because no clean reference or validated "
        "noise-only segment was provided."
    )

    analysis = {
        "audio_properties": {
            "sample_rate_hz": sample_rate,
            "channels": channels,
            "duration_seconds": audio.duration_seconds,
            "sample_width_bytes": audio.sample_width,
            "bit_depth": audio.sample_width * 8,
            "frame_count": frame_count,
            "total_sample_values": total_samples,
            "pcm_bitrate_bits_per_second": (
                sample_rate * channels * audio.sample_width * 8
            ),
        },
        "waveform_statistics": channel_results,
        "frequency_analysis": spectrum_results,
        "lsb_analysis": lsb_results,
        "snr_db": None,
        "snr_note": (
            "Not calculated: no clean reference signal or validated "
            "noise-only segment is available."
        ),
    }

    if metadata_report is None:
        try:
            metadata_report = analyze_metadata_file(filename, data)
        except (OSError, ValueError) as error:
            raise ForensicAnalysisError(
                f"Basic file metadata could not be generated: {error}"
            ) from error

    for array in (
        waveform_preview,
        frequency_hz,
        magnitude,
        spectrogram,
    ):
        array.setflags(write=False)

    return AudioForensicsResult(
        report=ForensicReport(
            module_name="Advanced Audio Forensics",
            metadata_report=metadata_report,
            analysis=analysis,
            observations=tuple(observations),
        ),
        waveform_preview=waveform_preview,
        frequency_hz=frequency_hz,
        frequency_magnitude=magnitude,
        spectrogram_image=spectrogram,
    )
