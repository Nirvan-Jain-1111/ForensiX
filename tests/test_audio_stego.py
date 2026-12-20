from io import BytesIO
import wave

import numpy as np
import pytest

from steganography.audio_lsb import (
    InsufficientAudioCapacityError,
    InvalidAudioError,
    InvalidStegoAudioError,
    UnsupportedAudioFormatError,
    embed_message,
    extract_message,
    get_available_samples,
    get_max_message_bytes,
    load_wav,
    write_wav,
)


def _wav_bytes(
    sample_width: int = 2,
    channels: int = 1,
    frame_count: int = 4096,
    sample_rate: int = 22050,
) -> bytes:
    sample_count = channels * frame_count
    if sample_width == 1:
        samples = np.arange(sample_count, dtype=np.uint8)
    elif sample_width == 2:
        samples = (
            np.arange(sample_count, dtype=np.int32) % 60000 - 30000
        ).astype("<i2")
    elif sample_width == 3:
        samples = np.zeros(sample_count * 3, dtype=np.uint8)
    elif sample_width == 4:
        samples = (
            np.arange(sample_count, dtype=np.int64) % 2000000 - 1000000
        ).astype("<i4")
    else:
        raise ValueError("Unsupported test sample width")

    output = BytesIO()
    with wave.open(output, "wb") as wav_file:
        wav_file.setnchannels(channels)
        wav_file.setsampwidth(sample_width)
        wav_file.setframerate(sample_rate)
        wav_file.writeframes(samples.tobytes())
    return output.getvalue()


def _round_trip(sample_width: int = 2, channels: int = 1) -> None:
    original = load_wav(_wav_bytes(sample_width=sample_width, channels=channels))
    original_samples = original.frame_data
    message = "Recovered exactly: café and 音声"

    modified = embed_message(original, message)
    output_bytes = write_wav(modified)
    reloaded = load_wav(output_bytes)

    assert extract_message(reloaded) == message
    assert reloaded.sample_rate == original.sample_rate
    assert reloaded.channels == original.channels
    assert reloaded.sample_width == original.sample_width
    assert reloaded.frame_count == original.frame_count
    assert reloaded.duration_seconds == original.duration_seconds
    assert original.frame_data == original_samples


def test_embeds_and_extracts_normal_text() -> None:
    _round_trip()


def test_embeds_and_extracts_empty_message() -> None:
    audio = load_wav(_wav_bytes())

    assert extract_message(load_wav(write_wav(embed_message(audio, "")))) == ""


def test_prevents_embedding_when_audio_capacity_is_insufficient() -> None:
    audio = load_wav(_wav_bytes(frame_count=2))

    assert get_max_message_bytes(audio) == 0
    assert get_available_samples(audio) == 0
    with pytest.raises(InsufficientAudioCapacityError, match="at most 0 bytes"):
        embed_message(audio, "too large")


def test_rejects_unsupported_non_wav_audio() -> None:
    with pytest.raises(UnsupportedAudioFormatError, match="PCM WAV"):
        load_wav(b"ID3-not-a-wave-file")


def test_reports_corrupted_wav_files() -> None:
    with pytest.raises(InvalidAudioError):
        load_wav(b"RIFF\x00\x00\x00\x00WAVE")


@pytest.mark.parametrize("channels", [1, 2])
def test_handles_mono_and_stereo(channels: int) -> None:
    _round_trip(channels=channels)


@pytest.mark.parametrize("sample_width", [1, 2, 4])
def test_handles_supported_pcm_sample_widths(sample_width: int) -> None:
    _round_trip(sample_width=sample_width)


def test_ordinary_wav_has_no_forensix_message() -> None:
    audio = load_wav(_wav_bytes())

    with pytest.raises(InvalidStegoAudioError, match="No valid ForensiX"):
        extract_message(audio)


def test_message_capacity_accounts_for_header_and_payload() -> None:
    audio = load_wav(_wav_bytes(frame_count=200))
    capacity = get_max_message_bytes(audio)

    assert capacity > 0
    assert len(embed_message(audio, "x" * capacity).frame_data) == len(audio.frame_data)


def test_rejects_pcm_sample_widths_other_than_8_16_or_32_bits() -> None:
    with pytest.raises(UnsupportedAudioFormatError):
        load_wav(_wav_bytes(sample_width=3))
