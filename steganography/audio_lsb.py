"""Least-significant-bit text steganography for uncompressed PCM WAV audio."""

from __future__ import annotations

from dataclasses import dataclass, replace
from io import BytesIO
import struct
import wave

import numpy as np


_MAGIC = b"FORENSIXA"
_LENGTH_FORMAT = ">Q"
_HEADER_SIZE = len(_MAGIC) + struct.calcsize(_LENGTH_FORMAT)
_SAMPLE_DTYPES = {
    1: np.dtype("u1"),
    2: np.dtype("<u2"),
    4: np.dtype("<u4"),
}


class AudioSteganographyError(Exception):
    """Base class for expected audio steganography errors."""


class InvalidAudioError(AudioSteganographyError):
    """Raised when a WAV file is corrupted or cannot be read."""


class UnsupportedAudioFormatError(AudioSteganographyError):
    """Raised when the file is not a supported PCM WAV."""


class InsufficientAudioCapacityError(AudioSteganographyError):
    """Raised when the audio cannot hold the framed message."""


class InvalidStegoAudioError(AudioSteganographyError):
    """Raised when the audio has no valid ForensiX message."""


@dataclass(frozen=True)
class AudioData:
    """Decoded PCM WAV data and the properties needed to recreate the file."""

    sample_rate: int
    channels: int
    sample_width: int
    frame_count: int
    frame_data: bytes

    @property
    def total_samples(self) -> int:
        return self.frame_count * self.channels

    @property
    def duration_seconds(self) -> float:
        return self.frame_count / self.sample_rate


def load_wav(audio_data: bytes) -> AudioData:
    """Validate and decode uncompressed mono or stereo 8/16/32-bit PCM WAV."""
    if not isinstance(audio_data, bytes):
        raise TypeError("audio_data must be bytes")
    if len(audio_data) < 12:
        raise InvalidAudioError("The WAV file is truncated or corrupted.")
    if audio_data[:4] != b"RIFF":
        raise UnsupportedAudioFormatError("Only uncompressed PCM WAV files are supported.")
    if audio_data[8:12] != b"WAVE":
        raise InvalidAudioError("The RIFF file does not contain a valid WAV header.")

    try:
        with wave.open(BytesIO(audio_data), "rb") as wav_file:
            channels = wav_file.getnchannels()
            sample_width = wav_file.getsampwidth()
            sample_rate = wav_file.getframerate()
            frame_count = wav_file.getnframes()
            compression = wav_file.getcomptype()
            if compression != "NONE":
                raise UnsupportedAudioFormatError(
                    "Only uncompressed PCM WAV files are supported."
                )
            frame_data = wav_file.readframes(frame_count)
    except UnsupportedAudioFormatError:
        raise
    except wave.Error as error:
        if "unknown format" in str(error).lower():
            raise UnsupportedAudioFormatError(
                "Only uncompressed PCM WAV files are supported."
            ) from error
        raise InvalidAudioError("The WAV file is corrupted or invalid.") from error
    except (EOFError, OSError, struct.error, ValueError) as error:
        raise InvalidAudioError("The WAV file is corrupted or invalid.") from error

    if channels not in (1, 2):
        raise UnsupportedAudioFormatError("Only mono and stereo WAV files are supported.")
    if sample_width not in _SAMPLE_DTYPES:
        raise UnsupportedAudioFormatError(
            "Supported PCM sample widths are 8-bit, 16-bit, and 32-bit."
        )
    if sample_rate <= 0 or frame_count < 0:
        raise InvalidAudioError("The WAV file has invalid audio properties.")

    expected_size = frame_count * channels * sample_width
    if len(frame_data) != expected_size:
        raise InvalidAudioError("The WAV sample data is incomplete or corrupted.")

    return AudioData(
        sample_rate=sample_rate,
        channels=channels,
        sample_width=sample_width,
        frame_count=frame_count,
        frame_data=frame_data,
    )


def write_wav(audio: AudioData) -> bytes:
    """Serialize PCM samples to a new, standard uncompressed WAV file."""
    expected_size = audio.total_samples * audio.sample_width
    if len(audio.frame_data) != expected_size:
        raise InvalidAudioError("The audio sample data is incomplete or invalid.")
    if audio.sample_width not in _SAMPLE_DTYPES:
        raise UnsupportedAudioFormatError("Unsupported PCM sample width.")

    output = BytesIO()
    try:
        with wave.open(output, "wb") as wav_file:
            wav_file.setnchannels(audio.channels)
            wav_file.setsampwidth(audio.sample_width)
            wav_file.setframerate(audio.sample_rate)
            wav_file.setcomptype("NONE", "not compressed")
            wav_file.writeframes(audio.frame_data)
    except (wave.Error, OSError, ValueError) as error:
        raise InvalidAudioError("Could not create the output WAV file.") from error
    return output.getvalue()


def get_available_samples(audio: AudioData) -> int:
    """Return sample slots available for payload bits after the header."""
    return max(0, audio.total_samples - _HEADER_SIZE * 8)


def get_max_message_bytes(audio: AudioData) -> int:
    """Return maximum UTF-8 payload bytes after accounting for the header."""
    return max(0, audio.total_samples // 8 - _HEADER_SIZE)


def embed_message(audio: AudioData, message: str) -> AudioData:
    """Embed a UTF-8 message in sample LSBs and return a new audio object."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")

    sample_dtype = _SAMPLE_DTYPES.get(audio.sample_width)
    if sample_dtype is None:
        raise UnsupportedAudioFormatError("Unsupported PCM sample width.")
    if len(audio.frame_data) != audio.total_samples * audio.sample_width:
        raise InvalidAudioError("The audio sample data is incomplete or invalid.")

    message_bytes = message.encode("utf-8")
    framed_message = (
        _MAGIC
        + struct.pack(_LENGTH_FORMAT, len(message_bytes))
        + message_bytes
    )
    if len(framed_message) > audio.total_samples // 8:
        raise InsufficientAudioCapacityError(
            f"Message requires {len(message_bytes)} bytes, but this audio can "
            f"store at most {get_max_message_bytes(audio)} bytes."
        )

    # Unsigned views preserve the exact PCM bit patterns for signed and unsigned samples.
    samples = np.frombuffer(audio.frame_data, dtype=sample_dtype).copy()
    data_bits = np.unpackbits(np.frombuffer(framed_message, dtype=np.uint8))
    clear_lsb_mask = sample_dtype.type((1 << (audio.sample_width * 8)) - 2)
    sample_values = samples[: len(data_bits)]
    samples[: len(data_bits)] = np.bitwise_or(
        np.bitwise_and(sample_values, clear_lsb_mask),
        data_bits.astype(sample_dtype),
    )
    return replace(audio, frame_data=samples.tobytes())


def extract_message(audio: AudioData) -> str:
    """Validate the ForensiX header and decode the hidden UTF-8 message."""
    sample_dtype = _SAMPLE_DTYPES.get(audio.sample_width)
    if sample_dtype is None:
        raise UnsupportedAudioFormatError("Unsupported PCM sample width.")
    if len(audio.frame_data) != audio.total_samples * audio.sample_width:
        raise InvalidAudioError("The audio sample data is incomplete or invalid.")

    samples = np.frombuffer(audio.frame_data, dtype=sample_dtype)
    if samples.size < _HEADER_SIZE * 8:
        raise InvalidStegoAudioError("Audio is too short to contain a ForensiX message.")

    header_bits = samples[: _HEADER_SIZE * 8] & 1
    header = np.packbits(header_bits).tobytes()
    if header[: len(_MAGIC)] != _MAGIC:
        raise InvalidStegoAudioError("No valid ForensiX message was found in this audio.")

    message_length = struct.unpack(
        _LENGTH_FORMAT, header[len(_MAGIC) : _HEADER_SIZE]
    )[0]
    if message_length > get_max_message_bytes(audio):
        raise InvalidStegoAudioError("The hidden message length is invalid for this audio.")

    message_end = (_HEADER_SIZE + message_length) * 8
    message_bits = samples[_HEADER_SIZE * 8 : message_end] & 1
    message_bytes = np.packbits(message_bits).tobytes()
    try:
        return message_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InvalidStegoAudioError(
            "The hidden message is not valid UTF-8 text."
        ) from error
