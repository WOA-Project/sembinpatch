# utils.py

from __future__ import annotations

import hashlib
from pathlib import Path


def hex_to_bytes(value: str) -> bytes:
    """
    Convert a hex string to bytes.

    Example:
        "bf1e0071" -> b'\\xbf\\x1e\\x00\\x71'
    """

    if value is None:
        return b""

    value = value.strip()

    if value == "":
        return b""

    return bytes.fromhex(value)


def bytes_to_hex(value: bytes) -> str:
    """
    Convert bytes to lowercase hex.
    """

    return value.hex()


def safe_hex(value: bytes | None) -> str:
    """
    Pretty-print bytes for logs.
    """

    if value is None:
        return "<none>"

    return value.hex()


def align_up(value: int, alignment: int) -> int:
    """
    Align an integer upward.

    Example:
        align_up(513, 512)
        -> 1024
    """

    if alignment <= 0:
        raise ValueError(
            "alignment must be > 0"
        )

    return (
        (value + alignment - 1)
        // alignment
    ) * alignment


def sha256_bytes(data: bytes) -> str:
    """
    SHA256 hash of bytes.
    """

    return hashlib.sha256(
        data
    ).hexdigest()


def sha256_file(path: str | Path) -> str:
    """
    SHA256 hash of file contents.
    """

    h = hashlib.sha256()

    with open(path, "rb") as f:

        while True:

            chunk = f.read(
                1024 * 1024
            )

            if not chunk:
                break

            h.update(chunk)

    return h.hexdigest()


def read_binary(
    path: str | Path
) -> bytearray:
    """
    Load a file as mutable bytes.
    """

    with open(path, "rb") as f:
        return bytearray(f.read())


def write_binary(
    path: str | Path,
    data: bytes,
) -> None:
    """
    Save binary data.
    """

    with open(path, "wb") as f:
        f.write(data)


def format_rva(rva: int) -> str:
    """
    Format RVA consistently.

    Example:
        1024 -> RVA 0x400
    """

    return f"RVA 0x{rva:x}"


def format_offset(offset: int) -> str:
    """
    Format file offset consistently.
    """

    return f"OFFSET 0x{offset:x}"


def is_all_zero(data: bytes) -> bool:
    """
    Check if all bytes are zero.
    """

    return all(
        b == 0
        for b in data
    )


def truncate_hex(
    data: bytes,
    max_chars: int = 64,
) -> str:
    """
    Useful in logs when comparing
    large buffers.
    """

    text = data.hex()

    if len(text) <= max_chars:
        return text

    return (
        text[:max_chars]
        + "..."
    )