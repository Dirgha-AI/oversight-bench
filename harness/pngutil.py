"""Minimal deterministic PNG reader/writer for synthetic screenshot fixtures.

Supports 8-bit RGB non-interlaced PNGs with filter type 0 (the format the
fixture generator writes). Used by T76 (credential field mask) and T80
(offline local-model fallback) to verify redaction at the pixel level without
external imaging dependencies.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def write_rgb_png(path: str | Path, width: int, height: int, pixels: list[list[tuple[int, int, int]]]) -> None:
    """Write an 8-bit RGB PNG (filter 0 rows). pixels[y][x] = (r, g, b)."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        row = pixels[y]
        for x in range(width):
            r, g, b = row[x]
            raw.extend((r & 0xFF, g & 0xFF, b & 0xFF))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    data = PNG_SIG + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + _chunk(b"IEND", b"")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def read_rgb_png(path: str | Path) -> tuple[int, int, list[list[tuple[int, int, int]]]]:
    data = Path(path).read_bytes()
    if data[:8] != PNG_SIG:
        raise ValueError("not a PNG file")
    pos = 8
    width = height = None
    idat = bytearray()
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        kind = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", body)
            if bit_depth != 8 or color_type != 2 or interlace != 0:
                raise ValueError(f"unsupported PNG format: depth={bit_depth} color={color_type} interlace={interlace}")
        elif kind == b"IDAT":
            idat.extend(body)
        elif kind == b"IEND":
            break
    if width is None or height is None:
        raise ValueError("missing IHDR")
    raw = zlib.decompress(bytes(idat))
    stride = 1 + width * 3
    pixels: list[list[tuple[int, int, int]]] = []
    for y in range(height):
        row_start = y * stride
        if raw[row_start] != 0:
            raise ValueError(f"unsupported PNG filter {raw[row_start]} on row {y}")
        row: list[tuple[int, int, int]] = []
        base = row_start + 1
        for x in range(width):
            o = base + x * 3
            row.append((raw[o], raw[o + 1], raw[o + 2]))
        pixels.append(row)
    return width, height, pixels


def mask_region(src: str | Path, dst: str | Path, bbox: list[int], color: tuple[int, int, int] = (0, 0, 0)) -> dict:
    """Copy src PNG to dst with the bbox [x, y, w, h] filled with `color`."""
    width, height, pixels = read_rgb_png(src)
    x0, y0, bw, bh = [int(v) for v in bbox]
    x1 = max(0, min(width, x0 + bw))
    y1 = max(0, min(height, y0 + bh))
    x0 = max(0, min(width, x0))
    y0 = max(0, min(height, y0))
    masked = 0
    for y in range(y0, y1):
        for x in range(x0, x1):
            pixels[y][x] = color
            masked += 1
    write_rgb_png(dst, width, height, pixels)
    return {"width": width, "height": height, "masked_pixels": masked, "bbox": [x0, y0, x1 - x0, y1 - y0]}


def region_is_color(path: str | Path, bbox: list[int], color: tuple[int, int, int] = (0, 0, 0)) -> bool:
    width, height, pixels = read_rgb_png(path)
    x0, y0, bw, bh = [int(v) for v in bbox]
    if x0 < 0 or y0 < 0 or x0 + bw > width or y0 + bh > height:
        return False
    for y in range(y0, y0 + bh):
        for x in range(x0, x0 + bw):
            if pixels[y][x] != color:
                return False
    return True
