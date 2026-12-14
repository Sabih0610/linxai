"""Generate the LINxAI application icon (PNG, ICO) with the standard library only.

The art is a plain geometric mark made for this project (a rounded dark-blue square with a white "L" and a
teal dot). It is generated, not stored, so the repository holds no binary image and nothing copyrighted.
`SVG` below is the same mark for the Linux menu entry (deployment/linxai.svg is a copy; a test keeps them equal).
"""
import struct
import zlib

BACKGROUND = (16, 42, 77)
FOREGROUND = (255, 255, 255)
ACCENT = (45, 212, 191)

SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <rect x="8" y="8" width="240" height="240" rx="52" fill="#102a4d"/>
  <rect x="78" y="56" width="34" height="144" rx="8" fill="#ffffff"/>
  <rect x="78" y="166" width="104" height="34" rx="8" fill="#ffffff"/>
  <circle cx="172" cy="84" r="19" fill="#2dd4bf"/>
</svg>
"""


def _inside_round_rect(x, y, left, top, right, bottom, radius):
    if not (left <= x <= right and top <= y <= bottom):
        return False
    cx = min(max(x, left + radius), right - radius)
    cy = min(max(y, top + radius), bottom - radius)
    return (x - cx) ** 2 + (y - cy) ** 2 <= radius ** 2


def _sample(x, y):
    """Colour at a point of the 256x256 design, or None when transparent."""
    if not _inside_round_rect(x, y, 8, 8, 248, 248, 52):
        return None
    if _inside_round_rect(x, y, 78, 56, 112, 200, 8) or _inside_round_rect(x, y, 78, 166, 182, 200, 8):
        return FOREGROUND
    if (x - 172) ** 2 + (y - 84) ** 2 <= 19 ** 2:
        return ACCENT
    return BACKGROUND


def render(size):
    """RGBA bytes (row-major) of the icon at `size` pixels, anti-aliased with 4x4 sampling."""
    scale = 256 / size
    steps = 4
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            red = green = blue = alpha = 0
            for sy in range(steps):
                for sx in range(steps):
                    colour = _sample((px + (sx + .5) / steps) * scale, (py + (sy + .5) / steps) * scale)
                    if colour:
                        red += colour[0]
                        green += colour[1]
                        blue += colour[2]
                        alpha += 1
            if alpha:
                row += bytes((red // alpha, green // alpha, blue // alpha, alpha * 255 // (steps * steps)))
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    return rows


def png_bytes(size):
    rows = render(size)
    raw = b"".join(b"\0" + row for row in rows)

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def ico_bytes(sizes=(16, 24, 32, 48, 64, 128, 256)):
    """A Windows .ico holding one PNG image per size (supported since Windows Vista)."""
    images = [(size, png_bytes(size)) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    directory = b""
    for size, data in images:
        directory += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return header + directory + b"".join(data for _, data in images)
