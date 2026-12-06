"""Zero-dependency pure-Python QR Code SVG encoder for Yubico Authenticator enrollment."""

from __future__ import annotations

import base64

# Reed-Solomon GF(256) generator tables for Byte-mode QR Codes (Versions 1..10, ECC Level L)
_CAPACITIES_L = [0, 17, 32, 53, 78, 106, 134, 154, 192, 230, 271]
_TOTAL_CODEWORDS = [0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346]
_ECC_CODEWORDS_L = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18]
_NUM_BLOCKS_L = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4]
_ALIGN_POSITIONS: list[list[int]] = [
    [],
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
]


def _gf_mul(x: int, y: int) -> int:
    r = 0
    while y > 0:
        if y & 1:
            r ^= x
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
        y >>= 1
    return r


def _rs_divisor(degree: int) -> list[int]:
    poly = [1]
    root = 1
    for _ in range(degree):
        nxt = [0] * (len(poly) + 1)
        for i, c in enumerate(poly):
            nxt[i] ^= c
            nxt[i + 1] ^= _gf_mul(c, root)
        poly = nxt
        root = _gf_mul(root, 0x02)
    return poly


def _rs_remainder(data: list[int], degree: int) -> list[int]:
    div = _rs_divisor(degree)
    rem = [0] * degree
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(degree):
            rem[i] ^= _gf_mul(div[i + 1], factor)
    return rem


def _select_version(byte_len: int) -> int:
    for v in range(1, len(_CAPACITIES_L)):
        if byte_len <= _CAPACITIES_L[v]:
            return v
    raise ValueError("QR payload too long for versions 1..10")


def _encode_qr_matrix(text: str) -> list[list[bool]]:
    raw = text.encode("utf-8")
    ver = _select_version(len(raw))
    size = ver * 4 + 17
    total_cw = _TOTAL_CODEWORDS[ver]
    num_blocks = _NUM_BLOCKS_L[ver]
    ecc_per_block = _ECC_CODEWORDS_L[ver]
    data_cw_total = total_cw - num_blocks * ecc_per_block

    # Bit stream: Byte mode (0100), character count, data bytes, terminator, padding
    bits: list[int] = []

    def push_bits(val: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)
    push_bits(len(raw), 8 if ver <= 9 else 16)
    for b in raw:
        push_bits(b, 8)
    push_bits(0, min(4, data_cw_total * 8 - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = [
        sum(bits[i + b] << (7 - b) for b in range(8)) for i in range(0, len(bits), 8)
    ]
    pad_bytes = [0xEC, 0x11]
    idx = 0
    while len(data_bytes) < data_cw_total:
        data_bytes.append(pad_bytes[idx % 2])
        idx += 1

    # Split into RS blocks & interleave
    short_blocks = num_blocks - (data_cw_total % num_blocks)
    short_len = data_cw_total // num_blocks
    blocks: list[list[int]] = []
    ecc_blocks: list[list[int]] = []
    pos = 0
    for b_idx in range(num_blocks):
        blen = short_len + (0 if b_idx < short_blocks else 1)
        blk = data_bytes[pos : pos + blen]
        pos += blen
        blocks.append(blk)
        ecc_blocks.append(_rs_remainder(blk, ecc_per_block))

    interleaved: list[int] = []
    max_blen = max(len(b) for b in blocks)
    for i in range(max_blen):
        for blk in blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ecc_per_block):
        for eblk in ecc_blocks:
            interleaved.append(eblk[i])

    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(x: int, y: int, dark: bool) -> None:
        if 0 <= x < size and 0 <= y < size:
            modules[y][x] = dark
            is_func[y][x] = True

    # Finder patterns + separators
    for fx, fy in ((0, 0), (size - 7, 0), (0, size - 7)):
        for dy in range(-1, 8):
            for dx in range(-1, 8):
                dark = (
                    0 <= dx <= 6
                    and 0 <= dy <= 6
                    and (dx in (0, 6) or dy in (0, 6) or (2 <= dx <= 4 and 2 <= dy <= 4))
                )
                set_func(fx + dx, fy + dy, dark)

    # Alignment patterns
    apos = _ALIGN_POSITIONS[ver]
    for ay in apos:
        for ax in apos:
            if (ax == 6 and ay == 6) or (ax == 6 and ay == size - 7) or (ax == size - 7 and ay == 6):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_func(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    # Timing patterns & dark module
    for i in range(8, size - 8):
        set_func(i, 6, i % 2 == 0)
        set_func(6, i, i % 2 == 0)
    set_func(8, size - 8, True)

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        is_func[size - 1 - i][8] = True

    # Place codeword bits (mask 0: (x + y) % 2 == 0)
    all_bits = [(cw >> s) & 1 for cw in interleaved for s in range(7, -1, -1)]
    bit_idx = 0
    upward = True
    x = size - 1
    while x > 0:
        if x == 6:
            x -= 1
        ys = range(size - 1, -1, -1) if upward else range(size)
        for y in ys:
            for dx in (0, -1):
                cx = x + dx
                if not is_func[y][cx]:
                    bit = all_bits[bit_idx] if bit_idx < len(all_bits) else 0
                    bit_idx += 1
                    mask = ((cx + y) % 2) == 0
                    modules[y][cx] = bool(bit) ^ mask
        upward = not upward
        x -= 2

    # Format bits for ECC Level L (01) + Mask 0 (000) -> BCH(15,5) masked = 0x77C4
    fmt = 0x77C4
    for i in range(6):
        modules[8][i] = bool((fmt >> (14 - i)) & 1)
    modules[8][7] = bool((fmt >> 8) & 1)
    modules[8][8] = bool((fmt >> 7) & 1)
    modules[7][8] = bool((fmt >> 6) & 1)
    for i in range(6):
        modules[5 - i][8] = bool((fmt >> (5 - i)) & 1)
    for i in range(8):
        modules[size - 1 - i][8] = bool((fmt >> (14 - i)) & 1)
    for i in range(7):
        modules[8][size - 7 + i] = bool((fmt >> (6 - i)) & 1)

    return modules


def render_qr_svg(text: str, border: int = 3) -> str:
    """Render a crisp, compact SVG QR code string for any otpauth:// URI."""
    matrix = _encode_qr_matrix(text)
    dim = len(matrix) + border * 2
    rects: list[str] = []
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            if dark:
                rects.append(f'<rect x="{x + border}" y="{y + border}" width="1" height="1"/>')
    path_str = "".join(rects)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="220" height="220" shape-rendering="crispEdges">'
        f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
        f'<g fill="#121826">{path_str}</g>'
        f"</svg>"
    )


def render_qr_data_uri(text: str) -> str:
    """Return an inline data:image/svg+xml;base64 URI for Home Assistant SetupFlow."""
    svg_bytes = render_qr_svg(text).encode("utf-8")
    b64 = base64.b64encode(svg_bytes).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"
