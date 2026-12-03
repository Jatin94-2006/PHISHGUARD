"""
Pure-Python + Pillow + NumPy QR Code Decoder (ISO/IEC 18004).
Provides zero-native-DLL QR decoding for PNG, JPEG, WEBP, BMP, and GIF images.
"""

import io
import math
import numpy as np
from PIL import Image

ALPHANUMERIC_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

# Format info mask & BCH(15,5) table
FORMAT_MASK = 0x5412

# Alignment pattern center coordinates by QR version (1..15)
ALIGNMENT_POSITIONS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54],
    12: [6, 32, 58],
    13: [6, 34, 62],
    14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
}

# Total codewords & EC blocks table for Versions 1..10: (total_data_cw, ec_cw_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2)
# Indexed by (version, ec_level_idx) where ec_level_idx: 0=L (01), 1=M (00), 2=Q (11), 3=H (10)
# Format EC bits in QR spec: 01=L, 00=M, 11=Q, 10=H
QR_EC_TABLE = {
    (1, 1): (19, 7, 1, 19, 0, 0),    (1, 0): (16, 10, 1, 16, 0, 0),   (1, 3): (13, 13, 1, 13, 0, 0),   (1, 2): (9, 17, 1, 9, 0, 0),
    (2, 1): (34, 10, 1, 34, 0, 0),   (2, 0): (28, 16, 1, 28, 0, 0),   (2, 3): (22, 22, 1, 22, 0, 0),   (2, 2): (16, 28, 1, 16, 0, 0),
    (3, 1): (55, 15, 1, 55, 0, 0),   (3, 0): (44, 26, 1, 44, 0, 0),   (3, 3): (34, 18, 2, 17, 0, 0),   (3, 2): (26, 22, 2, 13, 0, 0),
    (4, 1): (80, 20, 1, 80, 0, 0),   (4, 0): (64, 18, 2, 32, 0, 0),   (4, 3): (48, 26, 2, 24, 0, 0),   (4, 2): (36, 16, 4, 9, 0, 0),
    (5, 1): (108, 26, 1, 108, 0, 0), (5, 0): (86, 24, 2, 43, 0, 0),   (5, 3): (62, 18, 2, 15, 2, 16),  (5, 2): (46, 22, 2, 11, 2, 12),
    (6, 1): (136, 18, 2, 68, 0, 0),  (6, 0): (108, 16, 4, 27, 0, 0),  (6, 3): (76, 24, 4, 19, 0, 0),   (6, 2): (60, 28, 4, 15, 0, 0),
    (7, 1): (156, 20, 2, 78, 0, 0),  (7, 0): (124, 18, 4, 31, 0, 0),  (7, 3): (88, 18, 2, 14, 4, 15),  (7, 2): (66, 26, 4, 13, 1, 14),
    (8, 1): (194, 24, 2, 97, 0, 0),  (8, 0): (154, 22, 2, 38, 2, 39), (8, 3): (110, 22, 4, 18, 2, 19), (8, 2): (86, 26, 4, 14, 2, 15),
    (9, 1): (232, 30, 2, 116, 0, 0), (9, 0): (182, 22, 3, 36, 2, 37), (9, 3): (132, 20, 4, 16, 4, 17), (9, 2): (100, 24, 4, 12, 4, 13),
    (10, 1): (274, 18, 2, 68, 2, 69),(10, 0): (216, 26, 4, 43, 1, 44),(10, 3): (154, 24, 6, 19, 2, 20),(10, 2): (122, 28, 6, 15, 2, 16),
}

# Build GF(256) tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] + 255 - _GF_LOG[b]) % 255]


def _gf_poly_eval(poly: list, x: int) -> int:
    y = poly[0]
    for coeff in poly[1:]:
        y = _gf_mul(y, x) ^ coeff
    return y


def _rs_correct_block(msg: list, nsym: int) -> list:
    """Correct errors in a single Reed-Solomon block (msg = data + ec)."""
    synd = [_gf_poly_eval(msg, _GF_EXP[i]) for i in range(nsym)]
    if max(synd) == 0:
        return msg[:-nsym]

    # Berlekamp-Massey
    err_loc = [1]
    old_loc = [1]
    for i in range(nsym):
        delta = synd[i]
        for j in range(1, len(err_loc)):
            delta ^= _gf_mul(err_loc[-(j + 1)], synd[i - j])
        old_loc.append(0)
        if delta != 0:
            if len(old_loc) > len(err_loc):
                new_loc = [_gf_mul(c, delta) for c in old_loc]
                old_loc = [_gf_div(c, delta) for c in err_loc]
                err_loc = new_loc
            err_loc = [a ^ _gf_mul(b, delta) for a, b in zip(err_loc, old_loc)]

    errs = len(err_loc) - 1
    if errs * 2 > nsym:
        raise ValueError("Too many RS errors")

    # Chien search
    err_pos = []
    for i in range(len(msg)):
        if _gf_poly_eval(err_loc, _GF_EXP[255 - (len(msg) - 1 - i)]) == 0:
            err_pos.append(i)
    if len(err_pos) != errs:
        raise ValueError("Could not locate all RS errors")

    # Forney algorithm
    err_eval = [0] * len(err_loc)
    for i in range(len(err_loc)):
        for j in range(len(synd)):
            if i + j < nsym:
                pass
    # Build Omega(x) = (S(x) * Lambda(x)) mod x^nsym
    s_poly = list(reversed(synd))
    omega = [0] * (len(s_poly) + len(err_loc) - 1)
    for i, a in enumerate(s_poly):
        for j, b in enumerate(err_loc):
            omega[i + j] ^= _gf_mul(a, b)
    omega = omega[-nsym:]

    corrected = list(msg)
    for pos in err_pos:
        x_inv = _GF_EXP[(255 - (len(msg) - 1 - pos)) % 255]
        # Derivative of err_loc
        deriv = [err_loc[k] for k in range(len(err_loc) - 2, -1, -2)]
        err_loc_prime = 0
        for idx in range(len(err_loc) - 1):
            deg = len(err_loc) - 1 - idx
            if deg % 2 == 1:
                err_loc_prime ^= _gf_mul(err_loc[idx], _GF_EXP[(_GF_LOG[x_inv] * (deg - 1)) % 255]) if x_inv else (err_loc[idx] if deg == 1 else 0)
        if err_loc_prime == 0:
            raise ValueError("Forney zero derivative")
        y_val = _gf_poly_eval(omega, x_inv)
        mag = _gf_div(_gf_mul(x_inv, y_val), err_loc_prime)
        corrected[pos] ^= mag
    return corrected[:-nsym]


def _otsu_threshold(gray: np.ndarray) -> int:
    hist, _ = np.histogram(gray.ravel(), bins=256, range=(0, 256))
    total = gray.size
    sum_total = np.dot(np.arange(256), hist)
    sum_bg = 0.0
    w_bg = 0
    best_var = -1.0
    best_thresh = 128
    for t in range(256):
        w_bg += hist[t]
        if w_bg == 0:
            continue
        w_fg = total - w_bg
        if w_fg == 0:
            break
        sum_bg += t * hist[t]
        m_bg = sum_bg / w_bg
        m_fg = (sum_total - sum_bg) / w_fg
        var_between = w_bg * w_fg * (m_bg - m_fg) ** 2
        if var_between > best_var:
            best_var = var_between
            best_thresh = t
    return best_thresh


def _check_finder_ratio(counts: list) -> bool:
    total = sum(counts)
    if total < 7:
        return False
    unit = total / 7.0
    tol = unit * 0.6
    targets = [1, 1, 3, 1, 1]
    return all(abs(c - t * unit) <= tol * max(t, 1) for c, t in zip(counts, targets))


def _find_finder_centers(binary: np.ndarray) -> list:
    """Locate (row, col, module_size) of QR finder patterns."""
    h, w = binary.shape
    candidates = []
    step = max(1, min(h, w) // 180)

    for r in range(0, h, step):
        row = binary[r]
        runs = []
        cur = row[0]
        cnt = 1
        start = 0
        for c in range(1, w):
            if row[c] == cur:
                cnt += 1
            else:
                runs.append((cur, start, cnt))
                cur = row[c]
                cnt = 1
                start = c
        runs.append((cur, start, cnt))

        for i in range(len(runs) - 4):
            seg = runs[i:i + 5]
            if seg[0][0] and not seg[1][0] and seg[2][0] and not seg[3][0] and seg[4][0]:
                counts = [s[2] for s in seg]
                if _check_finder_ratio(counts):
                    cx = seg[2][1] + seg[2][2] / 2.0
                    unit = sum(counts) / 7.0
                    # Verify vertically around cx
                    col_idx = min(max(int(round(cx)), 0), w - 1)
                    col_arr = binary[:, col_idx]
                    # Expand up and down from r inside center dark box
                    top = r
                    while top > 0 and col_arr[top - 1]:
                        top -= 1
                    bot = r
                    while bot < h - 1 and col_arr[bot + 1]:
                        bot += 1
                    cy = (top + bot) / 2.0
                    # Check 5 vertical runs centered at cy
                    v_counts = [0, 0, bot - top + 1, 0, 0]
                    p = top - 1
                    while p >= 0 and not col_arr[p]:
                        v_counts[1] += 1
                        p -= 1
                    while p >= 0 and col_arr[p]:
                        v_counts[0] += 1
                        p -= 1
                    p = bot + 1
                    while p < h and not col_arr[p]:
                        v_counts[3] += 1
                        p += 1
                    while p < h and col_arr[p]:
                        v_counts[4] += 1
                        p += 1
                    if _check_finder_ratio(v_counts):
                        v_unit = sum(v_counts) / 7.0
                        if abs(unit - v_unit) <= max(unit, v_unit) * 0.25:
                            candidates.append((cy, cx, (unit + v_unit) / 2.0))

    # Cluster nearby candidates and use median to reject boundary outliers
    clusters = []
    for cy, cx, unit in candidates:
        placed = False
        for cl in clusters:
            if math.hypot(cy - cl[0], cx - cl[1]) < max(unit * 4, 12):
                cl[3].append((cy, cx, unit))
                pts = cl[3]
                cl[0] = float(np.median([x[0] for x in pts]))
                cl[1] = float(np.median([x[1] for x in pts]))
                cl[2] = float(np.median([x[2] for x in pts]))
                placed = True
                break
        if not placed:
            clusters.append([cy, cx, unit, [(cy, cx, unit)]])

    clusters.sort(key=lambda c: len(c[3]), reverse=True)
    return [(c[0], c[1], c[2]) for c in clusters[:3]]


def _order_finders(pts: list) -> tuple:
    """Order 3 finder centers into (top_left, top_right, bottom_left)."""
    # Compute pairwise distances; the point opposite the longest side is top-left
    d01 = math.hypot(pts[0][0] - pts[1][0], pts[0][1] - pts[1][1])
    d12 = math.hypot(pts[1][0] - pts[2][0], pts[1][1] - pts[2][1])
    d02 = math.hypot(pts[0][0] - pts[2][0], pts[0][1] - pts[2][1])

    if d12 >= d01 and d12 >= d02:
        tl, p1, p2 = pts[0], pts[1], pts[2]
    elif d02 >= d01 and d02 >= d12:
        tl, p1, p2 = pts[1], pts[0], pts[2]
    else:
        tl, p1, p2 = pts[2], pts[0], pts[1]

    # Cross product in (row, col) = (y, x): vector tl->p1 x tl->p2
    cross = (p1[1] - tl[1]) * (p2[0] - tl[0]) - (p1[0] - tl[0]) * (p2[1] - tl[1])
    if cross > 0:
        tr, bl = p1, p2
    else:
        tr, bl = p2, p1
    return tl, tr, bl


def _sample_qr_matrix(binary: np.ndarray, tl: tuple, tr: tuple, bl: tuple) -> np.ndarray:
    """Sample N x N module matrix using affine mapping from the 3 finder centers."""
    unit = (tl[2] + tr[2] + bl[2]) / 3.0
    dist_tr = math.hypot(tr[0] - tl[0], tr[1] - tl[1])
    dist_bl = math.hypot(bl[0] - tl[0], bl[1] - tl[1])
    est_n = ((dist_tr + dist_bl) / 2.0) / unit + 7.0
    version = max(1, min(10, round((est_n - 17) / 4.0)))
    n = 4 * version + 17

    # Finder centers in module coords: TL=(3.5, 3.5), TR=(3.5, n-3.5), BL=(n-3.5, 3.5)
    span = float(n - 7)
    r_grid, c_grid = np.meshgrid(np.arange(n, dtype=float) + 0.5, np.arange(n, dtype=float) + 0.5, indexing="ij")
    u = (c_grid - 3.5) / span
    v = (r_grid - 3.5) / span

    img_r = tl[0] + u * (tr[0] - tl[0]) + v * (bl[0] - tl[0])
    img_c = tl[1] + u * (tr[1] - tl[1]) + v * (bl[1] - tl[1])

    ri = np.clip(np.round(img_r).astype(int), 0, binary.shape[0] - 1)
    ci = np.clip(np.round(img_c).astype(int), 0, binary.shape[1] - 1)
    return binary[ri, ci]


def _decode_format_info(matrix: np.ndarray) -> tuple:
    """Extract (ec_level_bits, mask_id) from format information bits."""
    # Read top-left copy: (8,0..5), (8,7), (8,8), (7,8), (5..0,8)
    coords = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    raw = 0
    for r, c in coords:
        raw = (raw << 1) | int(bool(matrix[r, c]))
    unmasked = raw ^ FORMAT_MASK
    data_5 = (unmasked >> 10) & 0x1F
    ec_bits = (data_5 >> 3) & 0x03
    mask_id = data_5 & 0x07
    return ec_bits, mask_id


def _build_function_mask(n: int, version: int) -> np.ndarray:
    """Return boolean mask where True indicates function/non-data module."""
    fn = np.zeros((n, n), dtype=bool)
    fn[0:9, 0:9] = True
    fn[0:9, n - 8:n] = True
    fn[n - 8:n, 0:9] = True
    fn[6, :] = True
    fn[:, 6] = True
    centers = ALIGNMENT_POSITIONS.get(version, [])
    for r in centers:
        for c in centers:
            if (r < 9 and c < 9) or (r < 9 and c > n - 9) or (r > n - 9 and c < 9):
                continue
            fn[r - 2:r + 3, c - 2:c + 3] = True
    if version >= 7:
        fn[0:6, n - 11:n - 8] = True
        fn[n - 11:n - 8, 0:6] = True
    return fn


def _mask_cond(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _extract_codewords(matrix: np.ndarray, version: int, mask_id: int) -> list:
    n = matrix.shape[0]
    fn_mask = _build_function_mask(n, version)
    bits = []
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not fn_mask[r, c]:
                    bit = bool(matrix[r, c]) ^ _mask_cond(mask_id, r, c)
                    bits.append(1 if bit else 0)
        upward = not upward
        col -= 2

    codewords = []
    for i in range(0, len(bits) - 7, 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        codewords.append(val)
    return codewords


def _decode_data_bytes(data_bytes: list, version: int) -> str:
    bits = "".join(f"{b:08b}" for b in data_bytes)
    idx = 0
    out = []

    def read_int(k: int) -> int:
        nonlocal idx
        val = int(bits[idx:idx + k], 2)
        idx += k
        return val

    while idx + 4 <= len(bits):
        mode = read_int(4)
        if mode == 0:
            break
        elif mode == 4:  # Byte mode
            cc_bits = 8 if version <= 9 else 16
            if idx + cc_bits > len(bits):
                break
            count = read_int(cc_bits)
            raw = bytes(read_int(8) for _ in range(count) if idx + 8 <= len(bits))
            out.append(raw.decode("utf-8", errors="replace"))
        elif mode == 2:  # Alphanumeric
            cc_bits = 9 if version <= 9 else 11
            if idx + cc_bits > len(bits):
                break
            count = read_int(cc_bits)
            while count >= 2 and idx + 11 <= len(bits):
                v = read_int(11)
                out.append(ALPHANUMERIC_CHARS[v // 45] + ALPHANUMERIC_CHARS[v % 45])
                count -= 2
            if count == 1 and idx + 6 <= len(bits):
                out.append(ALPHANUMERIC_CHARS[read_int(6)])
        elif mode == 1:  # Numeric
            cc_bits = 10 if version <= 9 else 12
            if idx + cc_bits > len(bits):
                break
            count = read_int(cc_bits)
            while count >= 3 and idx + 10 <= len(bits):
                out.append(f"{read_int(10):03d}")
                count -= 3
            if count == 2 and idx + 7 <= len(bits):
                out.append(f"{read_int(7):02d}")
            elif count == 1 and idx + 4 <= len(bits):
                out.append(f"{read_int(4):01d}")
        elif mode == 7:  # ECI
            if idx + 8 <= len(bits):
                read_int(8)
        else:
            break
    return "".join(out)


def _decode_matrix(matrix: np.ndarray) -> str:
    n = matrix.shape[0]
    version = (n - 17) // 4
    ec_bits, mask_id = _decode_format_info(matrix)

    # Try decoded format first, then fallback to other EC/masks if needed
    attempts = [(ec_bits, mask_id)]
    if (version, ec_bits) not in QR_EC_TABLE:
        return ""

    for eb, mid in attempts:
        spec = QR_EC_TABLE.get((version, eb))
        if not spec:
            continue
        _, ec_per_blk, n1, d1, n2, d2 = spec
        raw_cw = _extract_codewords(matrix, version, mid)
        total_blocks = n1 + n2
        expected_len = n1 * (d1 + ec_per_blk) + n2 * (d2 + ec_per_blk)
        if len(raw_cw) < expected_len:
            continue

        # De-interleave data & EC codewords
        blocks = [[] for _ in range(total_blocks)]
        pos = 0
        max_d = max(d1, d2)
        for col in range(max_d):
            for blk_i in range(total_blocks):
                blk_d = d1 if blk_i < n1 else d2
                if col < blk_d:
                    blocks[blk_i].append(raw_cw[pos])
                    pos += 1
        for col in range(ec_per_blk):
            for blk_i in range(total_blocks):
                blocks[blk_i].append(raw_cw[pos])
                pos += 1

        data_bytes = []
        for blk in blocks:
            data_bytes.extend(_rs_correct_block(blk, ec_per_blk))
        text = _decode_data_bytes(data_bytes, version)
        if text:
            return text
    return ""


def decode_qr_bytes(image_bytes: bytes) -> list:
    """Decode QR code payload(s) from PNG/JPEG/WEBP/BMP bytes."""
    img = Image.open(io.BytesIO(image_bytes)).convert("L")
    arr = np.array(img)
    thresh = _otsu_threshold(arr)
    binary = arr <= thresh

    finders = _find_finder_centers(binary)
    if len(finders) < 3:
        # Retry with upscaling
        img2 = img.resize((img.width * 2, img.height * 2), Image.Resampling.NEAREST)
        arr2 = np.array(img2)
        binary = arr2 <= _otsu_threshold(arr2)
        finders = _find_finder_centers(binary)

    if len(finders) < 3:
        return []

    tl, tr, bl = _order_finders(finders[:3])
    matrix = _sample_qr_matrix(binary, tl, tr, bl)
    text = _decode_matrix(matrix)
    return [text] if text else []
