"""Stdlib SVG and PNG curves for the evolution trajectory."""

import os
import struct
import zlib


def _series(rows, key):
    values = []
    for row in rows:
        values.append(float(row[key]))
    return values


def _scale(values, lo, hi):
    if not values:
        return lo, hi
    vmin = min(values)
    vmax = max(values)
    if vmax - vmin < 1e-9:
        pad = 0.05 if vmax == 0 else abs(vmax) * 0.05
        return vmin - pad, vmax + pad
    pad = (vmax - vmin) * 0.08
    return vmin - pad, vmax + pad


def write_svg(rows, path, title="Held-out composite score"):
    width = 920
    height = 420
    left = 64
    right = 24
    top = 36
    bottom = 48
    plot_w = width - left - right
    plot_h = height - top - bottom
    best = _series(rows, "heldout_score")
    raw = _series(rows, "candidate_heldout_score")
    ymin, ymax = _scale(best + raw, 0.0, 1.0)
    n = max(len(rows) - 1, 1)

    def xy(index, value):
        x = left + (float(index) / float(n)) * plot_w
        y = top + (1.0 - ((value - ymin) / (ymax - ymin))) * plot_h
        return x, y

    def polyline(values, color, width_px):
        points = []
        step = 1
        if len(values) > 2000:
            step = max(1, len(values) // 2000)
        last = None
        for index, value in enumerate(values):
            if index % step != 0 and index != len(values) - 1:
                continue
            x, y = xy(index, value)
            points.append("%.1f,%.1f" % (x, y))
            last = (x, y)
        if last is None:
            return ""
        return (
            '<polyline fill="none" stroke="%s" stroke-width="%s" points="%s" />'
            % (color, width_px, " ".join(points))
        )

    ticks = []
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        value = ymin + (ymax - ymin) * frac
        y = top + (1.0 - frac) * plot_h
        ticks.append(
            '<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#e2e0db" />'
            % (left, y, left + plot_w, y)
        )
        ticks.append(
            '<text x="%d" y="%.1f" text-anchor="end" font-size="11" fill="#4a4a4a">%.3f</text>'
            % (left - 8, y + 4, value)
        )
    xticks = []
    for frac, label in ((0.0, "0"), (0.25, None), (0.5, None), (0.75, None), (1.0, None)):
        index = int(round(frac * n))
        x = left + frac * plot_w
        shown = label if label is not None else str(index)
        xticks.append(
            '<text x="%.1f" y="%d" text-anchor="middle" font-size="11" fill="#4a4a4a">%s</text>'
            % (x, height - 18, shown)
        )

    svg = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
        % (width, height, width, height),
        '<rect width="100%" height="100%" fill="#f7f6f3"/>',
        '<text x="%d" y="22" font-size="14" fill="#2b2b2b">%s</text>' % (left, title),
        '<rect x="%d" y="%d" width="%d" height="%d" fill="#ffffff" stroke="#d5d2cb"/>'
        % (left, top, plot_w, plot_h),
    ]
    svg.extend(ticks)
    svg.append(polyline(raw, "#b0b7bc", "1"))
    svg.append(polyline(best, "#2f5d73", "2"))
    svg.extend(xticks)
    svg.append(
        '<text x="%d" y="%d" font-size="11" fill="#2f5d73">kept held-out score</text>'
        % (left + 8, top + 16)
    )
    svg.append(
        '<text x="%d" y="%d" font-size="11" fill="#7d868c">candidate held-out score</text>'
        % (left + 168, top + 16)
    )
    svg.append(
        '<text x="%d" y="%d" text-anchor="middle" font-size="11" fill="#4a4a4a">iteration</text>'
        % (left + plot_w / 2.0, height - 4)
    )
    svg.append("</svg>")
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w") as handle:
        handle.write("\n".join(svg))
        handle.write("\n")
    return path


def _png_chunk(tag, data):
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _set_pixel(buf, width, height, x, y, color):
    if x < 0 or y < 0 or x >= width or y >= height:
        return
    offset = (y * width + x) * 3
    buf[offset] = color[0]
    buf[offset + 1] = color[1]
    buf[offset + 2] = color[2]


def _draw_line(buf, width, height, x0, y0, x1, y1, color):
    x0 = int(round(x0))
    y0 = int(round(y0))
    x1 = int(round(x1))
    y1 = int(round(y1))
    dx = abs(x1 - x0)
    dy = -abs(y1 - y0)
    sx = 1 if x0 < x1 else -1
    sy = 1 if y0 < y1 else -1
    err = dx + dy
    while True:
        _set_pixel(buf, width, height, x0, y0, color)
        if x0 == x1 and y0 == y1:
            break
        twice = 2 * err
        if twice >= dy:
            err += dy
            x0 += sx
        if twice <= dx:
            err += dx
            y0 += sy


def write_png(rows, path):
    width = 920
    height = 420
    left = 64
    right = 24
    top = 36
    bottom = 48
    plot_w = width - left - right
    plot_h = height - top - bottom
    bg = (247, 246, 243)
    panel = (255, 255, 255)
    axis = (213, 210, 203)
    kept = (47, 93, 115)
    cand = (176, 183, 188)
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            _set_pixel(buf, width, height, x, y, bg)
    for y in range(top, top + plot_h):
        for x in range(left, left + plot_w):
            _set_pixel(buf, width, height, x, y, panel)
    for x in range(left, left + plot_w):
        _set_pixel(buf, width, height, x, top, axis)
        _set_pixel(buf, width, height, x, top + plot_h - 1, axis)
    for y in range(top, top + plot_h):
        _set_pixel(buf, width, height, left, y, axis)
        _set_pixel(buf, width, height, left + plot_w - 1, y, axis)

    best = _series(rows, "heldout_score")
    raw = _series(rows, "candidate_heldout_score")
    ymin, ymax = _scale(best + raw, 0.0, 1.0)
    n = max(len(rows) - 1, 1)

    def xy(index, value):
        x = left + (float(index) / float(n)) * (plot_w - 1)
        y = top + (1.0 - ((value - ymin) / (ymax - ymin))) * (plot_h - 1)
        return x, y

    def draw_series(values, color):
        prev = None
        for index, value in enumerate(values):
            point = xy(index, value)
            if prev is not None:
                _draw_line(buf, width, height, prev[0], prev[1], point[0], point[1], color)
            prev = point

    draw_series(raw, cand)
    draw_series(best, kept)

    raw_rows = []
    for y in range(height):
        raw_rows.append(b"\x00" + bytes(buf[y * width * 3 : (y + 1) * width * 3]))
    compressed = zlib.compress(b"".join(raw_rows), 9)
    png = b"\x89PNG\r\n\x1a\n"
    png += _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += _png_chunk(b"IDAT", compressed)
    png += _png_chunk(b"IEND", b"")
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "wb") as handle:
        handle.write(png)
    return path
