"""Generate Appendix A/C compliant monochrome benchmark figures (300 DPI PNG + vector SVG)."""
from __future__ import annotations

import html
import math
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont


def _load_font(size: int, *, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ["arialbd.ttf", "DejaVuSans-Bold.ttf"]
        if bold
        else ["arial.ttf", "DejaVuSans.ttf"]
    )
    for name in candidates:
        try:
            return ImageFont.truetype(name, size=size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def _format_label(row: dict[str, Any]) -> str:
    algo = str(row["algorithm"])
    method = str(row["method"])
    lang = str(row["language"])
    if lang in ("en", "tr"):
        return f"{algo} ({method}, {lang.upper()})"
    return f"{algo} ({method})"


def _select_display_rows(summary_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order rows cleanly for side-by-side latency and accuracy/success comparison."""
    priority = [
        ("caesar", "log_likelihood", "en"),
        ("caesar", "log_likelihood", "tr"),
        ("vigenere", "kasiski_ioc_bic", "en"),
        ("vigenere", "kasiski_ioc_bic", "tr"),
        ("substitution", "frequency", "en"),
        ("substitution", "annealing", "en"),
        ("substitution", "frequency", "tr"),
        ("substitution", "annealing", "tr"),
        ("hill_2x2", "known_plaintext", "en"),
        ("hill_2x2", "ciphertext_only", "en"),
        ("hill_3x3", "known_plaintext", "en"),
        ("hill_3x3", "ciphertext_only", "en"),
        ("columnar_transposition", "single_restart", "en"),
        ("columnar_transposition", "ciphertext_only", "en"),
        ("columnar_transposition", "single_restart", "tr"),
        ("columnar_transposition", "ciphertext_only", "tr"),
        ("hill_2x2", "known_plaintext", "tr"),
        ("hill_2x2", "ciphertext_only", "tr"),
        ("hill_3x3", "known_plaintext", "tr"),
        ("hill_3x3", "ciphertext_only", "tr"),
        ("xor", "known_plaintext", "en"),
        ("xor", "known_plaintext", "tr"),
        ("xor", "crib_dragging", "en"),
        ("xor", "crib_dragging", "tr"),
        ("xor", "many_time_pad", "en"),
        ("two_des", "mitm_8bit", "bytes"),
        ("two_des", "mitm_10bit", "bytes"),
        ("aes_cbc", "iv_reuse", "bytes"),
        ("aes_cbc", "padding_oracle", "bytes"),
        ("rsa_standard", "pollard_rho", "bytes"),
        ("rsa_close_primes", "fermat", "bytes"),
        ("rsa_close_primes", "pollard_rho", "bytes"),
        ("elgamal", "bsgs", "bytes"),
        ("elgamal", "nonce_reuse", "bytes"),
    ]
    lookup = {(r["algorithm"], r["method"], r["language"]): r for r in summary_rows}
    ordered = [lookup[k] for k in priority if k in lookup]
    seen = set(priority)
    for r in summary_rows:
        key = (r["algorithm"], r["method"], r["language"])
        if key not in seen:
            ordered.append(r)
    return ordered


def _draw_hatch_rect(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], fill: int, step: int = 10) -> None:
    x0, y0, x1, y1 = box
    draw.rectangle(box, fill=fill, outline=0, width=2)
    if x1 - x0 <= 2 or y1 - y0 <= 2:
        return
    for offset in range(-(y1 - y0), x1 - x0, step):
        lx0 = max(x0, x0 + offset)
        ly0 = y0 + max(0, -offset)
        lx1 = min(x1, x0 + offset + (y1 - y0))
        ly1 = y0 + min(y1 - y0, x1 - x0 - offset)
        if lx1 > lx0 and ly1 > ly0:
            draw.line([(lx0, ly0), (lx1, ly1)], fill=0, width=2)


def generate_benchmark_figures(summary_rows: list[dict[str, Any]], out_dir: Path) -> None:
    """Write grayscale 300 DPI PNG and vector SVG charts summarizing benchmark results."""
    rows = _select_display_rows(summary_rows)
    if not rows:
        return

    # 300 DPI canvas: 2800 x 2160 px (~9.33 x 7.20 in), fonts >= 32 px (>= 8 pt at 300 DPI)
    width, height = 2800, 2160
    margin_top = 145
    margin_bottom = 175
    label_x = 760
    p1_x0, p1_x1 = 785, 1800
    p2_x0, p2_x1 = 1920, 2700
    plot_y0 = margin_top + 60
    plot_y1 = height - margin_bottom
    n = len(rows)
    row_h = (plot_y1 - plot_y0) / n

    # Log latency bounds across [1e-2, 1e6] ms so right-side value labels stay inside Panel A
    min_exp, max_exp = -2, 6

    def lat_x(val_ms: float) -> float:
        clamped = max(10 ** min_exp, min(10 ** max_exp, val_ms))
        frac = (math.log10(clamped) - min_exp) / (max_exp - min_exp)
        return p1_x0 + frac * (p1_x1 - p1_x0)

    def pct_x(val_pct: float) -> float:
        clamped = max(0.0, min(100.0, val_pct))
        return p2_x0 + (clamped / 100.0) * (p2_x1 - p2_x0)

    # --- 1. Render 300 DPI grayscale PNG ---
    img = Image.new("L", (width, height), 255)
    draw = ImageDraw.Draw(img)
    font_title = _load_font(44, bold=True)
    font_sub = _load_font(36, bold=True)
    font_lbl = _load_font(34, bold=False)
    font_val = _load_font(28, bold=False)

    title = "Empirical Cryptanalysis Benchmark Across All 10 Algorithms (n = 10 seeded runs)"
    draw.text((80, 45), title, fill=0, font=font_title)
    draw.text((p1_x0, 130), "A. Mean Latency (ms, log10 scale) ± SD", fill=0, font=font_sub)
    draw.text((p2_x0, 130), "B. Success Rate & Accuracy (%)", fill=0, font=font_sub)

    # Panel frames and vertical gridlines
    draw.rectangle([p1_x0, plot_y0, p1_x1, plot_y1], outline=0, width=3)
    draw.rectangle([p2_x0, plot_y0, p2_x1, plot_y1], outline=0, width=3)

    for exp in range(min_exp, max_exp + 1):
        gx = int(lat_x(10 ** exp))
        draw.line([(gx, plot_y0), (gx, plot_y1)], fill=210, width=2)
        lbl = f"10^{exp}" if (exp < 0 or exp >= 4) else str(10 ** exp)
        draw.text((gx - 28, plot_y1 + 14), lbl, fill=0, font=font_lbl)
    draw.text(((p1_x0 + p1_x1) // 2 - 150, plot_y1 + 56), "Latency (ms, log scale)", fill=0, font=font_lbl)

    for pct in (0, 25, 50, 75, 100):
        gx = int(pct_x(pct))
        draw.line([(gx, plot_y0), (gx, plot_y1)], fill=210, width=2)
        draw.text((gx - 20, plot_y1 + 14), str(pct), fill=0, font=font_lbl)
    draw.text(((p2_x0 + p2_x1) // 2 - 110, plot_y1 + 56), "Percentage (%)", fill=0, font=font_lbl)

    # Legend in Panel B footer below axis title
    leg_y = height - 56
    draw.rectangle([p2_x0, leg_y, p2_x0 + 36, leg_y + 24], fill=110, outline=0, width=2)
    draw.text((p2_x0 + 48, leg_y - 6), "Success Rate (%)", fill=0, font=font_lbl)
    _draw_hatch_rect(draw, (p2_x0 + 380, leg_y, p2_x0 + 416, leg_y + 24), fill=235, step=9)
    draw.text((p2_x0 + 428, leg_y - 6), "Mean Accuracy (%)", fill=0, font=font_lbl)

    # Rows
    svg_rows: list[str] = []
    for idx, row in enumerate(rows):
        yc = plot_y0 + (idx + 0.5) * row_h
        if idx % 2 == 1:
            draw.rectangle([40, int(yc - row_h / 2), p2_x1, int(yc + row_h / 2)], fill=247)
            svg_rows.append(
                f'<rect x="40" y="{yc - row_h / 2:.1f}" width="{p2_x1 - 40}" height="{row_h:.1f}" fill="#F7F7F7"/>'
            )

        label = _format_label(row)
        bbox = draw.textbbox((0, 0), label, font=font_lbl)
        th = bbox[3] - bbox[1]
        draw.text((label_x - (bbox[2] - bbox[0]), int(yc - th / 2)), label, fill=0, font=font_lbl)
        svg_rows.append(
            f'<text x="{label_x}" y="{yc + 5:.1f}" text-anchor="end" font-size="11" font-family="Arial, sans-serif">{html.escape(label)}</text>'
        )

        # Panel A: latency bar + SD whisker
        mean_ms = float(row["elapsed_ms_mean"])
        std_ms = float(row["elapsed_ms_std"])
        x_end = lat_x(mean_ms)
        bh = max(14, int(row_h * 0.52))
        y_top = int(yc - bh / 2)
        y_bot = int(yc + bh / 2)
        draw.rectangle([p1_x0, y_top, int(x_end), y_bot], fill=165, outline=0, width=2)
        svg_rows.append(
            f'<rect x="{p1_x0}" y="{y_top}" width="{max(1.0, x_end - p1_x0):.1f}" height="{bh}" fill="#A5A5A5" stroke="#000" stroke-width="1"/>'
        )
        if std_ms > 0:
            x_lo = lat_x(max(10 ** min_exp, mean_ms - std_ms))
            x_hi = lat_x(mean_ms + std_ms)
            draw.line([(int(x_lo), int(yc)), (int(x_hi), int(yc))], fill=0, width=3)
            draw.line([(int(x_lo), int(yc - 7)), (int(x_lo), int(yc + 7))], fill=0, width=3)
            draw.line([(int(x_hi), int(yc - 7)), (int(x_hi), int(yc + 7))], fill=0, width=3)
            svg_rows.append(
                f'<line x1="{x_lo:.1f}" y1="{yc:.1f}" x2="{x_hi:.1f}" y2="{yc:.1f}" stroke="#000" stroke-width="1.2"/>'
            )

        val_txt = f"{mean_ms:.2f} ± {std_ms:.2f}"
        draw.text((int(max(x_end, lat_x(mean_ms + std_ms))) + 10, int(yc - 14)), val_txt, fill=0, font=font_val)
        svg_rows.append(
            f'<text x="{max(x_end, lat_x(mean_ms + std_ms)) + 8:.1f}" y="{yc + 4:.1f}" font-size="9" font-family="Arial, sans-serif">{html.escape(val_txt)}</text>'
        )

        # Panel B: success bar (solid dark grey) + accuracy bar (hatched light grey)
        succ = float(row["success_rate_pct"])
        acc = float(row["accuracy_pct_mean"])
        sub_h = max(8, int(row_h * 0.28))
        sx_end = int(pct_x(succ))
        ax_end = int(pct_x(acc))
        draw.rectangle([p2_x0, int(yc - sub_h - 1), sx_end, int(yc - 1)], fill=110, outline=0, width=2)
        _draw_hatch_rect(draw, (p2_x0, int(yc + 1), ax_end, int(yc + sub_h + 1)), fill=235, step=9)
        svg_rows.append(
            f'<rect x="{p2_x0}" y="{yc - sub_h - 1:.1f}" width="{max(0.5, pct_x(succ) - p2_x0):.1f}" height="{sub_h}" fill="#6E6E6E" stroke="#000" stroke-width="0.9"/>'
        )
        svg_rows.append(
            f'<rect x="{p2_x0}" y="{yc + 1:.1f}" width="{max(0.5, pct_x(acc) - p2_x0):.1f}" height="{sub_h}" fill="url(#diagHatch)" stroke="#000" stroke-width="0.9"/>'
        )

    # Re-draw crisp panel borders over row stripes
    draw.rectangle([p1_x0, plot_y0, p1_x1, plot_y1], outline=0, width=3)
    draw.rectangle([p2_x0, plot_y0, p2_x1, plot_y1], outline=0, width=3)
    img.save(out_dir / "benchmark_results.png", dpi=(300, 300))

    # --- 2. Write matching vector SVG ---
    grid_svg = []
    for exp in range(min_exp, max_exp + 1):
        gx = lat_x(10 ** exp)
        lbl = f"10^{exp}" if (exp < 0 or exp >= 4) else str(10 ** exp)
        grid_svg.append(f'<line x1="{gx:.1f}" y1="{plot_y0}" x2="{gx:.1f}" y2="{plot_y1}" stroke="#D0D0D0" stroke-width="1"/>')
        grid_svg.append(f'<text x="{gx:.1f}" y="{plot_y1 + 22}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif">{lbl}</text>')
    for pct in (0, 25, 50, 75, 100):
        gx = pct_x(pct)
        grid_svg.append(f'<line x1="{gx:.1f}" y1="{plot_y0}" x2="{gx:.1f}" y2="{plot_y1}" stroke="#D0D0D0" stroke-width="1"/>')
        grid_svg.append(f'<text x="{gx:.1f}" y="{plot_y1 + 22}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif">{pct}</text>')

    svg_content = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
  <defs>
    <pattern id="diagHatch" width="8" height="8" patternTransform="rotate(45 0 0)" patternUnits="userSpaceOnUse">
      <rect width="8" height="8" fill="#EBEBEB"/>
      <line x1="0" y1="0" x2="0" y2="8" stroke="#000" stroke-width="1.5"/>
    </pattern>
  </defs>
  <rect width="{width}" height="{height}" fill="#FFFFFF"/>
  <text x="80" y="75" font-size="20" font-weight="bold" font-family="Arial, sans-serif">{html.escape(title)}</text>
  <text x="{p1_x0}" y="155" font-size="14" font-weight="bold" font-family="Arial, sans-serif">A. Mean Latency (ms, log10 scale) ± SD</text>
  <text x="{p2_x0}" y="155" font-size="14" font-weight="bold" font-family="Arial, sans-serif">B. Success Rate &amp; Accuracy (%)</text>
  {"".join(grid_svg)}
  {"".join(svg_rows)}
  <rect x="{p1_x0}" y="{plot_y0}" width="{p1_x1 - p1_x0}" height="{plot_y1 - plot_y0}" fill="none" stroke="#000" stroke-width="2"/>
  <rect x="{p2_x0}" y="{plot_y0}" width="{p2_x1 - p2_x0}" height="{plot_y1 - plot_y0}" fill="none" stroke="#000" stroke-width="2"/>
  <text x="{(p1_x0 + p1_x1) / 2:.1f}" y="{plot_y1 + 55}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif">Latency (ms, log scale)</text>
  <text x="{(p2_x0 + p2_x1) / 2:.1f}" y="{plot_y1 + 55}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif">Percentage (%)</text>
  <rect x="{p2_x0}" y="{leg_y}" width="24" height="16" fill="#6E6E6E" stroke="#000" stroke-width="1"/>
  <text x="{p2_x0 + 34}" y="{leg_y + 13}" font-size="11" font-family="Arial, sans-serif">Success Rate (%)</text>
  <rect x="{p2_x0 + 220}" y="{leg_y}" width="24" height="16" fill="url(#diagHatch)" stroke="#000" stroke-width="1"/>
  <text x="{p2_x0 + 254}" y="{leg_y + 13}" font-size="11" font-family="Arial, sans-serif">Mean Accuracy (%)</text>
</svg>
"""
    (out_dir / "benchmark_results.svg").write_text(svg_content, encoding="utf-8")
