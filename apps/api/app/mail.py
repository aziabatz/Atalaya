"""The notification email: a summary that stays the same size with thousands of
findings, as plain text and HTML (table layout and inline styles, which is what
mail clients render)."""

from datetime import datetime
from html import escape
from typing import TYPE_CHECKING
from urllib.parse import quote

if TYPE_CHECKING:
    from app.notifications import Digest

SEVERITY_COLORS = {
    "critical": ("#c21d00", "#ffffff"),
    "high": ("#d15700", "#ffffff"),
    "medium": ("#f5b800", "#1b2a32"),
    "low": ("#0079b8", "#ffffff"),
}
TEXT = "#1b2a32"
MUTED = "#5b6b75"
LINK = "#0072a3"
RULE = "#e3e8ec"
FONT = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def number(value: int) -> str:
    return f"{value:,}"


def names(items: list[str], limit: int = 3) -> str:
    """`a, b, c and 2 more`."""
    shown = ", ".join(items[:limit])
    rest = len(items) - limit
    return f"{shown} and {rest} more" if rest > 0 else shown


def severity_counts(digest: "Digest") -> list[tuple[str, int]]:
    return [(s, n) for s, n in digest.by_severity.items() if n]


def link(base: str, path: str) -> str | None:
    return f"{base.rstrip('/')}{path}" if base else None


def render_text(digest: "Digest", base_url: str, test: bool = False) -> str:
    lines = []
    if test:
        lines += ["TEST MESSAGE: sample data, to check that the channel works.", ""]
    lines += [f"Atalaya: {digest.summary}", ""]
    counts = [f"{number(n)} {s}" for s, n in severity_counts(digest)]
    if digest.kev:
        counts.append(f"{number(digest.kev)} known exploited")
    if counts:
        lines += [", ".join(counts), ""]
    if digest.top:
        lines.append("Most urgent")
        for v in digest.top:
            kev = "  [known exploited]" if v.kev else ""
            targets = f"{number(v.targets)} target{'' if v.targets == 1 else 's'}"
            lines.append(f"  {v.severity:<8}  {v.vulnerability}  {v.package}  {targets}{kev}")
        if digest.more:
            lines.append(f"  and {number(digest.more)} more vulnerabilities")
        lines.append("")
    if digest.failed_scans:
        lines += [f"Failed scans: {names([name for _, name in digest.failed_scans])}", ""]
    if digest.failed_syncs:
        lines += [f"Failed source syncs: {names(digest.failed_syncs)}", ""]
    if url := link(base_url, "/findings"):
        lines += [f"Review in Atalaya: {url}", ""]
    return "\n".join(lines)


def anchor(href: str | None, text: str, style: str) -> str:
    if not href:
        return f'<span style="{style}">{escape(text)}</span>'
    return f'<a href="{escape(href)}" style="{style}text-decoration:none;">{escape(text)}</a>'


def pill(severity: str, text: str, width: bool = False) -> str:
    background, color = SEVERITY_COLORS[severity]
    size = "display:inline-block;width:62px;text-align:center;" if width else "display:inline-block;"
    return (
        f'<span style="{size}padding:2px 8px;border-radius:3px;background:{background};'
        f'color:{color};font-size:12px;font-weight:600;">{escape(text)}</span>'
    )


def kev_badge(text: str = "KEV") -> str:
    return (
        '<span style="display:inline-block;padding:0 5px;border:1px solid #c21d00;'
        f'border-radius:3px;color:#c21d00;font-size:11px;font-weight:700;">{escape(text)}</span>'
    )


def section_title(text: str) -> str:
    return (
        f'<div style="font-size:12px;font-weight:700;text-transform:uppercase;'
        f'letter-spacing:.6px;color:{MUTED};padding-bottom:8px;border-bottom:1px solid {RULE};">'
        f"{escape(text)}</div>"
    )


def row(content: str, padding: str = "0 28px") -> str:
    return f'<tr><td style="padding:{padding};">{content}</td></tr>'


def render_html(digest: "Digest", base_url: str, sent: datetime, test: bool = False) -> str:
    rows = []
    if test:
        rows.append(
            row(
                f'<div style="padding:10px 14px;background:#fff4d6;border-radius:4px;'
                f'font-size:13px;color:{TEXT};"><b>Test message.</b> Sample data, to check '
                "that the channel works.</div>",
                "20px 28px 0",
            )
        )
    rows.append(
        row(
            f'<div style="font-size:22px;font-weight:600;line-height:1.3;">'
            f"{escape(digest.summary[:1].upper() + digest.summary[1:])}</div>",
            "24px 28px 6px",
        )
    )

    chips = [pill(s, f"{number(n)} {s}") for s, n in severity_counts(digest)]
    if digest.kev:
        chips.append(kev_badge(f"{number(digest.kev)} known exploited"))
    if chips:
        cells = "".join(f'<td style="padding:0 8px 0 0;">{c}</td>' for c in chips)
        rows.append(
            row(
                f'<table role="presentation" cellpadding="0" cellspacing="0"><tr>{cells}</tr></table>',
                "10px 28px 22px",
            )
        )

    if digest.top:
        lines = []
        for v in digest.top:
            href = link(base_url, f"/findings?q={quote(v.vulnerability)}")
            title = anchor(href, v.vulnerability, f"color:{LINK};font-weight:600;")
            kev = f"&nbsp;{kev_badge()}" if v.kev else ""
            targets = f"{number(v.targets)} target{'' if v.targets == 1 else 's'}"
            cell = f"padding:9px 0;border-bottom:1px solid #eef1f4;"
            lines.append(
                f'<tr><td style="{cell}">{pill(v.severity, v.severity.capitalize(), True)}'
                f'&nbsp; {title}&nbsp; <span style="color:{MUTED};">{escape(v.package)}</span>{kev}'
                f'</td><td align="right" style="{cell}color:{MUTED};white-space:nowrap;">'
                f"{targets}</td></tr>"
            )
        more = (
            f'<div style="padding:8px 0 0;font-size:13px;color:{MUTED};">'
            f"and {number(digest.more)} more vulnerabilities</div>"
            if digest.more
            else ""
        )
        rows.append(
            row(
                section_title("Most urgent")
                + '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                f'style="font-size:14px;">{"".join(lines)}</table>{more}'
            )
        )

    problems = []
    if digest.failed_scans:
        count = len(digest.failed_scans)
        problems.append(
            (f"{count} failed scan{'' if count == 1 else 's'}", [n for _, n in digest.failed_scans])
        )
    if digest.failed_syncs:
        count = len(digest.failed_syncs)
        problems.append((f"{count} failed source sync{'' if count == 1 else 's'}", digest.failed_syncs))
    for label, items in problems:
        rows.append(
            row(
                f'<span style="font-weight:600;">{escape(label)}:</span> '
                f'<span style="color:{MUTED};">{escape(names(items))}</span>',
                "22px 28px 0",
            )
        )

    if button := link(base_url, "/findings" if digest.findings or not problems else "/scans"):
        rows.append(
            row(
                f'<a href="{escape(button)}" style="display:inline-block;padding:10px 18px;'
                f"background:{LINK};color:#ffffff;border-radius:4px;font-size:14px;"
                'font-weight:600;text-decoration:none;">Review in Atalaya</a>',
                "24px 28px 26px",
            )
        )
    else:
        rows.append(row("", "0 28px 14px"))

    rules = anchor(link(base_url, "/settings#notifications"), "Change notification rules", f"color:{MUTED};")
    rows.append(
        f'<tr><td style="padding:14px 28px;border-top:1px solid {RULE};font-size:12px;'
        f'color:{MUTED};line-height:1.5;">{escape(digest.reason)} {rules}</td></tr>'
    )

    stamp = sent.strftime("%d %b %Y, %H:%M UTC")
    preheader = escape(digest.preheader)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>Atalaya</title>
</head>
<body style="margin:0;padding:0;background:#eef1f4;">
<div style="display:none;max-height:0;overflow:hidden;">{preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f4;">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border:1px solid #d7dde3;border-radius:8px;font-family:{FONT};color:{TEXT};">
<tr><td style="padding:18px 28px;border-bottom:1px solid {RULE};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
<td style="font-size:17px;font-weight:700;">Atalaya</td>
<td align="right" style="font-size:13px;color:{MUTED};">{stamp}</td>
</tr></table>
</td></tr>
{"".join(rows)}
</table>
</td></tr>
</table>
</body>
</html>
"""
