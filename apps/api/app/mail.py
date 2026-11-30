from collections import defaultdict
from dataclasses import dataclass, field
from html import escape
from pathlib import Path

from app.findings import empty_severity_counts

TARGETS_LIMIT = 20
NO_ADVISORY_DATA = "No advisory data"
NO_FINDINGS = "No findings"

IMAGES_FOLDER = Path(__file__).parent / "email_images"
LOGO_TOP = "logo-top"
LOGO_BOTTOM = "logo-bottom"
LOGO_IMAGES = {
    name: (IMAGES_FOLDER / f"{name}.png").read_bytes() for name in (LOGO_TOP, LOGO_BOTTOM)
}
LOGO_WIDTH = 72
LOGO_HALF_HEIGHT = 36

FONT = "'Inter Variable',Inter,system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif"
TEXT_COLOR = "#21333b"
MUTED_COLOR = "#5b6b75"
PAGE_COLOR = "#f1f5f7"
HEADER_COLOR = "#e3eaf2"
BORDER = "1px solid #dbe2e6"
BAR_COLORS = {
    "critical": "#c21d00",
    "high": "#d15700",
    "medium": "#f5b800",
    "low": "#0079b8",
}
NUMBER_COLORS = {
    "critical": BAR_COLORS["critical"],
    "high": BAR_COLORS["high"],
    "medium": TEXT_COLOR,
    "low": TEXT_COLOR,
}
TABLE = 'role="presentation" cellpadding="0" cellspacing="0" border="0"'
CELL = f"padding:10px 12px;border-bottom:{BORDER};font-size:14px;"
HEADING_CELL = (
    f"padding:8px 12px;background:{PAGE_COLOR};border-bottom:{BORDER};"
    f"font-size:12px;font-weight:600;color:{MUTED_COLOR};"
)


@dataclass
class MailFinding:
    severity: str
    target: str
    known_exploited: bool


@dataclass
class Failure:
    job: str
    error: str


@dataclass
class Mail:
    title: str
    findings: list[MailFinding] = field(default_factory=list)
    severities_by_target: dict[str, dict[str, int] | None] = field(default_factory=dict)
    failures: list[Failure] = field(default_factory=list)
    note: str = ""


def plural(count: int, word: str) -> str:
    if count == 1:
        return f"{count} {word}"
    return f"{count} {word}s"


def count_severities(findings: list[MailFinding]) -> dict[str, int]:
    counts = empty_severity_counts()
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def count_severities_by_target(findings: list[MailFinding]) -> dict[str, dict[str, int]]:
    findings_by_target = defaultdict(list)
    for finding in findings:
        findings_by_target[finding.target].append(finding)
    return {
        target: count_severities(target_findings)
        for target, target_findings in findings_by_target.items()
    }


def hidden_text(total: int, limit: int) -> str:
    if total <= limit:
        return ""
    return f"and {total - limit} more"


def known_exploited_text(findings: list[MailFinding]) -> str:
    count = sum(finding.known_exploited for finding in findings)
    if not count:
        return ""
    return f"{count} known exploited"


def text_by_severity(counts: dict[str, int]) -> dict[str, str]:
    return {severity: f"{count} {severity}" for severity, count in counts.items() if count}


def severities_text(counts: dict[str, int] | None) -> str:
    if counts is None:
        return NO_ADVISORY_DATA
    return ", ".join(text_by_severity(counts).values()) or NO_FINDINGS


def totals_text(findings: list[MailFinding]) -> str:
    totals = severities_text(count_severities(findings))
    known_exploited = known_exploited_text(findings)
    if known_exploited:
        totals += f", {known_exploited}"
    return totals


def text_section(title: str, lines: list[str], hidden: str = "") -> list[str]:
    if not lines:
        return []
    if hidden:
        lines = [*lines, hidden]
    return [title, *(f"  {line}" for line in lines), ""]


def render_text(mail: Mail) -> str:
    targets = list(mail.severities_by_target.items())
    lines = [mail.title, ""]
    if mail.findings:
        lines += [totals_text(mail.findings), ""]
    lines += text_section(
        "Hosts",
        [f"{name}: {severities_text(counts)}" for name, counts in targets[:TARGETS_LIMIT]],
        hidden_text(len(targets), TARGETS_LIMIT),
    )
    lines += text_section(
        "Problems", [f"{failure.job}: {failure.error}" for failure in mail.failures]
    )
    if mail.note:
        lines += [mail.note, ""]
    return "\n".join(lines)


def muted(text: str, size: int = 13) -> str:
    return f'<div style="font-size:{size}px;color:{MUTED_COLOR};">{escape(text)}</div>'


def severity_bar(counts: dict[str, int], height: int) -> str:
    total = sum(counts.values())
    segments = ""
    for severity, count in counts.items():
        if count:
            width = max(1, round(100 * count / total))
            color = BAR_COLORS[severity]
            segments += (
                f'<td width="{width}%" height="{height}" bgcolor="{color}" '
                f'style="height:{height}px;font-size:0;line-height:0;">&nbsp;</td>'
            )
    return f'<table {TABLE} width="100%" style="table-layout:fixed;"><tr>{segments}</tr></table>'


def severity_total(severity: str, count: int) -> str:
    return (
        '<td width="25%" style="padding:0 0 14px;">'
        f'<div style="font-size:26px;font-weight:600;line-height:1.2;'
        f'color:{NUMBER_COLORS[severity]};">{count}</div>'
        f"{muted(severity.capitalize())}</td>"
    )


def totals_html(findings: list[MailFinding]) -> str:
    if not findings:
        return ""
    counts = count_severities(findings)
    totals = "".join(severity_total(severity, count) for severity, count in counts.items())
    return (
        f"{muted(known_exploited_text(findings), 14)}"
        f'<table {TABLE} width="100%" style="margin-top:20px;"><tr>{totals}</tr></table>'
        f"{severity_bar(counts, 10)}"
    )


def html_section(title: str, headings: str, rows: list[str], hidden: str = "") -> str:
    if not rows:
        return ""
    return (
        f'<h2 style="margin:32px 0 8px;font-size:16px;font-weight:600;">{escape(title)}</h2>'
        f'<table {TABLE} width="100%" style="border:{BORDER};border-bottom:0;">'
        f"{headings}{''.join(rows)}</table>{muted(hidden)}"
    )


HOST_HEADINGS = (
    f'<tr><th align="left" style="{HEADING_CELL}">Host</th>'
    f'<th align="left" style="{HEADING_CELL}">Severity</th>'
    f'<th align="right" style="{HEADING_CELL}">Findings</th></tr>'
)


def host_row(name: str, counts: dict[str, int] | None) -> str:
    total = sum(counts.values()) if counts else 0
    bar = severity_bar(counts, 8) if total else ""
    shown_total = "&ndash;" if counts is None else total
    return (
        f'<tr><td style="{CELL}font-weight:600;">{escape(name)}</td>'
        f'<td style="{CELL}">{bar}{muted(severities_text(counts))}</td>'
        f'<td align="right" style="{CELL}">{shown_total}</td></tr>'
    )


def failure_row(failure: Failure) -> str:
    return f'<tr><td style="{CELL}"><b>{escape(failure.job)}</b>{muted(failure.error)}</td></tr>'


def note_html(note: str) -> str:
    if not note:
        return ""
    return f'<tr><td style="padding:14px 24px;border-top:{BORDER};">{muted(note, 12)}</td></tr>'


def logo_half(image: str, vertical_align: str) -> str:
    return (
        f'<td width="{LOGO_WIDTH}" valign="{vertical_align}" style="font-size:0;line-height:0;">'
        f'<img src="cid:{image}" width="{LOGO_WIDTH}" height="{LOGO_HALF_HEIGHT}" alt="" '
        'style="display:block;border:0;"></td>'
    )


def header_with_logo_over_its_bottom_edge() -> str:
    return (
        f'<tr><td bgcolor="{HEADER_COLOR}" style="padding:0 24px;"><table {TABLE}>'
        f"<tr>{logo_half(LOGO_TOP, 'bottom')}"
        '<td height="60" style="height:60px;padding-left:12px;font-size:20px;font-weight:600;">'
        "Atalaya</td></tr></table></td></tr>"
        f'<tr><td style="padding:0 24px;"><table {TABLE}>'
        f"<tr>{logo_half(LOGO_BOTTOM, 'top')}</tr></table></td></tr>"
    )


def render_html(mail: Mail) -> str:
    targets = list(mail.severities_by_target.items())
    hosts = html_section(
        "Hosts",
        HOST_HEADINGS,
        [host_row(name, counts) for name, counts in targets[:TARGETS_LIMIT]],
        hidden_text(len(targets), TARGETS_LIMIT),
    )
    problems = html_section("Problems", "", [failure_row(failure) for failure in mail.failures])
    card_style = (
        f"width:100%;max-width:640px;background:#ffffff;border:{BORDER};"
        f"font-family:{FONT};color:{TEXT_COLOR};"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Atalaya</title>
</head>
<body style="margin:0;padding:0;background:{PAGE_COLOR};">
<table {TABLE} width="100%" bgcolor="{PAGE_COLOR}">
<tr><td align="center" style="padding:24px 12px;">
<table {TABLE} width="640" style="{card_style}">
{header_with_logo_over_its_bottom_edge()}
<tr><td style="padding:16px 24px 28px;">
<h1 style="margin:0 0 6px;font-size:24px;font-weight:600;line-height:1.3;">{escape(mail.title)}</h1>
{totals_html(mail.findings)}
{hosts}
{problems}
</td></tr>
{note_html(mail.note)}
</table>
</td></tr>
</table>
</body>
</html>
"""
