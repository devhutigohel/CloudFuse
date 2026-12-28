#!/usr/bin/env python3
"""
CloudFuse Incident Report Exporter (Zero External Dependencies)
Generates secret-free downloadable incident reports in 3 formats:
  - PDF   (%PDF-1.4 using standard PDF fonts, no external libraries)
  - Excel (.xlsx OpenXML workbook via Python's built-in zipfile module)
  - JSON  (structured snapshot safe to share or inspect)

Also keeps export_html_bytes() for direct ?format=html links.
All formats exclude raw API keys/secrets and label DEMO / estimate values.
"""

from __future__ import annotations

import html
import io
import json
import textwrap
import zipfile
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import security


def build_report_data(state: dict[str, Any], user: dict[str, Any] | None = None) -> dict[str, Any]:
    """Collect a secret-free snapshot of the current CloudFuse incident state."""
    user = user or {}
    budget = float(state.get("hourlyBudget") or 0)
    spend = float(state.get("hourlySpend") or 0)
    blocked = int(state.get("windowBlockedCount") or 0)
    allowed = int(state.get("windowUpstreamHits") or 0)
    last_run = state.get("lastAttackRun") or {}
    avg_cost = float(last_run.get("costPerReq") or 2.0)
    if last_run:
        cost_without_fuse = round(float(last_run.get("costWithoutFuse") or 0.0), 2)
        cost_with_fuse = round(float(last_run.get("costWithFuse") or 0.0), 2)
    else:
        total_attack_reqs = max(blocked, int(state.get("blockedThreats") or 0))
        cost_without_fuse = round(spend + (total_attack_reqs * avg_cost), 2)
        cost_with_fuse = round(spend, 2)

    forensic = dict(state.get("latestForensic") or {})
    return {
        "exportedAt": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "mode": str(state.get("mode") or "DEMO"),
        "owner": str(user.get("name") or "CloudFuse Demo Operator"),
        "email": str(user.get("email") or "demo@cloudfuse.dev"),
        "region": str(state.get("awsRegion") or "ap-south-1"),
        "windowKey": str(state.get("windowKey") or ""),
        "fuseState": str(state.get("fuseState") or "ACTIVE"),
        "tripReason": str(state.get("tripReason") or "None"),
        "hourlySpend": round(spend, 2),
        "hourlyBudget": round(budget, 2),
        "riskScore": int(state.get("sagemakerScore") or 0),
        "blockedThisHour": blocked,
        "upstreamHitsThisHour": allowed,
        "costWithoutFuseEstimate": cost_without_fuse,
        "costWithFuseEstimate": cost_with_fuse,
        "estimatedSavings": round(max(0.0, cost_without_fuse - cost_with_fuse), 2),
        "disclaimer": (
            "Demo mode simulates AWS locally; the Lambda in aws/ is the deployable version. "
            "Before vs After and savings values are estimates, not audited AWS bills. "
            "No raw API keys or passwords are included."
        ),
        "forensic": {
            "incidentId": str(forensic.get("incidentId") or "SAMPLE"),
            "status": str(forensic.get("status") or "SAMPLE DATA"),
            "isSample": bool(forensic.get("isSample", True)),
            "model": str(forensic.get("model") or "Local rule template"),
            "attackType": str(forensic.get("attackType") or "No incident yet"),
            "suspectKey": str(forensic.get("suspectKey") or "masked"),
            "summary": str(forensic.get("summary") or "System running normally."),
            "fixCode": str(forensic.get("fixCode") or "// No fix snippet generated yet."),
        },
        "endpoints": [
            {
                "route": str(ep.get("route", "")),
                "upstream": str(ep.get("upstream", "")),
                "rpmLimit": int(ep.get("rpmLimit", 0)),
                "budgetLimit": float(ep.get("budgetLimit", 0)),
                "spent": round(float(ep.get("spent", 0)), 2),
                "status": str(ep.get("status", "PROTECTED")),
            }
            for ep in (state.get("endpoints") or [])
        ],
        "recentRequests": [
            {
                "time": str(r.get("time", "")),
                "route": str(r.get("route", "")),
                "key": str(r.get("key", "masked")),
                "ip": str(r.get("ip", "")),
                "cost": round(float(r.get("cost", 0)), 2),
                "latency": round(float(r.get("latency", 0)), 2),
                "anomaly": int(r.get("anomaly", 0)),
                "status": str(r.get("status", "")),
            }
            for r in (state.get("requests") or [])[:20]
        ],
    }


def export_json_bytes(report: dict[str, Any]) -> bytes:
    """Return a clean, pretty-printed JSON incident report."""
    return json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")


# ==============================================================================
# Simple PDF Exporter (%PDF-1.4, Pure Python Stdlib)
# ==============================================================================

def _pdf_safe(value: Any) -> str:
    """Convert text to safe ASCII for built-in PDF Type1 fonts."""
    text = str(value or "").replace("₹", "Rs. ").replace("•", "-").replace("—", "-").replace("–", "-").replace("→", "->")
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_pdf_bytes(report: dict[str, Any]) -> bytes:
    """Build a valid multi-page A4 PDF incident report using standard fonts."""
    page_w, page_h = 595, 842
    left = 42
    pages: list[list[str]] = []
    cmds: list[str] = []
    y = 790

    def new_page() -> None:
        nonlocal cmds, y
        cmds = []
        pages.append(cmds)
        y = 790

    def ensure_space(needed: int) -> None:
        if y - needed < 52:
            new_page()

    def draw_text(x: int, pos_y: int, text: str, font: str = "F1", size: int = 10, color: str = "0.06 0.09 0.16") -> None:
        cmds.append(f"BT /{font} {size} Tf {color} rg {x} {pos_y} Td ({_pdf_safe(text)}) Tj ET")

    def draw_rect(x: int, pos_y: int, w: int, h: int, fill_rgb: str) -> None:
        cmds.append(f"q {fill_rgb} rg {x} {pos_y} {w} {h} re f Q")

    def add_wrapped(text: str, width: int = 92, font: str = "F1", size: int = 9, step: int = 13, color: str = "0.20 0.25 0.33") -> None:
        nonlocal y
        for raw_line in str(text or "").splitlines() or [""]:
            wrapped = textwrap.wrap(raw_line, width=width) or [""]
            for line in wrapped:
                ensure_space(step + 6)
                draw_text(left, y, line, font=font, size=size, color=color)
                y -= step

    # --- Page 1 header banner ---
    new_page()
    draw_rect(0, page_h - 92, page_w, 92, "0.01 0.09 0.56")
    draw_text(left, page_h - 42, "CloudFuse Incident Report", font="F2", size=20, color="1 1 1")
    draw_text(
        left,
        page_h - 64,
        f"Mode: {report['mode']}   |   Fuse State: {report['fuseState']}   |   Window: {report['windowKey']}   |   Region: {report['region']}",
        font="F1",
        size=10,
        color="0.86 0.90 1",
    )
    draw_text(left, page_h - 80, f"Exported: {report['exportedAt']}   |   Owner: {report['owner']}", font="F1", size=9, color="0.78 0.84 1")
    y = page_h - 122

    # --- KPI summary cards ---
    cards = [
        ("Hourly Spend", f"Rs. {report['hourlySpend']:.2f} / {report['hourlyBudget']:.0f}"),
        ("Risk Score (rules)", f"{report['riskScore']} / 100"),
        ("Without Fuse (est.)", f"Rs. {report['costWithoutFuseEstimate']:.2f}"),
        ("With Fuse (est.)", f"Rs. {report['costWithFuseEstimate']:.2f}"),
    ]
    card_w, gap = 122, 8
    for i, (label, val) in enumerate(cards):
        cx = left + i * (card_w + gap)
        draw_rect(cx, y - 34, card_w, 46, "0.95 0.97 0.99")
        draw_text(cx + 8, y, label, font="F1", size=8, color="0.39 0.45 0.55")
        draw_text(cx + 8, y - 20, val, font="F2", size=12, color="0.06 0.09 0.16")
    y -= 62

    # --- Incident diagnosis ---
    f = report.get("forensic") or {}
    diag_tag = " (SAMPLE DATA)" if f.get("isSample") else ""
    draw_text(left, y, f"Latest Incident Diagnosis{diag_tag}", font="F2", size=13, color="0.01 0.09 0.56")
    y -= 18
    add_wrapped(f"{f.get('attackType', '')}  |  Suspect caller: {f.get('suspectKey', 'masked')}  |  Reason: {report['tripReason']}", width=94, font="F2", size=9, color="0.06 0.09 0.16")
    add_wrapped(f.get("summary", ""), width=96, font="F1", size=9)
    y -= 4
    draw_text(left, y, "Example Fix Snippet:", font="F2", size=9, color="0.20 0.25 0.33")
    y -= 14
    add_wrapped(f.get("fixCode", ""), width=84, font="F3", size=8, step=11, color="0.12 0.16 0.24")
    y -= 10

    # --- Protected routes table ---
    ensure_space(60)
    draw_text(left, y, "Protected Routes", font="F2", size=13, color="0.01 0.09 0.56")
    y -= 18
    draw_rect(left, y - 5, 511, 18, "0.91 0.93 0.97")
    draw_text(left + 6, y, "Route", font="F2", size=8)
    draw_text(left + 175, y, "Upstream", font="F2", size=8)
    draw_text(left + 335, y, "RPM", font="F2", size=8)
    draw_text(left + 385, y, "Cap/hr", font="F2", size=8)
    draw_text(left + 448, y, "Status", font="F2", size=8)
    y -= 18
    for ep in report.get("endpoints") or []:
        ensure_space(18)
        draw_text(left + 6, y, ep["route"][:28], font="F3", size=8)
        draw_text(left + 175, y, ep["upstream"][:28], font="F1", size=8)
        draw_text(left + 335, y, str(ep["rpmLimit"]), font="F1", size=8)
        draw_text(left + 385, y, f"Rs. {ep['budgetLimit']:.0f}", font="F1", size=8)
        draw_text(left + 448, y, ep["status"][:12], font="F2", size=8)
        y -= 15
    y -= 12

    # --- Last 20 requests table ---
    ensure_space(60)
    draw_text(left, y, "Last 20 Requests (Masked Keys Only)", font="F2", size=13, color="0.01 0.09 0.56")
    y -= 18
    draw_rect(left, y - 5, 511, 18, "0.91 0.93 0.97")
    draw_text(left + 6, y, "Time", font="F2", size=8)
    draw_text(left + 62, y, "Route", font="F2", size=8)
    draw_text(left + 215, y, "Key (masked)", font="F2", size=8)
    draw_text(left + 338, y, "Cost", font="F2", size=8)
    draw_text(left + 392, y, "Risk", font="F2", size=8)
    draw_text(left + 432, y, "Status", font="F2", size=8)
    y -= 18
    for r in report.get("recentRequests") or []:
        ensure_space(16)
        draw_text(left + 6, y, r["time"][:8], font="F3", size=8)
        draw_text(left + 62, y, r["route"][:26], font="F3", size=8)
        draw_text(left + 215, y, r["key"][:20], font="F3", size=8)
        draw_text(left + 338, y, f"Rs. {r['cost']:.2f}", font="F1", size=8)
        draw_text(left + 392, y, f"{r['anomaly']}/100", font="F1", size=8)
        draw_text(left + 432, y, r["status"][:14], font="F2", size=7)
        y -= 14

    # --- Disclaimer footer ---
    y -= 14
    add_wrapped(f"Note: {report['disclaimer']}", width=96, font="F1", size=8, step=11, color="0.39 0.45 0.55")

    # --- Assemble PDF binary with exact byte offsets ---
    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3-5: Fonts
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    page_obj_nums = [6 + i * 2 + 1 for i in range(len(pages))]
    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {len(pages)} >> endobj\n".encode("ascii"))
    objects.append(b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n")
    objects.append(b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n")

    for i, page_cmds in enumerate(pages):
        content_num = 6 + i * 2
        page_num = content_num + 1
        stream_bytes = ("\n".join(page_cmds) + "\n").encode("latin-1", errors="replace")
        objects.append(
            f"{content_num} 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"endstream endobj\n"
        )
        objects.append(
            f"{page_num} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_num} 0 R >> endobj\n".encode("ascii")
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


# ==============================================================================
# Simple Excel (.xlsx) Exporter (OpenXML via Stdlib zipfile)
# ==============================================================================

def _col_letter(idx: int) -> str:
    """Convert 1-based column number to Excel column letter (1 -> A, 27 -> AA)."""
    out = []
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        out.append(chr(65 + rem))
    return "".join(reversed(out))


def _xml_text(value: Any) -> str:
    s = "" if value is None else str(value)
    cleaned = "".join(ch for ch in s if ch in ("\t", "\n", "\r") or ord(ch) >= 0x20)
    return xml_escape(cleaned)


def _cell_xml(col: int, row: int, value: Any, style: int = 0) -> str:
    ref = f"{_col_letter(col)}{row}"
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value == value:
        return f'<c r="{ref}" t="n" s="{style}"><v>{value}</v></c>'
    safe_val = security.neutralize_spreadsheet_cell(value)
    return f'<c r="{ref}" t="inlineStr" s="{style}"><is><t xml:space="preserve">{_xml_text(safe_val)}</t></is></c>'


def _build_sheet_xml(headers: list[str], rows: list[list[Any]], widths: list[int]) -> str:
    cols = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
    xml_rows = [
        '<row r="1">' + "".join(_cell_xml(c, 1, h, style=1) for c, h in enumerate(headers, 1)) + "</row>"
    ]
    for r_idx, row_vals in enumerate(rows, 2):
        cells = "".join(_cell_xml(c, r_idx, val, style=0) for c, val in enumerate(row_vals, 1))
        xml_rows.append(f'<row r="{r_idx}">{cells}</row>')
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<cols>{cols}</cols>"
        f"<sheetData>{''.join(xml_rows)}</sheetData>"
        "</worksheet>"
    )


def export_xlsx_bytes(report: dict[str, Any]) -> bytes:
    """Build a 3-sheet Excel workbook (.xlsx): Overview, Routes, Recent Requests."""
    f = report.get("forensic") or {}
    overview_rows = [
        ["Exported At", report["exportedAt"]],
        ["Mode", report["mode"]],
        ["Owner", report["owner"]],
        ["Region", report["region"]],
        ["UTC Window", report["windowKey"]],
        ["Fuse State", report["fuseState"]],
        ["Trip Reason", report["tripReason"]],
        ["Hourly Spend (INR)", report["hourlySpend"]],
        ["Hourly Budget (INR)", report["hourlyBudget"]],
        ["Risk Score (rule-based, /100)", report["riskScore"]],
        ["Blocked This Hour", report["blockedThisHour"]],
        ["Upstream Hits This Hour", report["upstreamHitsThisHour"]],
        ["Without CloudFuse (ESTIMATE, INR)", report["costWithoutFuseEstimate"]],
        ["With CloudFuse (ESTIMATE, INR)", report["costWithFuseEstimate"]],
        ["Estimated Savings (INR)", report["estimatedSavings"]],
        ["Incident Status", f.get("status", "SAMPLE DATA")],
        ["Incident Title", f.get("attackType", "")],
        ["Suspect Caller (masked)", f.get("suspectKey", "")],
        ["Incident Summary", f.get("summary", "")],
        ["Suggested Fix", f.get("fixCode", "")],
        ["Disclaimer", report["disclaimer"]],
    ]
    route_rows = [
        [ep["route"], ep["upstream"], ep["rpmLimit"], ep["budgetLimit"], ep["spent"], ep["status"]]
        for ep in (report.get("endpoints") or [])
    ]
    req_rows = [
        [r["time"], r["route"], r["key"], r["ip"], r["cost"], r["latency"], r["anomaly"], r["status"]]
        for r in (report.get("recentRequests") or [])
    ]

    sheet1 = _build_sheet_xml(["Field", "Value"], overview_rows, [32, 72])
    sheet2 = _build_sheet_xml(
        ["Route", "Upstream", "RPM Limit", "Hourly Cap (INR)", "Window Spend (INR)", "Status"],
        route_rows,
        [26, 30, 12, 18, 18, 14],
    )
    sheet3 = _build_sheet_xml(
        ["Time", "Route", "Masked Key", "IP", "Cost (INR)", "Latency (ms)", "Risk (/100)", "Status"],
        req_rows,
        [12, 26, 22, 16, 12, 14, 12, 18],
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="Overview" sheetId="1" r:id="rId1"/>'
        '<sheet name="Protected Routes" sheetId="2" r:id="rId2"/>'
        '<sheet name="Recent Requests" sheetId="3" r:id="rId3"/>'
        "</sheets></workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>'
        '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '</fonts>'
        '<fills count="3">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF0117BE"/><bgColor indexed="64"/></patternFill></fill>'
        '</fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="2">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
        '</cellXfs>'
        "</styleSheet>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/styles.xml", styles)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2)
        zf.writestr("xl/worksheets/sheet3.xml", sheet3)
    return buf.getvalue()


# ==============================================================================
# HTML Exporter (kept as an optional format)
# ==============================================================================

def export_html_bytes(report: dict[str, Any]) -> bytes:
    """Render a self-contained, printable HTML incident report."""
    esc = html.escape
    forensic = report.get("forensic") or {}
    is_sample = bool(forensic.get("isSample", True))

    req_rows = "".join(
        f"<tr>"
        f"<td>{esc(str(r['time']))}</td>"
        f"<td><code>{esc(str(r['route']))}</code></td>"
        f"<td>{esc(str(r['key']))}</td>"
        f"<td>Rs. {float(r['cost']):.2f}</td>"
        f"<td><strong>{esc(str(r['status']))}</strong></td>"
        f"</tr>"
        for r in report.get("recentRequests") or []
    ) or '<tr><td colspan="5">No requests recorded yet.</td></tr>'

    ep_rows = "".join(
        f"<tr>"
        f"<td><code>{esc(str(ep['route']))}</code></td>"
        f"<td>{esc(str(ep['upstream']))}</td>"
        f"<td>{int(ep['rpmLimit'])} rpm</td>"
        f"<td>Rs. {float(ep['budgetLimit']):.0f}/hr</td>"
        f"<td>{esc(str(ep['status']))}</td>"
        f"</tr>"
        for ep in report.get("endpoints") or []
    ) or '<tr><td colspan="5">No routes configured.</td></tr>'

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CloudFuse Incident Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }}
    .wrap {{ max-width: 860px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 28px; }}
    .head {{ display: flex; justify-content: space-between; align-items: start; gap: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 20px; }}
    .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: #e0e7ff; color: #3730a3; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
    .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }}
    .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }}
    .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; margin-bottom: 20px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; font-size: 12px; color: #475569; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; }}
    .note {{ font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; margin-top: 20px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div>
        <h1 style="margin:0 0 4px;">CloudFuse Incident Report</h1>
        <div style="font-size:13px;color:#475569;">Exported {esc(report['exportedAt'])} · Window <code>{esc(report['windowKey'])}</code> · Region {esc(report['region'])}</div>
      </div>
      <span class="badge">{esc(report['mode'])} · {esc(report['fuseState'])}</span>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Hourly Spend</div><div class="val">Rs. {report['hourlySpend']:.2f} / {report['hourlyBudget']:.0f}</div></div>
      <div class="card"><div class="label">Risk Score (rule-based)</div><div class="val">{report['riskScore']} / 100</div></div>
      <div class="card"><div class="label">Cost Without Fuse (estimate)</div><div class="val">Rs. {report['costWithoutFuseEstimate']:.2f}</div></div>
      <div class="card"><div class="label">Cost With Fuse (estimate)</div><div class="val">Rs. {report['costWithFuseEstimate']:.2f}</div></div>
    </div>
    <h2>Latest Incident Diagnosis {'(SAMPLE DATA)' if is_sample else ''}</h2>
    <p><strong>{esc(str(forensic.get('attackType', 'No incident yet')))}</strong> — {esc(str(forensic.get('summary', 'System running normally.')))}</p>
    <p style="font-size:13px;color:#475569;">Source: {esc(str(forensic.get('model', 'Local rule template')))} · Suspect caller: <code>{esc(str(forensic.get('suspectKey', 'masked')))}</code> · Trip reason: <code>{esc(report['tripReason'])}</code></p>
    <pre>{esc(str(forensic.get('fixCode', '// No fix snippet generated yet.')))}</pre>
    <h2>Protected Routes</h2>
    <table><thead><tr><th>Route</th><th>Upstream</th><th>RPM Limit</th><th>Hourly Cap</th><th>Status</th></tr></thead><tbody>{ep_rows}</tbody></table>
    <h2>Last 20 Requests (Masked Keys Only)</h2>
    <table><thead><tr><th>Time</th><th>Route</th><th>Key</th><th>Cost</th><th>Status</th></tr></thead><tbody>{req_rows}</tbody></table>
    <div class="note"><strong>Honest disclaimer:</strong> {esc(report['disclaimer'])}</div>
  </div>
</body>
</html>"""
    return doc.encode("utf-8")
