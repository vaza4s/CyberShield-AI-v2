"""Complaint-evidence PDF generation for SafeLink AI.

Design: navy header band, risk summary card, numbered sections and a
complaint draft box. Awareness guidance is bilingual — every point in
English and in pure Tamil (தமிழ்).

Technology: fpdf2 for layout + uharfbuzz text shaping so Tamil script
renders correctly, with bundled Noto Sans Tamil / Liberation Sans
fonts (assets/fonts/). If fpdf2 is not installed yet, a plain
standard-library PDF is produced instead so the download never breaks;
run `pip install -r requirements.txt` for the designed version.
"""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
FONT_DIR = Path(__file__).resolve().parent / "assets" / "fonts"

# Each awareness point: (English, pure Tamil)
AWARENESS_POINTS = [
    ("Do not open the link / file again, and do not enter any password, "
     "OTP, PIN or payment details.",
     "அந்த இணைப்பை அல்லது கோப்பை மீண்டும் திறக்காதீர்கள். "
     "கடவுச்சொல், ஒருமுறை கடவுக்குறியீடு (OTP), PIN அல்லது கட்டண "
     "விவரங்களை வழங்காதீர்கள்."),
    ("If you already shared an OTP or money was debited, call your bank "
     "immediately and report on the national helpline 1930.",
     "ஏற்கனவே ஒருமுறை கடவுக்குறியீட்டை வழங்கியிருந்தால் அல்லது பணம் "
     "பறிக்கப்பட்டிருந்தால், உடனடியாக உங்கள் வங்கியை அழைக்கவும்; "
     "தேசிய உதவி எண் 1930-இலும் புகாரளிக்கவும்."),
    ("File a complaint at cybercrime.gov.in and attach this PDF as "
     "evidence.",
     "cybercrime.gov.in இணையதளத்தில் புகார் அளித்து, இந்த PDF "
     "கோப்பைச் சான்றாக இணைக்கவும்."),
    ("Warn family and friends if the same link or file is circulating.",
     "அதே இணைப்பு அல்லது கோப்பு பரவிக் கொண்டிருந்தால், குடும்பத்தினர் "
     "மற்றும் நண்பர்களை எச்சரிக்கவும்."),
]


def _clean(value, cap=600):
    return str(value if value is not None else "").strip()[:cap]


def _detail_lines(result):
    lines = []
    advanced = result.get("advanced_analysis") or {}
    interesting = [
        ("Hostname", result.get("hostname")),
        ("Final destination", advanced.get("final_url")),
        ("Final domain", advanced.get("final_domain")),
        ("Domain age (days)", advanced.get("domain_age_days")),
        ("Impersonated brand",
         advanced.get("impersonated_brand")
         or advanced.get("final_impersonated_brand")),
        ("File name", result.get("file_name")),
        ("File size (bytes)", result.get("file_size_bytes")),
        ("Detected type", result.get("detected_content_type")),
        ("SHA-256", result.get("sha256")),
        ("Decision source", result.get("decision_source")),
    ]
    for label, value in interesting:
        if value not in (None, "", []):
            lines.append(f"{label}: {_clean(value, 300)}")
    for link in (advanced.get("suspicious_embedded_links") or [])[:5]:
        if isinstance(link, dict) and link.get("url"):
            lines.append("Suspicious embedded link: " + _clean(link["url"], 300))
    for item in (advanced.get("dangerous_permissions") or [])[:8]:
        if isinstance(item, dict):
            lines.append("Dangerous permission: "
                         + _clean(item.get("permission"), 120)
                         + " (" + _clean(item.get("risk"), 120) + ")")
    return lines


def _report_data(scan_type, result):
    result = result if isinstance(result, dict) else {}
    canonical = json.dumps(result, sort_keys=True, default=str)
    return {
        "scan_type": _clean(scan_type or "scan", 40),
        "target": _clean(result.get("url") or result.get("scanned_url")
                         or result.get("file_name")
                         or result.get("scanned_target")
                         or result.get("target")
                         or "Unknown target", 400),
        "prediction": _clean(
            result.get("prediction")
            or {"HIGH": "malicious", "MEDIUM": "suspicious",
                "LOW": "safe"}.get(str(result.get("risk_level") or "").upper())
            or "unknown", 60),
        "risk_level": _clean(result.get("risk_level") or "UNKNOWN", 30),
        "score": result.get("final_risk_score", result.get("risk_score")),
        "reasons": [_clean(r, 400) for r in list(result.get("reasons") or [])[:15]],
        "details": _detail_lines(result)[:20],
        "generated": datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST"),
        "integrity": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    }


def build_evidence_lines(scan_type, result):
    """Plain-text view of the report (also used by tests)."""
    data = _report_data(scan_type, result)
    lines = [
        ("title", "SafeLink AI - Complaint Evidence Report"),
        ("meta", f"Generated: {data['generated']}"),
        ("meta", f"Scan type: {data['scan_type']}"),
        ("meta", f"Report integrity SHA-256: {data['integrity']}"),
        ("heading", "1. Scan result"),
        ("body", f"Target: {data['target']}"),
        ("body", f"Verdict: {data['prediction']}"),
        ("body", f"Risk level: {data['risk_level']}"),
    ]
    if data["score"] is not None:
        lines.append(("body", f"Risk score: {_clean(data['score'], 20)} / 100"))
    lines.append(("heading", "2. Why it was flagged"))
    lines.extend(("bullet", r) for r in data["reasons"])
    if data["details"]:
        lines.append(("heading", "3. Technical details"))
        lines.extend(("bullet", d) for d in data["details"])
    lines.append(("heading", "4. Awareness guidance / விழிப்புணர்வு வழிகாட்டி"))
    for english, tamil in AWARENESS_POINTS:
        lines.append(("bullet", english))
        lines.append(("bullet", tamil))
    lines.append(("heading", "5. Complaint draft (fill and submit)"))
    lines.append(("body", "Report at: cybercrime.gov.in | "
                          "National helpline: 1930"))
    return lines


# ---------------------------------------------------------------
# Designed PDF (fpdf2 + HarfBuzz shaping for Tamil)
# ---------------------------------------------------------------

_NAVY = (10, 25, 47)
_BLUE = (37, 99, 235)
_LIGHT = (238, 244, 255)
_GREY = (90, 100, 115)
_RISK_COLORS = {
    "HIGH": (220, 38, 38),
    "MEDIUM": (234, 88, 12),
    "LOW": (22, 163, 74),
}


def _build_designed_pdf(data):
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    class Report(FPDF):
        def footer(self):
            self.set_y(-14)
            self.set_font("tamil", "", 8)
            self.set_text_color(*_GREY)
            self.cell(0, 6,
                      f"SafeLink AI evidence report  |  "
                      f"Page {self.page_no()} of {{nb}}",
                      align="C")

    pdf = Report(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_font("tamil", "", str(FONT_DIR / "NotoSansTamil-Regular.ttf"))
    pdf.add_font("tamil", "B", str(FONT_DIR / "NotoSansTamil-Bold.ttf"))
    pdf.add_font("sans", "", str(FONT_DIR / "LiberationSans-Regular.ttf"))
    pdf.add_font("sans", "B", str(FONT_DIR / "LiberationSans-Bold.ttf"))
    pdf.set_fallback_fonts(["sans"])
    pdf.set_text_shaping(True)
    pdf.add_page()
    left, width = 15, 180

    # Header band
    pdf.set_fill_color(*_NAVY)
    pdf.rect(0, 0, 210, 36, style="F")
    pdf.set_fill_color(*_BLUE)
    pdf.rect(0, 36, 210, 1.6, style="F")
    pdf.set_xy(left, 8)
    pdf.set_font("tamil", "B", 19)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(width, 9, "SafeLink AI", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(left)
    pdf.set_font("tamil", "", 11.5)
    pdf.set_text_color(191, 219, 254)
    pdf.cell(width, 7, "Complaint Evidence Report  |  புகார் சான்று அறிக்கை",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(left)
    pdf.set_font("tamil", "", 8.5)
    pdf.set_text_color(148, 180, 220)
    pdf.cell(width, 6, f"Generated: {data['generated']}   |   "
                       f"Scan type: {data['scan_type']}",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_y(44)

    def heading(text):
        if pdf.get_y() > 255:
            pdf.add_page()
        pdf.ln(3)
        pdf.set_font("tamil", "B", 13)
        pdf.set_text_color(*_NAVY)
        pdf.set_x(left)
        pdf.cell(width, 7, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_draw_color(*_BLUE)
        pdf.set_line_width(0.5)
        pdf.line(left, pdf.get_y() + 0.5, left + width, pdf.get_y() + 0.5)
        pdf.ln(3.5)

    def body(text, size=10.5, color=(25, 30, 40), bold=False, indent=0):
        pdf.set_font("tamil", "B" if bold else "", size)
        pdf.set_text_color(*color)
        pdf.set_x(left + indent)
        pdf.multi_cell(width - indent, 5.6, text, align="L",
                       new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def bullet(text, color=(25, 30, 40)):
        pdf.set_font("tamil", "", 10.5)
        pdf.set_text_color(*_BLUE)
        pdf.set_xy(left, pdf.get_y())
        pdf.cell(5, 5.6, "•")
        body(text, color=color, indent=5)

    # Risk summary card
    risk_color = _RISK_COLORS.get(data["risk_level"].upper(), _GREY)
    card_y = pdf.get_y()
    pdf.set_fill_color(*_LIGHT)
    pdf.rect(left, card_y, width, 30, style="F", round_corners=True, corner_radius=3)
    pdf.set_fill_color(*risk_color)
    pdf.rect(left, card_y, 3, 30, style="F", round_corners=True, corner_radius=1.5)
    pdf.set_xy(left + 8, card_y + 4)
    pdf.set_font("tamil", "B", 16)
    pdf.set_text_color(*risk_color)
    verdict = data["prediction"].upper()
    if data["score"] is not None:
        verdict += f"   {_clean(data['score'], 10)} / 100"
    pdf.cell(width - 16, 8, verdict, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(left + 8)
    pdf.set_font("tamil", "B", 10.5)
    pdf.set_text_color(*_NAVY)
    pdf.cell(width - 16, 6, f"Risk level: {data['risk_level']}",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(left + 8)
    pdf.set_font("tamil", "", 9.5)
    pdf.set_text_color(*_GREY)
    pdf.multi_cell(width - 16, 5.2, f"Target: {data['target']}",
                   new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_y(max(pdf.get_y(), card_y + 30) + 2)
    body(f"Report integrity SHA-256: {data['integrity']}",
         size=8, color=_GREY)

    heading("1. Why it was flagged")
    if data["reasons"]:
        for reason in data["reasons"]:
            bullet(reason)
    else:
        body("No specific reasons were recorded.")

    if data["details"]:
        heading("2. Technical details")
        for detail in data["details"]:
            bullet(detail)

    heading("3. Awareness guidance  |  விழிப்புணர்வு வழிகாட்டி")
    for english, tamil in AWARENESS_POINTS:
        bullet(english)
        body(tamil, color=(55, 65, 85), indent=5)
        pdf.ln(1.2)

    heading("4. Complaint draft (fill and submit)")
    draft = (
        f"I received / found the following suspicious {data['scan_type']}: "
        f"{data['target']}\n\n"
        f"SafeLink AI analysed it as '{data['prediction']}' with "
        f"{data['risk_level']} risk"
        + (f" (score {_clean(data['score'], 10)}/100)."
           if data["score"] is not None else ".")
    )
    if data["reasons"]:
        draft += ("\n\nKey findings: "
                  + "; ".join(data["reasons"][:5]) + ".")
    draft += ("\n\nI request that this be investigated and the source "
              "be blocked.")
    pdf.set_font("tamil", "", 10.5)
    draft_height = pdf.multi_cell(width - 8, 5.6, draft, align="L",
                                  dry_run=True, output="HEIGHT")
    if pdf.get_y() + draft_height + 8 > 272:
        pdf.add_page()
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(203, 213, 225)
    start_y = pdf.get_y()
    pdf.rect(left, start_y, width, draft_height + 6,
             style="DF", round_corners=True, corner_radius=3)
    pdf.set_xy(left + 4, start_y + 3)
    pdf.set_text_color(25, 30, 40)
    pdf.multi_cell(width - 8, 5.6, draft, align="L",
                   new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_y(start_y + draft_height + 9)
    for field in ("Name:", "Phone:", "Email:", "Date/time received:",
                  "Received via (WhatsApp / SMS / email / other):",
                  "Money lost, if any (amount + transaction ID):",
                  "Bank / UPI app involved, if any:"):
        body(field + "  ________________________________________")

    pdf.ln(4)
    pdf.set_fill_color(*_NAVY)
    band_y = pdf.get_y()
    if band_y > 262:
        pdf.add_page()
        band_y = pdf.get_y()
    pdf.rect(left, band_y, width, 14, style="F", round_corners=True, corner_radius=3)
    pdf.set_xy(left, band_y + 3.2)
    pdf.set_font("tamil", "B", 11.5)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(width, 7.5,
             "Report at cybercrime.gov.in   |   National helpline: 1930",
             align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_y(band_y + 17)
    body("Generated by SafeLink AI. Static analysis only; the target "
         "was not executed. Verify independently before acting.",
         size=8.5, color=_GREY)

    return bytes(pdf.output())


# ---------------------------------------------------------------
# Plain fallback (no fpdf2 installed yet)
# ---------------------------------------------------------------

def _build_plain_pdf(data):
    import textwrap

    def esc(text):
        text = text.encode("latin-1", errors="replace").decode("latin-1")
        return text.replace("\\", "\\\\").replace("(", "\\(") \
                   .replace(")", "\\)")

    raw = ["SafeLink AI - Complaint Evidence Report",
           f"Generated: {data['generated']}",
           f"Target: {data['target']}",
           f"Verdict: {data['prediction']}  Risk: {data['risk_level']}",
           "", "Why it was flagged:"]
    raw += ["- " + r for r in data["reasons"]]
    raw += ["", "Awareness guidance:"]
    raw += ["- " + english for english, _ in AWARENESS_POINTS]
    raw += ["", "Report at cybercrime.gov.in | National helpline: 1930",
            "Note: install fpdf2 (pip install -r requirements.txt) for "
            "the designed bilingual PDF."]
    lines = []
    for line in raw:
        lines.extend(textwrap.wrap(line, 92) or [""])

    pages = [lines[i:i + 46] for i in range(0, len(lines), 46)] or [[""]]
    objects = []

    def add(body):
        objects.append(body if isinstance(body, bytes)
                       else body.encode("latin-1"))
        return len(objects)

    font_id = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    content_ids = []
    for page in pages:
        commands = ["BT /F1 10.5 Tf 48 794 Td 14.5 TL"]
        for line in page:
            commands.append(f"({esc(line)}) Tj T*")
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1")
        content_ids.append(add(
            b"<< /Length " + str(len(stream)).encode()
            + b" >>\nstream\n" + stream + b"\nendstream"))
    pages_id = len(objects) + len(pages) + 1
    page_ids = [add(f"<< /Type /Page /Parent {pages_id} 0 R "
                    f"/MediaBox [0 0 595 842] /Contents {cid} 0 R "
                    f"/Resources << /Font << /F1 {font_id} 0 R >> >> >>")
                for cid in content_ids]
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    assert add(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>") \
        == pages_id
    catalog_id = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} "
            f"/Root {catalog_id} 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
            ).encode()
    return bytes(out)


def build_evidence_pdf(scan_type, result):
    data = _report_data(scan_type, result)
    try:
        return _build_designed_pdf(data)
    except Exception as error:  # missing fpdf2/fonts: never break download
        print("Designed evidence PDF unavailable, using plain PDF:", error)
        return _build_plain_pdf(data)
