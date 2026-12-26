"""Formula-safe CSV and pure-Python valid PDF 1.4 compliance/audit report exporter."""

import csv
import hashlib
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


def _csv_safe(value: Any) -> str:
    """Neutralizes spreadsheet formula injection (OWASP CSV Injection mitigation)."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def export_audit_csv(rows: List[Dict[str, Any]], columns: List[str]) -> Tuple[bytes, str]:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_safe(row.get(col, "")) for col in columns])
    payload = buf.getvalue().encode("utf-8")
    return payload, hashlib.sha256(payload).hexdigest()


def _pdf_escape(text: str) -> str:
    ascii_safe = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in text)
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_audit_pdf(*, title: str, subtitle: str, lines: List[str]) -> Tuple[bytes, str]:
    """Generates a standards-compliant single/multi-page PDF 1.4 document with zero native deps."""
    wrapped: List[str] = []
    for raw in lines[:400]:
        txt = str(raw or "")
        while len(txt) > 96:
            wrapped.append(txt[:96])
            txt = txt[96:]
        wrapped.append(txt)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    page_lines: List[str] = [title[:80], subtitle[:96], f"Generated: {timestamp}", ""]
    page_lines.extend(wrapped)
    per_page = 48
    pages = [page_lines[i : i + per_page] for i in range(0, max(1, len(page_lines)), per_page)]

    objects: List[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font (Helvetica), then pairs of (Page, Content)
    num_pages = len(pages)
    kids_refs = " ".join(f"{4 + i * 2} 0 R" for i in range(num_pages))
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [ {kids_refs} ] /Count {num_pages} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for i, chunk in enumerate(pages):
        page_obj_id = 4 + i * 2
        content_obj_id = page_obj_id + 1
        stream_parts = ["BT", "/F1 11 Tf", "40 760 Td", "14 TL"]
        for row_idx, ln in enumerate(chunk):
            if i == 0 and row_idx == 0:
                stream_parts.append("/F1 14 Tf")
            elif i == 0 and row_idx == 1 or i == 0 and row_idx == 3:
                stream_parts.append("/F1 9 Tf")
            stream_parts.append(f"({_pdf_escape(ln)}) Tj T*")
        stream_parts.append("ET")
        stream_bytes = "\n".join(stream_parts).encode("ascii")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>".encode(
                "ascii"
            )
        )
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for obj_id, body in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{obj_id} 0 obj\n".encode("ascii"))
        buf.write(body)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    payload = buf.getvalue()
    return payload, hashlib.sha256(payload).hexdigest()
