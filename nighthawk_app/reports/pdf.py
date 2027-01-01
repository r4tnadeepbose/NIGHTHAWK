"""Small dependency-free PDF report writer."""


def write_pdf_report(path, data):
    """Write a simple, standalone PDF summary for a scan."""
    records = data.get("results", [])
    open_ports = [row for row in records if row.get("state") == "open"]
    lines = [
        f"NIGHTHAWK {data.get('nighthawk_version', '')} - Scan Report",
        f"Target: {data.get('target', 'Unknown')}",
        f"Ports: {data.get('ports', 'Unknown')}",
        f"Open ports: {len(open_ports)}",
        f"Duration: {data.get('duration', 'Unknown')}",
        "",
        "Open ports:",
    ]
    lines.extend(
        f"{row.get('port')}  {row.get('protocol')}  {row.get('service', '')}"
        for row in open_ports[:80]
    )
    text = "\n".join(lines).replace("\r", " ")

    escaped = text.encode("ascii", "replace").decode("ascii")
    escaped = escaped.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = "BT\n/F1 10 Tf\n14 TL\n72 760 Td\n"
    content += "".join(f"({line}) Tj\nT*\n" for line in escaped.split("\n"))
    content += "ET\n"
    content_bytes = content.encode("ascii")

    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        "/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        f"<< /Length {len(content_bytes)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n{obj}\nendobj\n".encode("ascii"))
    xref = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref}\n%%EOF\n".encode("ascii")
    )
    path.write_bytes(output)
