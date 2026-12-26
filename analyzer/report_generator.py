
import os
import re
from datetime import datetime, timezone, timedelta
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


# --------------------------------------------------
# REPORT CONFIGURATION
# --------------------------------------------------

DARK = colors.HexColor("#111827")
RED = colors.HexColor("#DC2626")
LIGHT_GREY = colors.HexColor("#F3F4F6")
BORDER = colors.HexColor("#D1D5DB")
TEXT = colors.HexColor("#1F2937")
MUTED = colors.HexColor("#6B7280")
WHITE = colors.white

IST = timezone(timedelta(hours=5, minutes=30))

# Absolute project-level reports directory
PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

REPORT_FOLDER = os.path.join(PROJECT_ROOT, "reports")


# --------------------------------------------------
# MAIN PDF GENERATOR
# --------------------------------------------------

def generate_pdf_report(domain, dns, ssl, headers, risk):

    os.makedirs(REPORT_FOLDER, exist_ok=True)

    safe_domain = re.sub(
        r"[^a-zA-Z0-9.-]",
        "_",
        domain
    )

    timestamp = datetime.now(IST).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = f"TraceZero_{safe_domain}_{timestamp}.pdf"
    filepath = os.path.join(REPORT_FOLDER, filename)

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=25 * mm,
        bottomMargin=22 * mm,
        title=f"TraceZero Security Report - {domain}",
        author="TraceZero"
    )

    # --------------------------------------------------
    # STYLES
    # --------------------------------------------------

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=27,
        leading=32,
        alignment=TA_CENTER,
        textColor=RED,
        spaceAfter=5
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontSize=10,
        alignment=TA_CENTER,
        textColor=MUTED,
        spaceAfter=20
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=RED,
        spaceBefore=17,
        spaceAfter=9,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        "Body",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=14,
        textColor=TEXT,
        spaceAfter=5
    )

    small_style = ParagraphStyle(
        "Small",
        parent=body_style,
        fontSize=8,
        leading=12,
        textColor=MUTED
    )

    record_style = ParagraphStyle(
        "DNSRecord",
        parent=body_style,
        fontName="Courier",
        fontSize=7,
        leading=10,
        leftIndent=2,
        rightIndent=2,
        wordWrap="CJK",
        splitLongWords=1,
        spaceAfter=2
    )

    table_header_style = ParagraphStyle(
        "TableHeader",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=8,
        textColor=WHITE,
        leading=11
    )

    table_body_style = ParagraphStyle(
        "TableBody",
        parent=body_style,
        fontSize=8,
        leading=11,
        wordWrap="CJK",
        splitLongWords=1
    )

    txt_header_style = ParagraphStyle(
        "TXTHeader",
        parent=table_header_style,
        fontSize=7.5,
        leading=10
    )

    txt_body_style = ParagraphStyle(
        "TXTBody",
        parent=table_body_style,
        fontSize=7.5,
        leading=10,
        wordWrap="CJK",
        splitLongWords=1
    )

    txt_value_style = ParagraphStyle(
        "TXTValue",
        parent=body_style,
        fontName="Courier",
        fontSize=6.5,
        leading=9,
        wordWrap="CJK",
        splitLongWords=1,
        leftIndent=1,
        rightIndent=1
    )

    story = []

    # --------------------------------------------------
    # HELPER FUNCTIONS
    # --------------------------------------------------

    def safe_text(value):
        return escape(str(value))

    def add_text(value, style=body_style):
        story.append(
            Paragraph(safe_text(value), style)
        )

    def add_section(title):
        story.append(
            Paragraph(
                safe_text(title),
                heading_style
            )
        )

    def make_table(data, widths, header=True):

        table = Table(
            data,
            colWidths=widths,
            repeatRows=1 if header else 0,
            hAlign="LEFT"
        )

        commands = [
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]

        if header:
            commands.extend([
                ("BACKGROUND", (0, 0), (-1, 0), DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ])

            if len(data) > 1:
                commands.append(
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                     [WHITE, LIGHT_GREY])
                )

        table.setStyle(TableStyle(commands))

        return table

    # --------------------------------------------------
    # HEADER AND FOOTER
    # --------------------------------------------------

    def header_footer(canvas, doc):

        canvas.saveState()

        page_width, page_height = A4

        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(DARK)

        canvas.drawString(
            18 * mm,
            page_height - 13 * mm,
            "TRACEZERO"
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)

        canvas.drawRightString(
            page_width - 18 * mm,
            page_height - 13 * mm,
            "DIGITAL SECURITY REPORT"
        )

        canvas.setStrokeColor(BORDER)

        canvas.line(
            18 * mm,
            page_height - 16 * mm,
            page_width - 18 * mm,
            page_height - 16 * mm
        )

        canvas.line(
            18 * mm,
            15 * mm,
            page_width - 18 * mm,
            15 * mm
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)

        canvas.drawString(
            18 * mm,
            10 * mm,
            "Generated by TraceZero"
        )

        canvas.drawRightString(
            page_width - 18 * mm,
            10 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # --------------------------------------------------
    # REPORT TITLE AND METADATA
    # --------------------------------------------------

    story.append(Spacer(1, 8 * mm))

    story.append(
        Paragraph("TraceZero.", title_style)
    )

    story.append(
        Paragraph(
            "Digital Footprint &amp; Security Analysis Report",
            subtitle_style
        )
    )

    generated_time = datetime.now(IST).strftime(
        "%d %B %Y, %I:%M:%S %p IST"
    )

    metadata = [
        [
            Paragraph("<b>Domain</b>", table_body_style),
            Paragraph(safe_text(domain), table_body_style)
        ],
        [
            Paragraph("<b>Generated</b>", table_body_style),
            Paragraph(safe_text(generated_time), table_body_style)
        ],
        [
            Paragraph("<b>Report Type</b>", table_body_style),
            Paragraph(
                "Automated Domain Security Assessment",
                table_body_style
            )
        ]
    ]

    info_table = Table(
        metadata,
        colWidths=[38 * mm, 130 * mm]
    )

    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_GREY),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))

    story.append(info_table)

    # --------------------------------------------------
    # OVERALL RISK ASSESSMENT
    # --------------------------------------------------

    add_section("1. Overall Risk Assessment")

    score = risk.get("score", 0)
    level = risk.get("risk_level", "Unknown")

    risk_data = [
        [
            Paragraph("RISK SCORE", table_header_style),
            Paragraph("RISK LEVEL", table_header_style)
        ],
        [
            Paragraph(
                f"<b>{safe_text(score)}/100</b>",
                table_body_style
            ),
            Paragraph(
                f"<b>{safe_text(level)}</b>",
                table_body_style
            )
        ]
    ]

    story.append(
        make_table(
            risk_data,
            [75 * mm, 75 * mm]
        )
    )

    story.append(Spacer(1, 5))

    add_text(
        "Scoring methodology: TraceZero calculates a heuristic "
        "risk score using the checks implemented in its risk "
        "assessment engine, including SSL certificate status "
        "and HTTP security-header observations. The score is "
        "an indicative result, not a formal security rating "
        "or a complete vulnerability assessment."
    )

    # --------------------------------------------------
    # SECURITY FINDINGS
    # --------------------------------------------------

    add_section("2. Security Findings")

    findings = risk.get("findings", [])

    if findings:
        for index, finding in enumerate(findings, 1):
            add_text(f"{index}. {finding}")
    else:
        add_text("No findings were reported.")

    # --------------------------------------------------
    # RECOMMENDATIONS
    # --------------------------------------------------

    add_section("3. Recommendations")

    recommendations = risk.get("recommendations", [])

    if recommendations:
        for index, recommendation in enumerate(
            recommendations, 1
        ):
            add_text(f"{index}. {recommendation}")
    else:
        add_text("No recommendations available.")

    # --------------------------------------------------
    # DNS ANALYSIS
    # --------------------------------------------------

    add_section("4. DNS Analysis")

    if dns.get("status") == "success":

        dns_records = dns.get("dns_records", {})

        for record_type, info in dns_records.items():

            record_heading = Paragraph(
                f"<b>{safe_text(record_type)} Records</b> "
                f"<font color='#6B7280'>"
                f"({safe_text(info.get('status', 'unknown'))})"
                f"</font>",
                body_style
            )

            story.append(record_heading)

            records = info.get("records", [])

            if (
                record_type.upper() == "TXT"
                and info.get("classified_records")
            ):

                classified_records = info.get(
                    "classified_records", []
                )

                record_rows = [
                    [
                        Paragraph("Type", txt_header_style),
                        Paragraph("Category", txt_header_style),
                        Paragraph("Purpose", txt_header_style),
                        Paragraph("Original Value", txt_header_style)
                    ]
                ]

                for item in classified_records:

                    record_rows.append([
                        Paragraph(
                            safe_text(item.get("type", "Unknown")),
                            txt_body_style
                        ),
                        Paragraph(
                            safe_text(item.get("category", "Unknown")),
                            txt_body_style
                        ),
                        Paragraph(
                            safe_text(
                                item.get(
                                    "description",
                                    "No description available"
                                )
                            ),
                            txt_body_style
                        ),
                        Paragraph(
                            safe_text(item.get("record", "")),
                            txt_value_style
                        )
                    ])

                record_table = Table(
                    record_rows,
                    colWidths=[
                        30 * mm,
                        28 * mm,
                        48 * mm,
                        68 * mm
                    ],
                    repeatRows=1,
                    hAlign="LEFT",
                    splitByRow=1
                )

                record_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), DARK),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                     [WHITE, LIGHT_GREY]),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]))

                story.append(record_table)
                story.append(Spacer(1, 9))

            elif records:

                record_rows = [
                    [
                        Paragraph(
                            safe_text(record),
                            record_style
                        )
                    ]
                    for record in records
                ]

                record_table = Table(
                    record_rows,
                    colWidths=[150 * mm],
                    hAlign="LEFT"
                )

                record_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREY),
                    ("GRID", (0, 0), (-1, -1), 0.3, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]))

                story.append(record_table)
                story.append(Spacer(1, 9))

            else:
                add_text(
                    "No records available.",
                    small_style
                )

    else:
        add_text(
            dns.get(
                "message",
                "DNS analysis unavailable."
            )
        )

    # --------------------------------------------------
    # SSL CERTIFICATE ANALYSIS
    # --------------------------------------------------

    add_section("5. SSL Certificate Analysis")

    ssl_rows = [
        [
            Paragraph("Property", table_header_style),
            Paragraph("Result", table_header_style)
        ],
        [
            Paragraph("Status", table_body_style),
            Paragraph(
                safe_text(ssl.get("status", "Unknown")),
                table_body_style
            )
        ]
    ]

    if ssl.get("status") == "valid":

        ssl_rows.extend([
            [
                Paragraph("Issuer", table_body_style),
                Paragraph(
                    safe_text(
                        ssl.get("issuer", {}).get(
                            "commonName", "Unknown"
                        )
                    ),
                    table_body_style
                )
            ],
            [
                Paragraph("Subject", table_body_style),
                Paragraph(
                    safe_text(
                        ssl.get("subject", {}).get(
                            "commonName", "Unknown"
                        )
                    ),
                    table_body_style
                )
            ],
            [
                Paragraph("Expiry Date", table_body_style),
                Paragraph(
                    safe_text(
                        ssl.get("expires_on", "Unknown")
                    ),
                    table_body_style
                )
            ],
            [
                Paragraph("Days Remaining", table_body_style),
                Paragraph(
                    safe_text(
                        ssl.get("days_remaining", "Unknown")
                    ),
                    table_body_style
                )
            ]
        ])

    else:
        ssl_rows.append([
            Paragraph("Details", table_body_style),
            Paragraph(
                safe_text(
                    ssl.get(
                        "message",
                        "SSL details unavailable."
                    )
                ),
                table_body_style
            )
        ])

    story.append(
        make_table(
            ssl_rows,
            [45 * mm, 105 * mm]
        )
    )

    # --------------------------------------------------
    # HTTP SECURITY HEADERS
    # --------------------------------------------------

    add_section("6. HTTP Security Headers")

    if headers.get("status") == "success":

        add_text(
            f"HTTP Status Code: {headers.get('http_status')}"
        )

        add_text(
            f"Headers Found: {headers.get('headers_found')}"
        )

        add_text(
            f"Headers Missing: {headers.get('headers_missing')}"
        )

        header_descriptions = {
            "Content-Security-Policy":
                "Helps control which resources a browser can load.",

            "Strict-Transport-Security":
                "Tells browsers to use HTTPS for future connections.",

            "X-Content-Type-Options":
                "Helps prevent MIME-type sniffing.",

            "X-Frame-Options":
                "Helps protect against clickjacking.",

            "Referrer-Policy":
                "Controls how much referrer information is shared.",

            "Permissions-Policy":
                "Controls access to browser features."
        }

        header_rows = [
            [
                Paragraph("Security Header", table_header_style),
                Paragraph("Status", table_header_style),
                Paragraph("Value", table_header_style),
                Paragraph("Purpose", table_header_style)
            ]
        ]

        for name, info in headers.get(
            "security_headers", {}
        ).items():

            header_rows.append([
                Paragraph(
                    safe_text(name),
                    table_body_style
                ),
                Paragraph(
                    "Present" if info.get("present") else "Missing",
                    table_body_style
                ),
                Paragraph(
                    safe_text(
                        info.get("value", "Not configured")
                    ),
                    table_body_style
                ),
                Paragraph(
                    safe_text(
                        header_descriptions.get(
                            name,
                            "No description available."
                        )
                    ),
                    table_body_style
                )
            ])

        story.append(
            make_table(
                header_rows,
                [42 * mm, 22 * mm, 43 * mm, 43 * mm]
            )
        )

    else:
        add_text(
            headers.get(
                "message",
                "HTTP header analysis unavailable."
            )
        )

    # --------------------------------------------------
    # DISCLAIMER
    # --------------------------------------------------

    add_section("7. Disclaimer")

    add_text(
        "This report contains automated observations based on "
        "publicly accessible DNS records, SSL certificate details "
        "and HTTP response headers. The risk score is a basic "
        "heuristic and does not represent a complete penetration "
        "test, vulnerability assessment or guarantee of security. "
        "Results may vary over time."
    )

    story.append(Spacer(1, 10))

    add_text(
        "End of Report | TraceZero",
        small_style
    )

    # --------------------------------------------------
    # BUILD PDF
    # --------------------------------------------------

    document.build(
        story,
        onFirstPage=header_footer,
        onLaterPages=header_footer
    )

    return filepath
