
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_from_directory
)

from analyzer.dns_analyzer import analyze_dns
from analyzer.ssl_analyzer import analyze_ssl
from analyzer.header_analyzer import analyze_headers
from analyzer.risk_analyzer import calculate_risk
from analyzer.report_generator import generate_pdf_report

import os

app = Flask(__name__)

REPORT_FOLDER = os.path.join(app.root_path, "reports")
os.makedirs(REPORT_FOLDER, exist_ok=True)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("domain"), str):
        return jsonify({
            "error": "Please enter a valid domain."
        }), 400

    domain = data["domain"].strip()

    # DNS analysis
    dns_result = analyze_dns(domain)

    if dns_result["status"] == "error":
        return jsonify(dns_result), 400

    # SSL analysis
    ssl_result = analyze_ssl(domain)

    # HTTP header analysis
    header_result = analyze_headers(domain)

    # Risk assessment
    risk_result = calculate_risk(
        dns_result,
        ssl_result,
        header_result
    )

    # Generate PDF report
    try:
        report_path = generate_pdf_report(
            domain,
            dns_result,
            ssl_result,
            header_result,
            risk_result
        )

        report_filename = os.path.basename(report_path)

    except Exception:
        app.logger.exception("PDF report generation failed.")
        report_filename = None

    return jsonify({
        "domain": domain,
        "dns": dns_result,
        "ssl": ssl_result,
        "headers": header_result,
        "risk": risk_result,
        "report_filename": report_filename
    })


@app.route("/download/<filename>")
def download_report(filename):

    return send_from_directory(
        REPORT_FOLDER,
        filename,
        as_attachment=True
    )


if __name__ == "__main__":
    app.run(debug=True)
