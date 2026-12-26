
def calculate_risk(dns_result, ssl_result, header_result):
    """
    Calculate a basic website security risk score.
    Higher score means higher potential risk.
    """

    score = 0
    findings = []
    recommendations = []

    # 1. Check SSL certificate
    if ssl_result.get("status") == "invalid":
        score += 35
        findings.append("SSL certificate is invalid.")
        recommendations.append(
            "Fix the SSL certificate configuration."
        )

    elif ssl_result.get("status") == "error":
        findings.append(
            "SSL status could not be verified."
        )

    elif ssl_result.get("status") == "valid":
        days = ssl_result.get("days_remaining", 0)

        if days < 0:
            score += 35
            findings.append("SSL certificate has expired.")
            recommendations.append(
                "Renew the SSL certificate."
            )

        elif days < 15:
            score += 20
            findings.append(
                "SSL certificate is expiring soon."
            )
            recommendations.append(
                "Renew the SSL certificate before expiry."
            )

    # 2. Check security headers
    if header_result.get("status") == "success":

        security_headers = header_result.get(
            "security_headers", {}
        )

        missing_headers = [
            name
            for name, info in security_headers.items()
            if not info.get("present", False)
        ]

        # Missing headers contribute a limited amount.
        header_score = min(len(missing_headers) * 5, 25)
        score += header_score

        if missing_headers:
            findings.append(
                f"{len(missing_headers)} security headers are missing."
            )
            recommendations.append(
                "Review and configure appropriate HTTP security headers."
            )

    else:
        findings.append(
            "HTTP security headers could not be analyzed."
        )

    # 3. Check DNS analysis
    if dns_result.get("status") != "success":
        findings.append(
            "DNS analysis could not be completed."
        )

    # Keep score within 0–100
    score = min(score, 100)

    # 4. Classify risk
    if score <= 20:
        risk_level = "Low"
    elif score <= 40:
        risk_level = "Medium"
    elif score <= 70:
        risk_level = "High"
    else:
        risk_level = "Critical"

    if not findings:
        findings.append(
            "No issues were identified by the available checks."
        )

    if not recommendations:
        recommendations.append(
            "Continue monitoring the domain's security configuration."
        )

    return {
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations
    }
