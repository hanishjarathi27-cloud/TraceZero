
const form = document.getElementById("analyzeForm");
const result = document.getElementById("result");

form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const domain = document.getElementById("domain").value.trim();

    result.replaceChildren();

    const loading = document.createElement("p");
    loading.textContent = "Analyzing domain... Please wait.";
    result.appendChild(loading);

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ domain })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.message || data.error || "Analysis failed."
            );
        }

        result.replaceChildren();

        // Helper function to create elements safely
        function createElement(tag, className, content) {
            const element = document.createElement(tag);

            if (className) {
                element.className = className;
            }

            if (content !== undefined) {
                element.textContent = content;
            }

            return element;
        }

        // DOMAIN HEADING
        result.appendChild(
            createElement(
                "h2",
                "",
                `Security Report: ${data.domain}`
            )
        );

        // OVERALL RISK ASSESSMENT
        const risk = data.risk;

        const riskCard = createElement("div", "dns-card");

        riskCard.appendChild(
            createElement(
                "h3",
                "",
                "Overall Risk Assessment"
            )
        );

        // Risk score
        const score = createElement(
            "div",
            "risk-score",
            `${risk.score}/100`
        );

        riskCard.appendChild(score);

        // Progress bar
        const progress = createElement(
            "div",
            "risk-progress"
        );

        const fill = createElement(
            "div",
            "risk-progress-fill"
        );

        const safeScore = Math.min(
            100,
            Math.max(0, Number(risk.score) || 0)
        );

        fill.style.width = `${safeScore}%`;

        progress.appendChild(fill);
        riskCard.appendChild(progress);

        // Risk level
        riskCard.appendChild(
            createElement(
                "p",
                "",
                `Risk Level: ${risk.risk_level}`
            )
        );

        result.appendChild(riskCard);

        // SECURITY FINDINGS
        const findingsCard = createElement(
            "div",
            "dns-card"
        );

        findingsCard.appendChild(
            createElement(
                "h3",
                "",
                "Security Findings"
            )
        );

        (risk.findings || []).forEach(finding => {
            findingsCard.appendChild(
                createElement(
                    "p",
                    "dns-record",
                    finding
                )
            );
        });

        result.appendChild(findingsCard);

        // RECOMMENDATIONS
        const recommendationsCard = createElement(
            "div",
            "dns-card"
        );

        recommendationsCard.appendChild(
            createElement(
                "h3",
                "",
                "Recommendations"
            )
        );

        (risk.recommendations || []).forEach(recommendation => {
            recommendationsCard.appendChild(
                createElement(
                    "p",
                    "dns-record",
                    recommendation
                )
            );
        });

        result.appendChild(recommendationsCard);

        // DNS ANALYSIS
        const dnsCard = createElement(
            "div",
            "dns-card"
        );

        dnsCard.appendChild(
            createElement(
                "h3",
                "",
                "DNS Analysis"
            )
        );

        if (data.dns.status === "success") {

            for (const [type, info] of Object.entries(
                data.dns.dns_records
            )) {

                dnsCard.appendChild(
                    createElement(
                        "p",
                        "",
                        `${type} Records — ${info.status}`
                    )
                );

                if (info.records && info.records.length > 0) {

                    // TXT RECORD CLASSIFICATION
                    if (
                        type === "TXT" &&
                        info.classified_records &&
                        info.classified_records.length > 0
                    ) {

                        info.classified_records.forEach(item => {

                            const txtCard = createElement(
                                "div",
                                "dns-record"
                            );

                            txtCard.appendChild(
                                createElement(
                                    "p",
                                    "",
                                    `Original Record: ${item.record}`
                                )
                            );

                            txtCard.appendChild(
                                createElement(
                                    "p",
                                    "",
                                    `Record Type: ${item.type}`
                                )
                            );

                            txtCard.appendChild(
                                createElement(
                                    "p",
                                    "",
                                    `Category: ${item.category}`
                                )
                            );

                            txtCard.appendChild(
                                createElement(
                                    "p",
                                    "",
                                    `Explanation: ${item.description}`
                                )
                            );

                            dnsCard.appendChild(txtCard);
                        });

                    } else {

                        // DISPLAY OTHER DNS RECORDS
                        info.records.forEach(record => {
                            dnsCard.appendChild(
                                createElement(
                                    "p",
                                    "dns-record",
                                    record
                                )
                            );
                        });
                    }

                } else {

                    dnsCard.appendChild(
                        createElement(
                            "p",
                            "dns-record",
                            "No records available."
                        )
                    );
                }
            }

        } else {

            dnsCard.appendChild(
                createElement(
                    "p",
                    "dns-record",
                    data.dns.message || "DNS analysis unavailable."
                )
            );
        }

        result.appendChild(dnsCard);

        // SSL CERTIFICATE ANALYSIS
        const sslCard = createElement(
            "div",
            "dns-card"
        );

        sslCard.appendChild(
            createElement(
                "h3",
                "",
                "SSL Certificate Analysis"
            )
        );

        sslCard.appendChild(
            createElement(
                "p",
                "",
                `Status: ${data.ssl.status}`
            )
        );

        if (data.ssl.status === "valid") {

            sslCard.appendChild(
                createElement(
                    "p",
                    "",
                    `Issuer: ${
                        data.ssl.issuer?.commonName || "Not available"
                    }`
                )
            );

            sslCard.appendChild(
                createElement(
                    "p",
                    "",
                    `Expires on: ${data.ssl.expires_on}`
                )
            );

            sslCard.appendChild(
                createElement(
                    "p",
                    "",
                    `Days remaining: ${data.ssl.days_remaining}`
                )
            );

        } else {

            sslCard.appendChild(
                createElement(
                    "p",
                    "dns-record",
                    data.ssl.message || "SSL details unavailable."
                )
            );
        }

        result.appendChild(sslCard);

        // HTTP SECURITY HEADERS
        const headersCard = createElement(
            "div",
            "dns-card"
        );

        headersCard.appendChild(
            createElement(
                "h3",
                "",
                "HTTP Security Headers"
            )
        );

        if (data.headers.status === "success") {

            headersCard.appendChild(
                createElement(
                    "p",
                    "",
                    `HTTP Status: ${data.headers.http_status}`
                )
            );

            headersCard.appendChild(
                createElement(
                    "p",
                    "",
                    `Headers found: ${data.headers.headers_found}`
                )
            );

            headersCard.appendChild(
                createElement(
                    "p",
                    "",
                    `Headers missing: ${data.headers.headers_missing}`
                )
            );

            for (const [name, info] of Object.entries(
                data.headers.security_headers
            )) {

                headersCard.appendChild(
                    createElement(
                        "p",
                        "dns-record",
                        `${name}: ${
                            info.present
                                ? info.value
                                : "Not configured"
                        }`
                    )
                );
            }

        } else {

            headersCard.appendChild(
                createElement(
                    "p",
                    "dns-record",
                    data.headers.message ||
                    "Header analysis unavailable."
                )
            );
        }

        result.appendChild(headersCard);

        // PDF DOWNLOAD BUTTON
        if (data.report_filename) {

            const downloadButton = createElement(
                "button",
                "download-button",
                "Download PDF Report"
            );

            downloadButton.type = "button";

            downloadButton.addEventListener("click", () => {

                const link = document.createElement("a");

                link.href =
                    `/download/${encodeURIComponent(
                        data.report_filename
                    )}`;

                link.download = "";

                document.body.appendChild(link);
                link.click();
                link.remove();
            });

            result.appendChild(downloadButton);

        } else {

            result.appendChild(
                createElement(
                    "p",
                    "",
                    "PDF report generation failed. Please try again."
                )
            );
        }

    } catch (error) {

        result.replaceChildren();

        result.appendChild(
            createElement(
                "p",
                "",
                error.message
            )
        );
    }
});
