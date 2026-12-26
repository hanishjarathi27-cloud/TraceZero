
import dns.resolver
import dns.exception
import re

from analyzer.txt_classifier import classify_txt_records


def validate_domain(domain):
    """Validate and normalize a domain name."""

    domain = domain.strip().lower().rstrip(".")

    if not domain or len(domain) > 253:
        return None

    # Allow domain names, not URLs or IP addresses.
    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}$"
    )

    if not re.fullmatch(pattern, domain):
        return None

    return domain


def analyze_dns(domain):
    """Retrieve and classify public DNS records."""

    domain = validate_domain(domain)

    if not domain:
        return {
            "status": "error",
            "message": "Invalid domain name."
        }

    record_types = ["A", "AAAA", "MX", "NS", "TXT"]

    results = {}

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5

    for record_type in record_types:

        try:
            answers = resolver.resolve(domain, record_type)

            records = []

            for answer in answers:
                records.append(answer.to_text())

            results[record_type] = {
                "status": "found",
                "records": records
            }

            # Classify TXT records
            if record_type == "TXT":
                results[record_type]["classified_records"] = (
                    classify_txt_records(records)
                )

        except dns.resolver.NXDOMAIN:
            return {
                "status": "error",
                "message": "Domain does not exist."
            }

        except dns.resolver.NoAnswer:
            results[record_type] = {
                "status": "not_found",
                "records": []
            }

            if record_type == "TXT":
                results[record_type]["classified_records"] = []

        except dns.exception.Timeout:
            results[record_type] = {
                "status": "timeout",
                "records": []
            }

            if record_type == "TXT":
                results[record_type]["classified_records"] = []

        except dns.resolver.NoNameservers:
            results[record_type] = {
                "status": "unavailable",
                "records": []
            }

            if record_type == "TXT":
                results[record_type]["classified_records"] = []

        except Exception:
            results[record_type] = {
                "status": "error",
                "records": []
            }

            if record_type == "TXT":
                results[record_type]["classified_records"] = []

    return {
        "status": "success",
        "domain": domain,
        "dns_records": results
    }
