
import requests
from urllib.parse import urlparse, urljoin

from analyzer.dns_analyzer import validate_domain


SECURITY_HEADERS = {
    "Content-Security-Policy":
        "Helps prevent cross-site scripting and content injection.",

    "Strict-Transport-Security":
        "Enforces HTTPS connections in supported browsers.",

    "X-Content-Type-Options":
        "Prevents MIME-type sniffing.",

    "X-Frame-Options":
        "Helps prevent clickjacking.",

    "Referrer-Policy":
        "Controls how much referrer information is shared.",

    "Permissions-Policy":
        "Controls access to browser features."
}


def analyze_headers(domain):

    domain = validate_domain(domain)

    if not domain:
        return {
            "status": "error",
            "message": "Invalid domain name."
        }

    url = f"https://{domain}/"

    headers = {
        "User-Agent": "TraceZero/1.0 Security Header Analyzer"
    }

    try:
        response = requests.get(
            url,
            timeout=8,
            allow_redirects=False,
            headers=headers
        )

        redirect_followed = False

        # Handle one safe HTTPS redirect
        if response.is_redirect:

            location = response.headers.get("Location")

            if not location:
                return {
                    "status": "error",
                    "message": "Redirect location is missing."
                }

            redirect_url = urljoin(url, location)
            parsed = urlparse(redirect_url)

            redirect_host = (parsed.hostname or "").lower()

            allowed_host = (
                redirect_host == domain
                or redirect_host.endswith("." + domain)
            )

            if parsed.scheme != "https" or not allowed_host:
                return {
                    "status": "error",
                    "message": "Redirect destination is outside the allowed domain."
                }

            response = requests.get(
                redirect_url,
                timeout=8,
                allow_redirects=False,
                headers=headers
            )

            redirect_followed = True

        received_headers = response.headers

        results = {}

        for header, description in SECURITY_HEADERS.items():

            value = received_headers.get(header)

            results[header] = {
                "present": value is not None,
                "value": value if value is not None else "Not configured",
                "description": description
            }

        present_count = sum(
            item["present"] for item in results.values()
        )

        return {
            "status": "success",
            "domain": domain,
            "http_status": response.status_code,
            "redirect_followed": redirect_followed,
            "headers_found": present_count,
            "headers_missing": len(SECURITY_HEADERS) - present_count,
            "security_headers": results
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "message": "Website connection timed out."
        }

    except requests.exceptions.SSLError:
        return {
            "status": "error",
            "message": "HTTPS certificate verification failed."
        }

    except requests.exceptions.RequestException as error:
        return {
            "status": "error",
            "message": str(error)
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }
