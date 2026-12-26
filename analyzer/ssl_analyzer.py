
import ssl
import socket
from datetime import datetime, timezone

from analyzer.dns_analyzer import validate_domain


def analyze_ssl(domain):

    domain = validate_domain(domain)

    if not domain:
        return {
            "status": "error",
            "message": "Invalid domain name."
        }

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443), timeout=8
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=domain
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

        expiry_text = certificate.get("notAfter")

        expiry_date = datetime.strptime(
            expiry_text, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)

        days_remaining = (expiry_date - now).days

        issuer = dict(
            (key, value)
            for group in certificate.get("issuer", [])
            for key, value in group
        )

        subject = dict(
            (key, value)
            for group in certificate.get("subject", [])
            for key, value in group
        )

        return {
            "status": "valid",
            "domain": domain,
            "issuer": issuer,
            "subject": subject,
            "expires_on": expiry_date.isoformat(),
            "days_remaining": days_remaining
        }

    except ssl.SSLCertVerificationError as error:
        return {
            "status": "invalid",
            "message": str(error)
        }

    except socket.timeout:
        return {
            "status": "error",
            "message": "Connection timed out."
        }

    except OSError as error:
        return {
            "status": "error",
            "message": str(error)
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }
