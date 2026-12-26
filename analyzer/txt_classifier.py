
import base64
import re


def classify_txt_record(record):
    """
    Identify common DNS TXT records and explain
    their purpose in beginner-friendly language.
    """

    value = record.strip().strip('"')
    lower_value = value.lower()

    # SPF - Email Security
    if lower_value.startswith("v=spf1"):
        return {
            "type": "SPF",
            "category": "Email Security",
            "description": (
                "Defines which mail servers are authorized "
                "to send emails for this domain. It helps "
                "receiving servers detect email spoofing."
            )
        }

    # Google Verification
    if lower_value.startswith("google-site-verification="):
        return {
            "type": "Google Verification",
            "category": "Domain Verification",
            "description": (
                "A verification token used by Google to "
                "confirm control or ownership of this domain."
            )
        }

    # Google Work Accounts Verification
    if lower_value.startswith("work-accounts-domain-verification="):
        return {
            "type": "Google Work Accounts Verification",
            "category": "Domain Verification",
            "description": (
                "A verification token associated with Google's "
                "work or organizational account services."
            )
        }

    # Microsoft Verification
    if lower_value.startswith("ms="):
        return {
            "type": "Microsoft Verification",
            "category": "Domain Verification",
            "description": (
                "A verification token associated with "
                "Microsoft domain ownership checks."
            )
        }

    # Facebook / Meta Verification
    if lower_value.startswith("facebook-domain-verification="):
        return {
            "type": "Meta Verification",
            "category": "Domain Verification",
            "description": (
                "A token used by Meta services to verify "
                "that the domain owner controls the domain."
            )
        }

    # Apple Verification
    if lower_value.startswith("apple-domain-verification="):
        return {
            "type": "Apple Verification",
            "category": "Domain Verification",
            "description": (
                "A token used by Apple services to verify "
                "domain ownership."
            )
        }

    # Cisco Verification
    if lower_value.startswith("cisco-ci-domain-verification="):
        return {
            "type": "Cisco Verification",
            "category": "Third-party Verification",
            "description": (
                "A token associated with domain verification "
                "for Cisco services."
            )
        }

    # Atlassian Verification
    if lower_value.startswith("atlassian-domain-verification="):
        return {
            "type": "Atlassian Verification",
            "category": "Third-party Verification",
            "description": (
                "A token used by Atlassian services to verify "
                "domain ownership."
            )
        }

    # DocuSign Verification
    if lower_value.startswith("docusign="):
        return {
            "type": "DocuSign Verification",
            "category": "Third-party Verification",
            "description": (
                "A token associated with domain verification "
                "for DocuSign services."
            )
        }

    # OneTrust Verification
    if lower_value.startswith("onetrust-domain-verification="):
        return {
            "type": "OneTrust Verification",
            "category": "Third-party Verification",
            "description": (
                "A token used by OneTrust services for "
                "domain verification."
            )
        }

    # GlobalSign S/MIME Verification
    if lower_value.startswith("globalsign-smime-dv="):
        return {
            "type": "GlobalSign S/MIME Verification",
            "category": "Certificate Verification",
            "description": (
                "A record associated with GlobalSign's "
                "S/MIME certificate verification process."
            )
        }

    # Arcules Verification
    if lower_value.startswith("arcules-domain-verification="):
        return {
            "type": "Arcules Verification",
            "category": "Third-party Verification",
            "description": (
                "A token associated with domain verification "
                "for Arcules services."
            )
        }

    # Detect Base64-looking TXT values
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
        try:
            padded_value = value + "=" * (-len(value) % 4)
            decoded_value = base64.b64decode(
                padded_value,
                validate=True
            ).decode("utf-8")

            return {
                "type": "Encoded Text (Base64)",
                "category": "Other",
                "description": (
                    "This TXT record appears to contain Base64-encoded "
                    "text. Decoded content: "
                    f"{decoded_value}. Its purpose is not confirmed."
                )
            }

        except (ValueError, UnicodeDecodeError):
            pass

    # Unknown TXT Record
    return {
        "type": "Unknown TXT Record",
        "category": "Unclassified",
        "description": (
            "TraceZero could not identify this TXT record. "
            "Its original value is preserved for manual review."
        )
    }


def classify_txt_records(records):
    """
    Classify a list of DNS TXT records.
    """

    results = []

    for record in records:
        classification = classify_txt_record(record)

        results.append({
            "record": record,
            **classification
        })

    return results
