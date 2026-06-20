import whois
from datetime import datetime
from urllib.parse import urlparse


def get_domain_age(url: str) -> dict:
    try:
        parsed = urlparse(url)
        domain = parsed.netloc or url
        domain = domain.lstrip("www.").split(":")[0]  # strip port

        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date is None:
            return {"age_days": None, "created": None, "registrar": w.registrar}

        # Strip timezone to avoid naive/aware comparison issues
        if hasattr(creation_date, "tzinfo") and creation_date.tzinfo is not None:
            creation_date = creation_date.replace(tzinfo=None)

        age_days = (datetime.now() - creation_date).days
        return {
            "age_days": age_days,
            "created": creation_date.strftime("%Y-%m-%d"),
            "registrar": w.registrar,
        }

    except Exception as exc:
        return {"age_days": None, "created": None, "registrar": None, "error": str(exc)}
