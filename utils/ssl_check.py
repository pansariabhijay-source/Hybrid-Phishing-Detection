import ssl
import socket
from datetime import datetime
import tldextract


def check_ssl(url: str) -> dict:
    try:
        ext = tldextract.extract(url)
        if not ext.domain or not ext.suffix:
            return {"valid": False, "status": "Invalid domain", "issuer": None, "expires": None}

        hostname = f"{ext.domain}.{ext.suffix}"
        if ext.subdomain:
            hostname = f"{ext.subdomain}.{hostname}"

        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        # Parse expiry
        expires_str = cert.get("notAfter", "")
        expires = None
        if expires_str:
            try:
                expires = datetime.strptime(expires_str, "%b %d %H:%M:%S %Y %Z").isoformat()
            except ValueError:
                expires = expires_str

        # Parse issuer
        issuer_raw = cert.get("issuer", ())
        issuer = None
        for field in issuer_raw:
            for k, v in field:
                if k == "organizationName":
                    issuer = v
                    break

        return {"valid": True, "status": "Valid SSL", "issuer": issuer, "expires": expires}

    except ssl.SSLCertVerificationError:
        return {"valid": False, "status": "Invalid Certificate", "issuer": None, "expires": None}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {"valid": False, "status": "No SSL / Unreachable", "issuer": None, "expires": None}
    except Exception as exc:
        return {"valid": False, "status": f"Error: {exc}", "issuer": None, "expires": None}
