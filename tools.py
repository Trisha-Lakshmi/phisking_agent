import re
from urllib.parse import urlparse

class URLRuleChecker:

    SUSPICIOUS_KEYWORDS = [
        "login", "verify", "secure", "account",
        "update", "confirm", "signin", "banking"
    ]

    SUSPICIOUS_TLDS = [
        ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"
    ]

    def check(self, url: str) -> dict:
        # Ensure the URL has a scheme so urlparse can extract the domain correctly
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            
        parsed = urlparse(url)
        domain = parsed.netloc

        flags = {
            "has_ip_address": bool(re.match(r'\d+\.\d+\.\d+\.\d+', domain)),
            "missing_https": parsed.scheme != "https",
            "url_too_long": len(url) > 75,
            "has_at_symbol": "@" in url,
            "has_suspicious_keyword": any(kw in url.lower() for kw in self.SUSPICIOUS_KEYWORDS),
            "has_suspicious_tld": any(domain.endswith(tld) for tld in self.SUSPICIOUS_TLDS),
            "too_many_subdomains": domain.count(".") > 3,
            "has_double_slash": "//" in parsed.path,
            "many_hyphens": domain.count("-") > 2,
        }

        # Tally all True flags (missing_https naturally adds 1 if HTTPS is missing)
        risk_score = sum(1 for v in flags.values() if v is True)

        return {
            "flags": flags,
            "risk_score": risk_score,
            "domain": domain,
            "scheme": parsed.scheme
        }
