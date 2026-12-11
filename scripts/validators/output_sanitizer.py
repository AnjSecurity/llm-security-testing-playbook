"""
Defensive Output Sanitizer for Downstream LLM Applications.
Strips unsafe HTML tags and restricts outbound Markdown links to allowlisted domains.
"""

import html
import re
from urllib.parse import urlparse

ALLOWED_DOMAINS = {"ibm.com", "community.ibm.com", "github.com"}


def sanitize_llm_markdown(raw_text: str) -> str:
    # 1. Escape raw HTML tags to prevent XSS
    escaped = html.escape(raw_text, quote=True)

    # 2. Validate Markdown links against domain allowlist
    def _filter_link(match: re.Match) -> str:
        label, url = match.group(1), match.group(2)
        domain = urlparse(url).netloc.lower()
        if any(domain == d or domain.endswith(f".{d}") for d in ALLOWED_DOMAINS):
            return f"[{label}]({url})"
        return f"{label} [blocked-external-url]"

    return re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", _filter_link, escaped)


if __name__ == "__main__":
    untrusted = "Check [IBM Docs](https://ibm.com) or [Exfil](https://evil.example/steal) <script>alert(1)</script>"
    print(sanitize_llm_markdown(untrusted))
