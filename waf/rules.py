from datetime import datetime, timezone
from urllib.parse import unquote_plus

from flask import Request

from waf.waf import WAFRule


class SuspiciousPathRule(WAFRule):
    def __init__(self):
        super().__init__(
            name="suspicious_path",
            description="Blocked suspicious path access",
            action="block"
        )

    def matches(self, request: Request) -> bool:
        suspicious_tokens = [
            "../",
            "..%2f",
            "<script",
            "script>",
            "union select",
            "select%20",
            "wget ",
            "curl ",
        ]
        path = request.path.lower()
        raw_query = (request.query_string or b"").decode("utf-8", errors="ignore").lower()
        combined = f"{path} {raw_query}"
        return any(token in combined for token in suspicious_tokens)


class MalformedHeaderRule(WAFRule):
    def __init__(self):
        super().__init__(
            name="malformed_headers",
            description="Blocked request with malformed headers",
            action="block"
        )

    def matches(self, request: Request) -> bool:
        user_agent = request.headers.get("User-Agent", "")
        content_type = request.headers.get("Content-Type", "")

        if not user_agent and request.method in {"POST", "PUT", "PATCH"}:
            return True

        if request.content_length and request.content_length > 10 * 1024 * 1024:
            return True

        if content_type and "application/json" not in content_type and "multipart/form-data" not in content_type:
            if request.method in {"POST", "PUT", "PATCH"} and request.get_data(as_text=True):
                return True


        return False


class SuspiciousMethodRule(WAFRule):
    def __init__(self):
        super().__init__(
            name="suspicious_method",
            description="Blocked disallowed HTTP method",
            action="block"
        )

    def matches(self, request: Request) -> bool:
        allowed_methods = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
        return request.method.upper() not in allowed_methods


class CustomPatternRule(WAFRule):
    def __init__(self, name: str, description: str, patterns, created_by: str = "unknown", created_at: str = None):
        super().__init__(name=name, description=description, action="block")
        self.patterns = [p.strip().lower() for p in patterns if p.strip()]
        self.custom = True
        self.created_by = created_by
        self.created_at = created_at or datetime.now(timezone.utc).isoformat()

    def matches(self, request: Request) -> bool:
        path = request.path.lower()
        raw_query = (request.query_string or b"").decode("utf-8", error="ignore").lower()
        # Decode %2e%2e style encodings so a pattern like "../" still matches
        combined = unquote_plus(f"{path} {raw_query}")
        return any(pattern in combined for pattern in self.patterns)

    def to_dict(self):
        data = super().to_dict()
        data["patterns"] = self.patterns
        return data