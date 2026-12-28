from __future__ import annotations


class ControlError(RuntimeError):
    """Expected, structured failure at the control boundary."""

    def __init__(self, code: str, message: str, *, details: object | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def as_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"error": self.code, "message": self.message}
        if self.details is not None:
            result["details"] = self.details
        return result


def bounded_diagnostic(text: str, limit: int = 2048) -> str:
    """Keep the diagnostic origin and terminal cause within a UTF-8 budget."""
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    marker = b"\n...[diagnostic truncated]...\n"
    if limit <= len(marker):
        return raw[-limit:].decode("utf-8", "ignore") if limit > 0 else ""
    available = limit - len(marker)
    head = available // 4
    return (raw[:head] + marker + raw[-(available - head):]).decode("utf-8", "ignore")
