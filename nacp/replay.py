class ReplayWindow:
    """Strict monotonic counter per (sender_id, session_id). v0.1.1 = no windowed gaps."""

    def __init__(self):
        self._last: dict[tuple[bytes, bytes], int] = {}

    def check(self, sender_id: bytes, session_id: bytes, seq_no: int) -> bool:
        key = (sender_id, session_id)
        last = self._last.get(key, 0)
        if seq_no <= last:
            return False
        self._last[key] = seq_no
        return True
