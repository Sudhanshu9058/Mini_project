"""In-memory scan store with automatic expiry. Uploaded source code is never stored; only masked findings."""
import secrets
import threading
import time

from . import config
from .models import ScanResult


class Store:
    def __init__(self, ttl: int = config.SESSION_TTL_S):
        self._ttl = ttl
        self._data: dict[str, tuple[float, ScanResult]] = {}
        self._shares: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def _sweep(self):
        now = time.time()
        for k in [k for k, (t, _) in self._data.items() if now - t > self._ttl]:
            del self._data[k]

    def put(self, scan: ScanResult) -> None:
        with self._lock:
            self._sweep()
            self._data[scan.scan_id] = (time.time(), scan)

    def get(self, scan_id: str) -> ScanResult | None:
        with self._lock:
            self._sweep()
            item = self._data.get(scan_id)
            return item[1] if item else None


    def delete(self, scan_id: str) -> bool:
        with self._lock:
            for tok in [t for t, (sid, _) in self._shares.items() if sid == scan_id]:
                del self._shares[tok]
            return self._data.pop(scan_id, None) is not None

    def all(self) -> list[ScanResult]:
        with self._lock:
            self._sweep()
            return [s for _, s in sorted(self._data.values(), key=lambda x: x[0])]

    def share(self, scan_id: str, hours: int) -> tuple[str, float]:
        with self._lock:
            tok, exp = secrets.token_urlsafe(18), time.time() + hours * 3600
            self._shares[tok] = (scan_id, exp)
            return tok, exp

    def shared(self, token: str) -> ScanResult | None:
        with self._lock:
            item = self._shares.get(token)
            if not item or item[1] < time.time():
                self._shares.pop(token, None)
                return None
            entry = self._data.get(item[0])
            return entry[1] if entry else None

    def revoke(self, token: str) -> bool:
        with self._lock:
            return self._shares.pop(token, None) is not None


STORE = Store()
