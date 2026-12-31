"""Failed-login throttling (online password guessing, OWASP ASVS V2.2).

PBKDF2 at 600k iterations makes each guess slow, but nothing stopped an attacker from guessing
all day, and every guess costs the server a full hash. After LOGIN_MAX_FAILURES failures in the
window, further attempts for that username, or from that client address, get 429 without
hashing anything. Counted per username so one account cannot be guessed from many addresses,
and per address so one client cannot spray many usernames.

Kept in memory: it resets when the server restarts and is per process, which is fine for the
single-server deployment in docker-compose.yml; a multi-server deployment would keep it in the database.
"""

import math
import threading
import time
from collections import OrderedDict, deque

from server.config import settings

# Ordered by last failure so cleanup only visits expired keys and one live key.
_failures: OrderedDict[str, deque[float]] = OrderedDict()
_lock = threading.Lock()


def _expire(cutoff: float) -> None:
    while _failures:
        oldest = next(iter(_failures.values()))
        if oldest[-1] > cutoff:
            break
        _failures.popitem(last=False)


def retry_after(*keys: str) -> int | None:
    """Seconds until every supplied key is below the failure threshold."""
    with _lock:
        cutoff = time.monotonic() - settings.login_window_minutes * 60
        _expire(cutoff)
        limit = settings.login_max_failures
        waits = []
        for key in keys:
            q = _failures.get(key)
            if q and limit > 0 and len(q) >= limit and q[-limit] > cutoff:
                waits.append(math.ceil(q[-limit] - cutoff))
        return max(waits, default=None)


def failed(*keys: str) -> None:
    with _lock:
        now = time.monotonic()
        cutoff = now - settings.login_window_minutes * 60
        _expire(cutoff)
        for key in keys:
            q = _failures.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)
            _failures.move_to_end(key)


def succeeded(username_key: str) -> None:
    with _lock:
        _failures.pop(username_key, None)


def reset() -> None:
    with _lock:
        _failures.clear()
