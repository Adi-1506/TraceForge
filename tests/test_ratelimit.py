from unittest.mock import patch

from server import ratelimit as limits


def test_expired_keys_and_retry_intervals():
    limits.reset()
    try:
        with patch.object(limits, "time") as clock, \
             patch.object(limits.settings, "login_window_minutes", 1), \
             patch.object(limits.settings, "login_max_failures", 2):
            clock.monotonic.return_value = 100
            assert limits.retry_after("unused") is None
            assert "unused" not in limits._failures
            limits.failed("user", "ip")
            limits.failed("user", "ip")
            assert limits.retry_after("user") == 60
            clock.monotonic.return_value = 159.9
            assert limits.retry_after("ip") == 1
            clock.monotonic.return_value = 160
            limits.failed("fresh")
            assert limits.retry_after("user") is None
            assert set(limits._failures) == {"fresh"}
    finally:
        limits.reset()
