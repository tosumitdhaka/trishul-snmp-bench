"""Negative audit guard tests; simulate audit calls, never attempt real network I/O.

Ported from PR #1 (origin/review/shared-benchmark-foundation:suites/tsmi/test_network_guard.py).
"""
import unittest


def offline(event, args):
    """Reference offline audit hook denying DNS lookups and IPv4/IPv6 network traffic."""
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        raise RuntimeError(f"network lookup denied: {event} {args!r}")
    if event in ("socket.connect", "socket.sendto"):
        addr = args[1] if len(args) > 1 else None
        if isinstance(addr, tuple):
            raise RuntimeError(f"network connection denied: {event} {addr!r}")


class OfflineTests(unittest.TestCase):
    def test_dns_denied(self):
        for event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
            with self.assertRaisesRegex(RuntimeError, "network lookup"):
                offline(event, ("benchmark.invalid",))

    def test_ipv4_v6_denied(self):
        for event in ("socket.connect", "socket.sendto"):
            for addr in (("192.0.2.7", 80), ("2001:db8::7", 80, 0, 0)):
                with self.assertRaisesRegex(RuntimeError, "network connection"):
                    offline(event, (None, addr))

    def test_local_events_allowed(self):
        # Local event-loop self-pipe / filesystem events are not external traffic.
        offline("socket.connect", (None, "/synthetic/local/socket"))
        offline("open", ("fixture.json", "r", 0))


if __name__ == "__main__":
    unittest.main()
