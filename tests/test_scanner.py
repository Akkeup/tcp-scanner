import argparse
import asyncio
import errno
import socket
import unittest
from unittest.mock import patch

from scanner import parse_ports, positive_timeout, probe, resolve_target, scan


class InputTests(unittest.TestCase):
    def test_ranges_sorted_and_deduplicated(self):
        self.assertEqual(parse_ports("443,80,22-24,22"), [22, 23, 24, 80, 443])

    def test_invalid_ports(self):
        for value in ("", "0", "65536", "4-2", "1-2-3", "80,", "abc"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_ports(value)

    def test_invalid_timeouts(self):
        for value in ("0", "-1", "nan", "inf"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                positive_timeout(value)


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_open_and_non_listening(self):
        listener = socket.socket()
        reserved = socket.socket()
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            # Bound but not listening: keeps the port reserved during the test.
            reserved.bind(("127.0.0.1", 0))
            open_port = listener.getsockname()[1]
            closed_port = reserved.getsockname()[1]
            results = await scan(socket.AF_INET, ("127.0.0.1", 0),
                                 [open_port, closed_port], 1, 2)
            states = {r.port: r.state for r in results}
            self.assertEqual(states[open_port], "open")
            # Host firewall/stealth settings may drop SYN instead of rejecting.
            self.assertIn(states[closed_port], ("closed", "timeout"))
        finally:
            listener.close()
            reserved.close()

    async def test_timeout_cancels_connect(self):
        cancelled = asyncio.Event()

        async def stalled(*args):
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        with patch.object(asyncio.get_running_loop(), "sock_connect", side_effect=stalled):
            result = await asyncio.wait_for(probe(socket.AF_INET, ("127.0.0.1", 0), 80, .01), 1)
        self.assertEqual(result.state, "timeout")
        self.assertTrue(cancelled.is_set())

    async def test_network_error_is_not_closed(self):
        with patch.object(asyncio.get_running_loop(), "sock_connect",
                          side_effect=OSError(errno.ENETUNREACH, "unreachable")):
            result = await probe(socket.AF_INET, ("127.0.0.1", 0), 80, 1)
        self.assertEqual(result.state, "error")

    async def test_explicit_refusal_is_closed(self):
        with patch.object(asyncio.get_running_loop(), "sock_connect",
                          side_effect=ConnectionRefusedError(errno.ECONNREFUSED, "refused")):
            result = await probe(socket.AF_INET, ("127.0.0.1", 0), 80, 1)
        self.assertEqual(result.state, "closed")

    async def test_concurrency_and_cancellation(self):
        active = 0
        peak = 0
        ready = asyncio.Event()

        async def stalled(*args):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            if active == 3:
                ready.set()
            try:
                await asyncio.Future()
            finally:
                active -= 1

        with patch("scanner.probe", side_effect=stalled):
            task = asyncio.create_task(scan(socket.AF_INET, ("127.0.0.1", 0),
                                            list(range(1, 101)), 1, 3))
            try:
                await asyncio.wait_for(ready.wait(), 1)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        self.assertEqual(peak, 3)
        self.assertEqual(active, 0)

    async def test_numeric_address_skips_dns(self):
        with patch.object(asyncio.get_running_loop(), "getaddrinfo",
                          side_effect=AssertionError("DNS must not be called")):
            self.assertEqual(await resolve_target("127.0.0.1", socket.AF_UNSPEC, 1),
                             (socket.AF_INET, ("127.0.0.1", 0)))

    async def test_dns_timeout(self):
        async def stalled(*args, **kwargs):
            await asyncio.Future()

        with patch.object(asyncio.get_running_loop(), "getaddrinfo", side_effect=stalled):
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(resolve_target("example.test", socket.AF_UNSPEC, .01), 1)


if __name__ == "__main__":
    unittest.main()
