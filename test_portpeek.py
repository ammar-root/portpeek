"""Tests for portpeek. Run with: python3 -m unittest -v"""

import io
import json
import socket
import threading
import unittest
from contextlib import redirect_stdout

import portpeek


class PortSpecTests(unittest.TestCase):
    def test_single_ports(self):
        self.assertEqual(portpeek.parse_ports("22,80"), [22, 80])

    def test_range(self):
        self.assertEqual(portpeek.parse_ports("8000-8003"), [8000, 8001, 8002, 8003])

    def test_mixed_with_spaces_and_duplicates(self):
        self.assertEqual(portpeek.parse_ports("22, 80-81, 80"), [22, 80, 81])

    def test_empty_spec_is_rejected(self):
        with self.assertRaises(ValueError):
            portpeek.parse_ports("  ")

    def test_text_is_rejected(self):
        with self.assertRaises(ValueError):
            portpeek.parse_ports("ssh")

    def test_backwards_range_is_rejected(self):
        with self.assertRaises(ValueError):
            portpeek.parse_ports("90-80")

    def test_out_of_range_is_rejected(self):
        with self.assertRaises(ValueError):
            portpeek.parse_ports("70000")
        with self.assertRaises(ValueError):
            portpeek.parse_ports("0")

    def test_empty_entry_is_rejected(self):
        with self.assertRaises(ValueError):
            portpeek.parse_ports("22,,80")


class ServiceTests(unittest.TestCase):
    def test_known_service(self):
        self.assertEqual(portpeek.service_name(22), "ssh")
        self.assertEqual(portpeek.service_name(443), "https")

    def test_unknown_service(self):
        self.assertEqual(portpeek.service_name(64999), "")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.stop = threading.Event()

        def accept_loop():
            self.server.settimeout(0.2)
            while not self.stop.is_set():
                try:
                    conn, _ = self.server.accept()
                except (socket.timeout, OSError):
                    continue
                conn.sendall(b"TESTBANNER 1.0 ready\r\n")
                conn.close()

        self.thread = threading.Thread(target=accept_loop, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.stop.set()
        self.thread.join(timeout=2)
        self.server.close()

    def test_open_port_is_found(self):
        self.assertTrue(portpeek.scan_port("127.0.0.1", self.port, timeout=1.0))

    def test_scan_returns_only_open_ports(self):
        rows = portpeek.scan("127.0.0.1", [self.port], timeout=1.0)
        self.assertEqual([row["port"] for row in rows], [self.port])

    def test_scan_of_closed_port_returns_empty(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        rows = portpeek.scan("127.0.0.1", [closed_port], timeout=0.3)
        self.assertEqual(rows, [])

    def test_banner_is_read(self):
        banner = portpeek.grab_banner("127.0.0.1", self.port, timeout=1.0)
        self.assertEqual(banner, "TESTBANNER 1.0 ready")

    def test_scan_with_banners(self):
        rows = portpeek.scan("127.0.0.1", [self.port], timeout=1.0, banners=True)
        self.assertEqual(rows[0]["banner"], "TESTBANNER 1.0 ready")

    def test_scan_keeps_port_order(self):
        rows = portpeek.scan("127.0.0.1", [self.port, 1], timeout=0.3)
        ports = [row["port"] for row in rows]
        self.assertEqual(ports, sorted(ports))


class CommandTests(unittest.TestCase):
    def run_cli(self, *args):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = portpeek.main(list(args))
        return code, buffer.getvalue()

    def test_bad_port_spec_exits_2(self):
        code, _ = self.run_cli("127.0.0.1", "-p", "abc")
        self.assertEqual(code, 2)

    def test_bad_host_exits_2(self):
        code, _ = self.run_cli("no-such-host.invalid", "-p", "80", "-t", "0.2")
        self.assertEqual(code, 2)

    def test_closed_port_text_output(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        code, out = self.run_cli("127.0.0.1", "-p", str(closed_port), "-t", "0.3")
        self.assertEqual(code, 0)
        self.assertIn("no open ports", out)

    def test_json_output_shape(self):
        code, out = self.run_cli("127.0.0.1", "-p", "1", "-t", "0.3", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["host"], "127.0.0.1")
        self.assertEqual(data["scanned"], 1)
        self.assertIsInstance(data["open"], list)


if __name__ == "__main__":
    unittest.main()
