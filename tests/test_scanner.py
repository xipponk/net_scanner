# tests/test_scanner.py

import unittest
import os
import csv
import tempfile
from src.main import (
    scan_mock,
    detect_os,
    validate_ip_range,
    save_to_csv,
)


class TestScanner(unittest.TestCase):
    """Tests for the Network Scanner module."""

    # ──────────────────────────────────────────
    # Mock Scan Tests
    # ──────────────────────────────────────────

    def test_scan_mock_returns_list(self):
        """scan_mock should return a list of results."""
        results = scan_mock("192.168.1.0/24")
        self.assertIsInstance(results, list)

    def test_scan_mock_non_empty(self):
        """scan_mock should return at least one simulated host."""
        results = scan_mock("192.168.1.0/24")
        self.assertGreater(len(results), 0)

    def test_scan_mock_entries_have_required_keys(self):
        """Each result entry must contain ip, mac, ttl, os keys."""
        results = scan_mock("192.168.1.0/24")
        for entry in results:
            self.assertIn("ip", entry)
            self.assertIn("mac", entry)
            self.assertIn("ttl", entry)
            self.assertIn("os", entry)

    def test_scan_mock_valid_ip(self):
        """Each result should have a valid-looking IP address."""
        results = scan_mock("192.168.1.0/24")
        for entry in results:
            parts = entry["ip"].split(".")
            self.assertEqual(len(parts), 4)
            for part in parts:
                self.assertTrue(part.isdigit())

    def test_scan_mock_valid_mac(self):
        """Each result should have a valid MAC address format."""
        results = scan_mock("192.168.1.0/24")
        for entry in results:
            mac = entry["mac"]
            self.assertEqual(len(mac.split(":")), 6)
            for octet in mac.split(":"):
                self.assertTrue(all(c in "0123456789ABCDEFabcdef" for c in octet))

    # ──────────────────────────────────────────
    # OS Detection Tests
    # ──────────────────────────────────────────

    def test_detect_os_linux(self):
        """TTL 64 should be detected as Linux/macOS/Unix."""
        result = detect_os(64)
        self.assertIn("Linux", result)

    def test_detect_os_windows(self):
        """TTL 128 should be detected as Windows."""
        result = detect_os(128)
        self.assertIn("Windows", result)

    def test_detect_os_cisco(self):
        """TTL 255 should be detected as Cisco/Solaris."""
        result = detect_os(255)
        self.assertIn("Cisco", result)

    def test_detect_os_embedded(self):
        """TTL 32 should be detected as embedded device."""
        result = detect_os(32)
        self.assertIn("Embedded", result)

    def test_detect_os_none(self):
        """None TTL should return Unknown."""
        result = detect_os(None)
        self.assertEqual(result, "Unknown")

    def test_detect_os_edge_cases(self):
        """Test boundary TTL values."""
        self.assertIn("Linux", detect_os(64))
        self.assertIn("Windows", detect_os(128))
        self.assertIn("Cisco", detect_os(255))

    # ──────────────────────────────────────────
    # IP Validation Tests
    # ──────────────────────────────────────────

    def test_validate_valid_ip_range(self):
        """Valid CIDR should return True."""
        self.assertTrue(validate_ip_range("192.168.1.0/24"))
        self.assertTrue(validate_ip_range("10.0.0.0/8"))
        self.assertTrue(validate_ip_range("172.16.0.0/16"))

    def test_validate_invalid_ip_range(self):
        """Invalid CIDR should return False."""
        self.assertFalse(validate_ip_range(""))
        self.assertFalse(validate_ip_range("not-an-ip"))
        self.assertFalse(validate_ip_range("256.256.256.0/24"))
        self.assertFalse(validate_ip_range("192.168.1.0"))

    def test_validate_single_ip_with_cidr(self):
        """A single IP with /32 should be valid."""
        self.assertTrue(validate_ip_range("192.168.1.1/32"))

    # ──────────────────────────────────────────
    # CSV Export Tests
    # ──────────────────────────────────────────

    def test_save_to_csv_creates_file(self):
        """save_to_csv should create a valid CSV file."""
        mock_data = [
            {"ip": "192.168.1.1", "mac": "00:1A:2B:3C:4D:5E", "ttl": 64, "os": "Linux"},
            {"ip": "192.168.1.2", "mac": "00:1A:2B:3C:4D:5F", "ttl": 128, "os": "Windows"},
        ]

        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False, newline="") as f:
            temp_path = f.name

        try:
            save_to_csv(mock_data, temp_path)

            # Verify file exists and has content
            self.assertTrue(os.path.exists(temp_path))
            with open(temp_path, "r") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
                self.assertEqual(len(rows), 2)
                self.assertIn("ip", rows[0])
                self.assertIn("mac", rows[0])
                self.assertIn("ttl", rows[0])
                self.assertIn("os", rows[0])
                self.assertEqual(rows[0]["ip"], "192.168.1.1")
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def test_save_to_csv_empty_data(self):
        """save_to_csv should handle empty data gracefully."""
        save_to_csv([], "should_not_create.csv")
        self.assertFalse(os.path.exists("should_not_create.csv"))


if __name__ == "__main__":
    unittest.main()
