# tests/test_scanner.py

import unittest
from src.main import scan

class TestScanner(unittest.TestCase):
    def test_scan(self):
        # We will use a mock IP range that is unlikely to respond in real networks for testing purposes.
        ip_range = "192.168.100.1/30"
        results = scan(ip_range)
        
        # Since we are using a non-existent IP range, we expect the result to be an empty list.
        self.assertEqual(results, [])

if __name__ == "__main__":
    unittest.main()