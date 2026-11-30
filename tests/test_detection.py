import unittest
from unittest.mock import patch

from core.detection import detect_network


class NetworkDetectionTests(unittest.TestCase):

    def run_detection(self, interfaces):
        with patch(
            "core.detection.ip_json",
            side_effect=[interfaces, [], []],
        ):
            return detect_network()["addresses"]

    def test_empty_interface(self):
        self.assertEqual(self.run_detection([{}]), [])

    def test_empty_address(self):
        data = [{
            "ifname": "eth0",
            "addr_info": [{}],
        }]

        self.assertEqual(self.run_detection(data), [])

    def test_ipv4(self):
        data = [{
            "ifname": "eth0",
            "addr_info": [{
                "local": "192.168.1.10",
                "prefixlen": 24,
                "scope": "global",
            }],
        }]

        result = self.run_detection(data)

        self.assertEqual(result[0]["family"], "IPv4")
        self.assertEqual(result[0]["address"], "192.168.1.10")

    def test_ipv6(self):
        data = [{
            "ifname": "eth0",
            "addr_info": [
                {},
                {
                    "local": "fd00::10",
                    "prefixlen": 64,
                    "scope": "global",
                },
            ],
        }]

        result = self.run_detection(data)

        self.assertEqual(result[0]["family"], "IPv6")
        self.assertEqual(result[0]["address"], "fd00::10")

    def test_link_local_excluded(self):
        data = [{
            "ifname": "eth0",
            "addr_info": [{
                "local": "fe80::1",
                "prefixlen": 64,
                "scope": "link",
            }],
        }]

        self.assertEqual(self.run_detection(data), [])

    def test_invalid_address(self):
        data = [{
            "ifname": "eth0",
            "addr_info": [{
                "local": "invalid",
                "prefixlen": 24,
                "scope": "global",
            }],
        }]

        self.assertEqual(self.run_detection(data), [])


if __name__ == "__main__":
    unittest.main()
