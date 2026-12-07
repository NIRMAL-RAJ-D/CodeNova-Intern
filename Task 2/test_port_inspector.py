import unittest
from port_inspector import inspect_port, service_name


class PortInspectorTests(unittest.TestCase):
    def test_service_labels(self):
        self.assertEqual(service_name(80), "HTTP")
        self.assertEqual(service_name(443), "HTTPS")
        self.assertEqual(service_name(22), "SSH")
        self.assertEqual(service_name(5555), "Unknown")

    def test_external_host_is_rejected(self):
        with self.assertRaises(ValueError):
            inspect_port("example.com", 80, 0.2)

    def test_local_closed_port_returns_boolean(self):
        port, is_open = inspect_port("127.0.0.1", 1, 0.1)
        self.assertEqual(port, 1)
        self.assertIsInstance(is_open, bool)


if __name__ == "__main__":
    unittest.main()
