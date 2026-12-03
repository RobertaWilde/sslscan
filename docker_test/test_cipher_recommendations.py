#!/usr/bin/env python3
"""Validate cipher suite recommendations against three local TLS servers.

Run after building sslscan:
    python3 docker_test/test_cipher_recommendations.py

The expected keep/remove sets below encode the manual assessment for each
server profile.  Every removed suite must also include a concrete reason.
"""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET


class CipherRecommendationsTest(unittest.TestCase):
    scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
    test_dir = Path(__file__).resolve().parent
    key = test_dir / "key_2048.pem"
    cert = test_dir / "cert_2048.crt"

    def start_server(self, *args):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{port}",
             "-key", str(self.key), "-cert", str(self.cert), "-quiet", *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE)
        for _ in range(100):
            if server.poll() is not None:
                stderr = server.stderr.read().decode(errors="replace")
                self.fail(f"Local TLS server exited before the scan: {stderr}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    return server, port
            except OSError:
                time.sleep(0.05)
        server.kill()
        server.wait()
        self.fail("Local TLS server did not start")

    def scan(self, port, root, protocol, recommendations=True):
        report = root / f"report-{port}.xml"
        command = [
            str(self.scanner), "--no-colour", protocol, "--no-groups",
            "--no-heartbleed", "--no-compression", "--no-fallback",
            "--no-renegotiation", "--no-check-certificate",
            f"--xml={report}", f"127.0.0.1:{port}",
        ]
        if recommendations:
            command.insert(-1, "--cipher-recommendations")
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result, report

    @staticmethod
    def recommendation_map(report):
        root = ET.parse(report).getroot()
        suites = {}
        for suite in root.findall(".//cipher-recommendations/protocol/suite"):
            suites[suite.get("cipher")] = suite
        return suites

    def run_profile(self, name, server_args, protocol, expected_priority,
                    expected_keep, expected_remove):
        server, port = self.start_server(*server_args)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result, report = self.scan(port, Path(tmp), protocol)
                suites = self.recommendation_map(report)
                self.assertEqual(set(suites), set(expected_keep) | set(expected_remove),
                                 f"{name}: unexpected cipher set\n{result.stdout}")
                for cipher in expected_keep:
                    self.assertIn(cipher, suites)
                    self.assertEqual(suites[cipher].get("verdict"), "recommended")
                    self.assertEqual(suites[cipher].get("action"), "keep")
                for cipher in expected_remove:
                    self.assertIn(cipher, suites)
                    self.assertEqual(suites[cipher].get("verdict"), "not-recommended")
                    self.assertEqual(suites[cipher].get("action"), "remove")
                    reason = suites[cipher].get("reason", "")
                    self.assertGreater(len(reason), 20, f"{name}: missing reason for {cipher}")
                    self.assertNotEqual(reason.lower(), "not recommended")
                actual_priority = [
                    cipher for cipher, suite in sorted(
                        suites.items(), key=lambda item: int(item[1].get("priority", 10000)))
                    if suite.get("verdict") == "recommended"
                ]
                self.assertEqual(actual_priority, expected_priority,
                                 f"{name}: recommendation priority differs from manual assessment")
                root = ET.parse(report).getroot()
                diff = root.find(".//cipher-recommendations/protocol/diff")
                self.assertIsNotNone(diff, f"{name}: missing recommendation diff")
                self.assertEqual(int(diff.get("recommended")), len(expected_keep))
                self.assertEqual(int(diff.get("not-recommended")), len(expected_remove))
                return suites, result
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            server.stderr.close()

    def test_three_server_profiles(self):
        profiles = [
            (
                "tls13-modern",
                ("-tls1_3", "-ciphersuites",
                 "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:"
                 "TLS_AES_256_GCM_SHA384"),
                "--tls13",
                {
                    "TLS_AES_128_GCM_SHA256",
                    "TLS_CHACHA20_POLY1305_SHA256",
                    "TLS_AES_256_GCM_SHA384",
                },
                [
                    "TLS_AES_128_GCM_SHA256",
                    "TLS_CHACHA20_POLY1305_SHA256",
                    "TLS_AES_256_GCM_SHA384",
                ],
                set(),
            ),
            (
                "tls12-forward-secret",
                ("-tls1_2", "-groups", "X25519", "-cipher",
                 "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:"
                 "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA"),
                "--tls12",
                {
                    "ECDHE-RSA-AES128-GCM-SHA256",
                    "ECDHE-RSA-CHACHA20-POLY1305",
                    "ECDHE-RSA-AES256-GCM-SHA384",
                },
                [
                    "ECDHE-RSA-AES128-GCM-SHA256",
                    "ECDHE-RSA-CHACHA20-POLY1305",
                    "ECDHE-RSA-AES256-GCM-SHA384",
                ],
                {"ECDHE-RSA-AES128-SHA"},
            ),
            (
                "tls12-legacy",
                ("-tls1_2", "-groups", "X25519", "-cipher",
                 "AES128-GCM-SHA256:AES128-SHA:ECDHE-RSA-AES128-SHA"),
                "--tls12",
                set(),
                [],
                {
                    "AES128-GCM-SHA256",
                    "AES128-SHA",
                    "ECDHE-RSA-AES128-SHA",
                },
            ),
        ]

        for name, server_args, protocol, expected_keep, expected_priority, expected_remove in profiles:
            with self.subTest(profile=name):
                suites, result = self.run_profile(
                    name, server_args, protocol, expected_priority,
                    expected_keep, expected_remove)
                self.assertIn("Cipher Suite Recommendations:", result.stdout)
                self.assertIn("Diff:", result.stdout)
                self.assertIn("Reason:", result.stdout)
                self.assertIsNotNone(suites)

    def test_default_output_is_unchanged(self):
        server, port = self.start_server(
            "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result, report = self.scan(
                    port, Path(tmp), "--tls13", recommendations=False)
                root = ET.parse(report).getroot()
                self.assertIsNone(root.find(".//cipher-recommendations"))
                self.assertNotIn("Cipher Suite Recommendations:", result.stdout)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            server.stderr.close()


if __name__ == "__main__":
    unittest.main()
