"""Answers saved from the API, and mocked transport: no request leaves the test."""

import importlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from core import taskmanager

with patch.object(taskmanager.TaskManager, "register_task"):
    vpndetection = importlib.import_module("plugins.analytics.public.vpndetection")

ADDRESS = "146.70.116.130"
ANSWER = json.loads(
    (Path(__file__).parent / "vpndetection_data" / "vpn.json").read_text()
)


class VPNDetectionTest(unittest.TestCase):
    def setUp(self):
        self.api_key = "synthetic-key"
        config = patch.object(vpndetection.yeti_config, "get")
        config.start().side_effect = lambda section, key=None: (
            self.api_key if section == "vpndetection" else {}
        )
        self.addCleanup(config.stop)
        transport = patch.object(vpndetection.requests, "get")
        self.get = transport.start()
        self.get.return_value = Mock(status_code=200)
        self.get.return_value.json.return_value = deepcopy(ANSWER)
        self.addCleanup(transport.stop)
        self.action = vpndetection.VPNDetectionLookup(
            **vpndetection.VPNDetectionLookup._defaults
        )

    def test_answer_goes_into_the_context_without_a_tag(self):
        observable = Mock(value=ADDRESS)
        self.action.each(observable)
        source, context = observable.add_context.call_args.args
        self.assertEqual(source, "VPNDetection")
        self.assertEqual(context["answer"], ANSWER)
        self.assertEqual(context["not_checked"], [])
        self.assertEqual(context["report_url"], f"https://vpndetection.io/{ADDRESS}")
        observable.tag.assert_not_called()

    def test_missing_flag_is_listed_as_not_checked(self):
        del self.get.return_value.json.return_value["is_vpn"]
        observable = Mock(value=ADDRESS)
        self.action.each(observable)
        context = observable.add_context.call_args.args[1]
        self.assertEqual(context["not_checked"], ["is_vpn"])
        self.assertNotIn("is_vpn", context["answer"])

    def test_key_goes_in_a_header_and_never_in_the_url(self):
        vpndetection.fetch_answer(ADDRESS)
        self.assertEqual(
            self.get.call_args.args[0], f"{vpndetection.API_URL}/{ADDRESS}"
        )
        self.assertEqual(
            self.get.call_args.kwargs["headers"]["X-Api-Key"], self.api_key
        )
        self.assertFalse(self.get.call_args.kwargs["allow_redirects"])
        self.assertEqual(self.get.call_args.kwargs["timeout"], 30)

    def test_no_key_sends_no_key_header(self):
        self.api_key = ""
        vpndetection.fetch_answer(ADDRESS)
        self.assertNotIn("X-Api-Key", self.get.call_args.kwargs["headers"])

    def test_private_and_reserved_addresses_are_never_sent(self):
        for address in ("10.0.0.4", "127.0.0.1", "203.0.113.7", "fe80::1", "fd00::1"):
            with self.subTest(address), self.assertRaises(ValueError):
                vpndetection.fetch_answer(address)
        self.get.assert_not_called()

    def test_refusals_fail_with_their_reason(self):
        for status, reason in (
            (302, "HTTP 302"),
            (401, "api_key"),
            (403, "api_key"),
            (429, "quota"),
            (500, "HTTP 500"),
        ):
            self.get.return_value.status_code = status
            with self.subTest(status), self.assertRaisesRegex(RuntimeError, reason):
                vpndetection.fetch_answer(ADDRESS)

    def test_failed_request_does_not_show_the_key(self):
        self.get.side_effect = requests.Timeout(f"X-Api-Key: {self.api_key}")
        with self.assertRaises(RuntimeError) as raised:
            vpndetection.fetch_answer(ADDRESS)
        self.assertNotIn(self.api_key, str(raised.exception))
        self.assertTrue(raised.exception.__suppress_context__)

    def test_anything_but_an_answer_is_refused(self):
        self.get.return_value.json.side_effect = ValueError
        with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
            vpndetection.fetch_answer(ADDRESS)
        self.get.return_value.json.side_effect = None
        for body in ([], {"error": "no"}):
            self.get.return_value.json.return_value = body
            with self.subTest(body), self.assertRaisesRegex(RuntimeError, "answer"):
                vpndetection.fetch_answer(ADDRESS)

    @patch.object(vpndetection.Observable, "save")
    def test_second_lookup_replaces_the_first(self, save):
        other = {"source": "Investigation", "note": "Keep this context"}
        observable = vpndetection.Observable(value=ADDRESS, context=[other])
        self.action.each(observable)
        self.get.return_value.json.return_value["is_vpn"] = False
        self.action.each(observable)
        self.assertEqual(observable.context[0], other)
        self.assertEqual(len(observable.context), 2)
        self.assertFalse(observable.context[1]["answer"]["is_vpn"])
        self.assertEqual(save.call_count, 2)


if __name__ == "__main__":
    unittest.main()
