"""Synthetic API responses; no live credentials or customer indicators."""

import base64
import importlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from core import taskmanager

with patch.object(taskmanager.TaskManager, "register_task"):
    ismalicious = importlib.import_module("plugins.analytics.public.ismalicious")

# Synthetic X-API-KEY value: Base64 of a placeholder apiKey:apiSecret pair.
CREDENTIAL = base64.b64encode(b"synthetic-key:synthetic-secret").decode("ascii")


class IsMaliciousTest(unittest.TestCase):
    def setUp(self):
        self.config = patch.object(ismalicious.yeti_config, "get")
        self.get_config = self.config.start()
        self.settings = {"api_credential": CREDENTIAL, "api_secret": None}
        self.get_config.side_effect = lambda section, key=None: (
            self.settings.get(key) if section == "ismalicious" else {}
        )
        self.addCleanup(self.config.stop)

    @patch.object(ismalicious.requests, "get")
    def test_unknown_hash_is_preserved_without_tags(self, get):
        report = json.loads(
            (
                Path(__file__).parent / "ismalicious_data" / "unknown-hash.json"
            ).read_text()
        )
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = report
        observable = Mock(value="0" * 64)
        action = ismalicious.IsMaliciousReport(
            **ismalicious.IsMaliciousReport._defaults
        )
        action.each(observable)
        key, context = observable.add_context.call_args.args
        self.assertEqual(key, "IsMalicious")
        self.assertEqual(context["report"], report)
        self.assertEqual(context["report"]["evidence"]["verdict"], "unknown")
        observable.tag.assert_not_called()

    @patch.object(ismalicious.requests, "get")
    def test_url_is_sent_as_a_query_parameter(self, get):
        indicator = "https://example.invalid/path?a=one&b=two#fragment"
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {"malicious": False, "sources": []}
        ismalicious.fetch_report(indicator)
        self.assertEqual(get.call_args.kwargs["params"]["query"], indicator)
        self.assertFalse(get.call_args.kwargs["allow_redirects"])
        self.assertEqual(get.call_args.kwargs["timeout"], 30)
        self.assertNotIn(CREDENTIAL, get.call_args.args[0])

    @patch.object(ismalicious.Observable, "save")
    @patch.object(ismalicious, "fetch_report")
    def test_repeated_lookup_replaces_the_previous_report(self, fetch_report, save):
        first_report = json.loads(
            (
                Path(__file__).parent / "ismalicious_data" / "unknown-hash.json"
            ).read_text()
        )
        latest_report = deepcopy(first_report)
        latest_report["evidence"]["observedAt"] = "2026-10-04T00:00:00Z"
        latest_report["dataTrust"]["observedAt"] = "2026-10-04T00:00:00Z"
        fetch_report.side_effect = [first_report, latest_report]
        other_context = {"source": "Investigation", "note": "Keep this context"}
        observable = ismalicious.Observable(value="0" * 64, context=[other_context])
        action = ismalicious.IsMaliciousReport(
            **ismalicious.IsMaliciousReport._defaults
        )

        action.each(observable)
        self.assertEqual(observable.context[1]["report"], first_report)
        action.each(observable)

        contexts = [
            context
            for context in observable.context
            if context["source"] == "IsMalicious"
        ]
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["report"], latest_report)
        self.assertEqual(observable.context[0], other_context)
        self.assertEqual(save.call_count, 2)

    @patch.object(ismalicious.requests, "get")
    def test_partial_context_response_is_preserved(self, get):
        report = {
            "malicious": False,
            "sources": [{"name": "context", "positive": False}],
        }
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = report
        self.assertEqual(ismalicious.fetch_report("example.invalid"), report)

    @patch.object(ismalicious.requests, "get")
    def test_http_errors_do_not_replace_context(self, get):
        observable = Mock(value="192.0.2.1")
        action = ismalicious.IsMaliciousReport(
            **ismalicious.IsMaliciousReport._defaults
        )
        for status in (302, 401, 403, 429, 500):
            with self.subTest(status=status):
                get.return_value = Mock(status_code=status)
                with self.assertRaises(RuntimeError):
                    action.each(observable)
                observable.add_context.assert_not_called()

    @patch.object(ismalicious.requests, "get")
    def test_timeout_is_an_explicit_failure(self, get):
        get.side_effect = requests.Timeout("sensitive request details")
        with self.assertRaisesRegex(RuntimeError, "failed or timed out") as caught:
            ismalicious.fetch_report("192.0.2.1")
        self.assertNotIn("sensitive", str(caught.exception))

    @patch.object(ismalicious.requests, "get")
    def test_invalid_response_fails(self, get):
        get.return_value = Mock(status_code=200)
        for report in ([], None, {"error": "failure"}):
            get.return_value.json.return_value = report
            with self.assertRaisesRegex(RuntimeError, "invalid report"):
                ismalicious.fetch_report("example.invalid")
        get.return_value.json.side_effect = ValueError("invalid JSON")
        with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
            ismalicious.fetch_report("example.invalid")

    @patch.object(ismalicious.requests, "get")
    def test_missing_credential_and_empty_indicator_make_no_request(self, get):
        self.get_config.return_value = None
        self.get_config.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "Configure"):
            ismalicious.fetch_report("example.invalid")
        self.get_config.return_value = CREDENTIAL
        with self.assertRaises(ValueError):
            ismalicious.fetch_report("  ")
        get.assert_not_called()

    def sent_credential(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {"malicious": False, "sources": []}
        ismalicious.fetch_report("example.invalid")
        return get.call_args.kwargs["headers"]["X-API-KEY"]

    @patch.object(ismalicious.requests, "get")
    def test_x_api_key_value_is_sent_unchanged(self, get):
        self.settings["api_credential"] = f"  {CREDENTIAL}  "
        self.assertEqual(self.sent_credential(get), CREDENTIAL)
        # A set api_secret does not alter a value that already carries the secret.
        self.settings["api_secret"] = "other"
        self.assertEqual(self.sent_credential(get), CREDENTIAL)

    @patch.object(ismalicious.requests, "get")
    def test_key_and_secret_are_encoded(self, get):
        self.settings["api_credential"] = "synthetic-key"
        self.settings["api_secret"] = " synthetic-secret "
        self.assertEqual(self.sent_credential(get), CREDENTIAL)
        self.settings["api_credential"] = "synthetic-key:synthetic-secret"
        self.settings["api_secret"] = None
        self.assertEqual(self.sent_credential(get), CREDENTIAL)

    @patch.object(ismalicious.requests, "get")
    def test_key_without_secret_fails_before_any_request(self, get):
        key_alone = base64.b64encode(b"synthetic-key").decode("ascii")
        for credential, secret in (
            ("synthetic-key", None),
            (key_alone, None),
            ("synthetic-key:", None),
            ("synthetic-key", "   "),
        ):
            with self.subTest(credential=credential, secret=secret):
                self.settings["api_credential"] = credential
                self.settings["api_secret"] = secret
                with self.assertRaisesRegex(RuntimeError, "without its secret"):
                    ismalicious.fetch_report("example.invalid")
        self.settings["api_credential"] = "synthetic-key:synthetic-secret"
        self.settings["api_secret"] = "synthetic-secret"
        with self.assertRaisesRegex(RuntimeError, "API key alone"):
            ismalicious.fetch_report("example.invalid")
        get.assert_not_called()

    @patch.object(ismalicious.requests, "get")
    def test_refused_credential_reports_the_api_explanation(self, get):
        get.return_value = Mock(status_code=401)
        get.return_value.json.return_value = {
            "error": "Unauthorized",
            "message": "This looks like an API key without its secret.",
        }
        with self.assertRaises(RuntimeError) as caught:
            ismalicious.fetch_report("example.invalid")
        self.assertEqual(
            str(caught.exception),
            "IsMalicious authentication failed; check api_credential."
            " This looks like an API key without its secret.",
        )
