"""Nano wallet lookups with mocked HTTP; no network calls."""

import importlib
import unittest
from unittest.mock import Mock, patch

import requests

from core import taskmanager
from core.schemas.observables import wallet

with patch.object(taskmanager.TaskManager, "register_task"):
    nano = importlib.import_module("plugins.analytics.public.nano")

GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
GENESIS_XRB = "xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
OTHER = GENESIS_XRB

# Shaped like Nano node RPC answers (account_info, account_balance,
# account_history); the values are illustrative.
FRONTIER = "023B94B7D27B311666C8636954FE17F1FD2EAA97A8BAC27DE5084FBBD5C6B02C"
REP = GENESIS
INFO = {
    "frontier": FRONTIER,
    "representative": REP,
    "balance": "325586539664609129644855132177",
}
BALANCES = {
    "balance": "325586539664609129644855132177",
    "receivable": "2309418301431779301202604311183361",
}
HISTORY = {
    "account": GENESIS,
    "history": [
        {
            "type": "send",
            "account": OTHER,
            "amount": "7000000000000000000000000000000000000",
            "local_timestamp": "1575912871",
            "height": "41",
            "hash": "4270F4FB3A820FE81827065F967A9589DF5CA860443F812D21ECE964AC359E05",
            "confirmed": "true",
        }
    ],
}


def answer(payload=None, status_code=200):
    response = Mock(status_code=status_code)
    response.json.return_value = payload if payload is not None else {}
    return response


class NanoTest(unittest.TestCase):
    def setUp(self):
        self.node_url = None
        config = patch.object(nano.yeti_config, "get")
        self.get_config = config.start()
        self.get_config.side_effect = lambda section, key=None: (
            self.node_url if section == "nano" else {}
        )
        self.addCleanup(config.stop)
        self.answers = {
            "account_info": answer(INFO),
            "account_balance": answer(BALANCES),
            "account_history": answer(HISTORY),
        }
        http = patch.object(nano.requests, "post", side_effect=self.http)
        self.post = http.start()
        self.addCleanup(http.stop)

    def http(self, url, **kwargs):
        return self.answers[kwargs["json"]["action"]]

    def test_address_validation(self):
        self.assertTrue(nano.is_address(GENESIS))
        self.assertTrue(nano.is_address(GENESIS_XRB))
        # the last character is part of the checksum
        self.assertFalse(nano.is_address(GENESIS[:-1] + "4"))
        self.assertFalse(nano.is_address(GENESIS.replace("nano_", "ban_")))
        self.assertFalse(nano.is_address(GENESIS.upper()))

    def test_report(self):
        report = nano.lookup("XNO", GENESIS)
        self.assertEqual(report["network"], "XNO")
        self.assertEqual(report["address"], GENESIS)
        self.assertEqual(report["balance"], BALANCES["balance"])
        self.assertEqual(report["receivable"], BALANCES["receivable"])
        self.assertEqual(report["frontier"], INFO["frontier"])
        self.assertEqual(report["representative"], INFO["representative"])
        self.assertEqual(len(report["recent_blocks"]), 1)
        self.assertEqual(
            report["recent_blocks"][0]["hash"], HISTORY["history"][0]["hash"]
        )
        self.assertTrue(report["recent_blocks"][0]["confirmed"])
        self.assertEqual(self.post.call_args.args[0], nano.DEFAULT_NODE_URL)
        self.assertEqual(self.post.call_args.kwargs["timeout"], 15)
        self.assertFalse(self.post.call_args.kwargs["allow_redirects"])

    def test_parse_wallet(self):
        cases = [
            (
                wallet.Wallet(value=f"xno/{GENESIS}", coin="xno", address=GENESIS),
                ("XNO", GENESIS),
            ),
            (wallet.Wallet(value=f"nano:{GENESIS}"), ("XNO", GENESIS)),
            (wallet.Wallet(value=GENESIS_XRB), (None, GENESIS_XRB)),
        ]
        for observable, expected in cases:
            with self.subTest(value=observable.value):
                self.assertEqual(nano.parse_wallet(observable), expected)
        for value in (f"btc/{GENESIS}", "xno/not an address", "nano_123"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    nano.parse_wallet(wallet.Wallet(value=value))

    def test_node_url(self):
        nano.lookup("XNO", GENESIS)
        self.assertEqual(self.post.call_args.args[0], nano.DEFAULT_NODE_URL)
        self.node_url = "https://node.example"
        nano.lookup("XNO", GENESIS)
        self.assertEqual(self.post.call_args.args[0], "https://node.example")

    def test_http_errors(self):
        for status in (302, 401, 429, 500):
            with self.subTest(status=status):
                self.answers["account_info"] = answer(status_code=status)
                with self.assertRaises(RuntimeError):
                    nano.lookup("XNO", GENESIS)
        self.post.side_effect = requests.Timeout("sensitive request details")
        with self.assertRaisesRegex(RuntimeError, "failed or timed out") as caught:
            nano.lookup("XNO", GENESIS)
        self.assertNotIn("sensitive", str(caught.exception))

    def test_rpc_error(self):
        self.answers["account_info"] = answer({"error": "Bad account number"})
        with self.assertRaisesRegex(RuntimeError, "Bad account number"):
            nano.lookup("XNO", GENESIS)

    def test_unopened_account_reports_receivable(self):
        # Never opened, but 1.234567890123456789012345678901 XNO (above 2**53
        # raw) was sent to it and waits to be received.
        self.answers["account_info"] = answer({"error": "Account not found"})
        self.answers["account_balance"] = answer(
            {"balance": "0", "receivable": "1234567890123456789012345678901"}
        )
        # rainstorm.city answers this for an unopened account
        self.answers["account_history"] = answer({"error": "Account not found"})
        report = nano.lookup("XNO", GENESIS)
        self.assertEqual(report["balance"], "0")
        self.assertEqual(report["receivable"], "1234567890123456789012345678901")
        self.assertIsNone(report["frontier"])
        self.assertIsNone(report["representative"])
        self.assertEqual(report["recent_blocks"], [])

    @patch.object(nano.Observable, "save", autospec=True)
    def test_each_adds_context(self, save):
        save.side_effect = lambda self, *args, **kwargs: self
        observable = wallet.Wallet(value=f"xno/{GENESIS}", coin="xno", address=GENESIS)
        action = nano.NanoWallet(**nano.NanoWallet._defaults)
        action.each(observable)
        contexts = [c for c in observable.context if c["source"] == "Nano"]
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["balance"], BALANCES["balance"])
        # a second lookup replaces the context
        action.each(observable)
        self.assertEqual(
            len([c for c in observable.context if c["source"] == "Nano"]), 1
        )

    def test_missing_fields(self):
        for key in ("balance", "receivable"):
            with self.subTest(key=key):
                balances = {k: v for k, v in BALANCES.items() if k != key}
                self.answers["account_balance"] = answer(balances)
                with self.assertRaisesRegex(RuntimeError, key):
                    nano.lookup("XNO", GENESIS)
        self.answers["account_balance"] = answer({**BALANCES, "balance": "1.5"})
        with self.assertRaisesRegex(RuntimeError, "raw amount"):
            nano.lookup("XNO", GENESIS)
        self.answers["account_balance"] = answer(BALANCES)
        self.answers["account_info"] = answer(
            {k: v for k, v in INFO.items() if k != "frontier"}
        )
        with self.assertRaisesRegex(RuntimeError, "frontier"):
            nano.lookup("XNO", GENESIS)
