import unittest
from unittest import mock

from core import database_arango
from core.schemas import observable
from plugins.feeds.public import abusech, threatfox


def ioc(value: str, type_: str, **fields) -> dict:
    """An entry as in ThreatFox's recent.json, with made-up values."""
    return {
        "ioc_value": value,
        "ioc_type": type_,
        "threat_type": "botnet_cc",
        "malware": "win.synthetic",
        "malware_alias": "Alias One,Alias Two",
        "malware_printable": "Synthetic",
        "first_seen_utc": "2026-10-04 05:50:07",
        "last_seen_utc": None,
        "confidence_level": 75,
        "is_compromised": False,
        "reference": None,
        "tags": "tag1,tag2",
        "anonymous": 0,
        "reporter": "someone",
        **fields,
    }


class ThreatFoxTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

    def run_feed(self, *entries: dict) -> dict[str, observable.Observable]:
        response = mock.Mock()
        response.json.return_value = {
            str(number): [entry] for number, entry in enumerate(entries)
        }
        feed = threatfox.ThreatFox(**threatfox.ThreatFox._defaults.copy())
        with mock.patch.object(abusech, "fetch_export", return_value=response):
            feed.run()
        return {found.value: found for found in observable.Observable.list()}

    def test_every_type_of_the_export_is_saved(self) -> None:
        cases = {
            ("198.51.100.7:8080", "ip:port"): ("198.51.100.7", "ipv4"),
            ("bad.example.com", "domain"): ("bad.example.com", "hostname"),
            ("http://bad.example.com/a", "url"): ("http://bad.example.com/a", "url"),
            ("a" * 32, "md5_hash"): ("a" * 32, "md5"),
            ("b" * 40, "sha1_hash"): ("b" * 40, "sha1"),
            ("c" * 64, "sha256_hash"): ("c" * 64, "sha256"),
        }
        saved = self.run_feed(*(ioc(*entry) for entry in cases))
        self.assertEqual(
            {(found.value, found.type) for found in saved.values()},
            set(cases.values()),
        )
        for value, found in saved.items():
            with self.subTest(value=value):
                self.assertEqual(
                    {tag.name for tag in found.tags},
                    {"tag1", "tag2", "synthetic", "alias_one", "alias_two"},
                )
                (context,) = found.context
                self.assertEqual(context["source"], "ThreatFox")
                self.assertEqual(context["threat_type"], "botnet_cc")

    def test_the_port_of_an_address_is_kept_in_its_context(self) -> None:
        saved = self.run_feed(
            ioc("198.51.100.7:8080", "ip:port"), ioc("198.51.100.7:443", "ip:port")
        )
        self.assertEqual(list(saved), ["198.51.100.7"])
        self.assertEqual(
            {context["port"] for context in saved["198.51.100.7"].context},
            {"8080", "443"},
        )

    def test_an_unknown_type_is_skipped(self) -> None:
        saved = self.run_feed(ioc("synthetic", "some_new_type"))
        self.assertEqual(saved, {})


if __name__ == "__main__":
    unittest.main()
