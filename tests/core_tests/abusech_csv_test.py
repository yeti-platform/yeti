import datetime
import unittest
from unittest import mock

from core import database_arango
from core.schemas import observable
from plugins.feeds.public import abusech, sslblacklist_fingerprints, urlhaus

# The layouts of URLhaus's recent.csv and of SSLBL's sslblacklist.csv. Both have
# their newest entry first and their column names in a comment. The values are
# made up.
URLHAUS = """\
################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
# Last updated: 2026-10-07 22:32:07 (UTC)                      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3","2026-10-07 22:32:07","http://three.example.com/a","online","2026-10-07 22:32:07","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3/","someone"
"2","2026-10-07 22:30:00","http://two.example.com/a","offline","None","malware_download","None","https://urlhaus.abuse.ch/url/2/","someone"
"1","2026-10-07 22:00:00","http://one.example.com/a","online","2026-10-07 22:00:00","malware_download","mirai","https://urlhaus.abuse.ch/url/1/","someone"
"""

SSLBL = """\
################################################################
# abuse.ch SSLBL SSL Certificate Blacklist (SHA1 Fingerprints) #
# Last updated: 2026-12-02 10:33:06 UTC                        #
#                                                              #
# Terms Of Use: https://sslbl.abuse.ch/blacklist/              #
# For questions please contact sslbl [at] abuse.ch             #
################################################################
#
# Listingdate,SHA1,Listingreason
""" + "".join(
    f"2026-12-02 10:{minute}:00,{minute:040x},Synthetic C&C\n"
    for minute in range(21, 9, -1)
)


class UrlHausTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

    def run_feed(self, **fields) -> dict[str, observable.Observable]:
        feed = urlhaus.UrlHaus(**urlhaus.UrlHaus._defaults.copy(), **fields)
        response = mock.Mock(text=URLHAUS)
        with mock.patch.object(abusech, "fetch_export", return_value=response):
            feed.run()
        return {found.value: found for found in observable.Observable.list()}

    def test_every_row_is_saved(self) -> None:
        saved = self.run_feed()
        self.assertEqual(
            set(saved),
            {
                "http://three.example.com/a",
                "http://two.example.com/a",
                "http://one.example.com/a",
            },
        )
        newest = saved["http://three.example.com/a"]
        self.assertEqual({tag.name for tag in newest.tags}, {"elf", "mirai"})
        (context,) = newest.context
        self.assertEqual(context["id_urlhaus"], 3)
        self.assertEqual(context["status"], "online")
        self.assertEqual(context["reporter"], "someone")
        self.assertEqual(saved["http://two.example.com/a"].tags, [])

    def test_a_later_run_saves_the_newest_row_too(self) -> None:
        last_run = datetime.datetime(2026, 10, 7, 22, 10, tzinfo=datetime.timezone.utc)
        self.assertEqual(
            set(self.run_feed(last_run=last_run)),
            {"http://three.example.com/a", "http://two.example.com/a"},
        )


class SSLBlackListCertsTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()

    def run_feed(self, **fields) -> set[str]:
        feed_class = sslblacklist_fingerprints.SSLBlackListCerts
        feed = feed_class(**feed_class._defaults.copy(), **fields)
        response = mock.Mock(text=SSLBL)
        with mock.patch.object(feed_class, "_make_request", return_value=response):
            feed.run()
        return {
            found.value
            for found in observable.Observable.list()
            if found.type == "sha1"
        }

    def test_every_row_is_saved(self) -> None:
        self.assertEqual(
            self.run_feed(), {f"{minute:040x}" for minute in range(10, 22)}
        )

    def test_a_later_run_saves_the_newest_rows(self) -> None:
        last_run = datetime.datetime(
            2026, 12, 2, 10, 18, 30, tzinfo=datetime.timezone.utc
        )
        self.assertEqual(
            self.run_feed(last_run=last_run),
            {f"{minute:040x}" for minute in (19, 20, 21)},
        )


if __name__ == "__main__":
    unittest.main()
