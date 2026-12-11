import logging
import unittest
from unittest import mock

from core import database_arango
from core.schemas.observable import Observable
from plugins.feeds.public import (
    blocklistde_all,
    blocklistde_apache,
    blocklistde_bots,
    blocklistde_bruteforcelogin,
    blocklistde_ftp,
    blocklistde_imap,
    blocklistde_ircbot,
    blocklistde_mail,
    blocklistde_sip,
    blocklistde_ssh,
    blocklistde_strongips,
)

IPV4 = "192.0.2.1"
IPV6 = "2001:db8::1"

# Each feed and the tags it puts on the addresses it saves.
FEEDS = {
    blocklistde_all.BlocklistdeAll: {"blocklist"},
    blocklistde_apache.BlocklistdeApache: {"blocklist", "apache"},
    blocklistde_bots.BlocklistdeBots: {"blocklist", "bots"},
    blocklistde_bruteforcelogin.BlocklistdeBruteforceLogin: {
        "blocklist",
        "bruteforce",
    },
    blocklistde_ftp.BlocklistdeFTP: {"blocklist", "ftp"},
    blocklistde_imap.BlocklistdeIMAP: {"blocklist", "imap"},
    blocklistde_ircbot.BlocklistdeIRCBot: {"blocklist", "irc"},
    blocklistde_mail.BlocklistdeMail: {"blocklist", "mail"},
    blocklistde_sip.BlocklistdeSIP: {"blocklist", "sip"},
    blocklistde_ssh.BlocklistdeSSH: {"blocklist", "ssh"},
    blocklistde_strongips.BlocklistdeStrongIPs: {"blocklist", "strongips"},
}


class BlocklistdeTest(unittest.TestCase):
    def setUp(self) -> None:
        database_arango.db.connect(database="yeti_test")
        database_arango.db.truncate()
        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)

    def run_feed(self, feed_class, body: str) -> None:
        feed = feed_class(**feed_class._defaults.copy())
        with mock.patch.object(
            feed_class, "_make_request", return_value=mock.Mock(text=body)
        ):
            feed.run()

    def test_each_address_is_saved_with_the_type_of_its_version(self) -> None:
        """Tests that an IPv6 address on a list is saved as ipv6, not ipv4."""
        for feed_class, tags in FEEDS.items():
            with self.subTest(feed=feed_class.__name__):
                database_arango.db.truncate()
                self.run_feed(feed_class, f"{IPV4}\n{IPV6}\n")

                ipv4 = Observable.find(value=IPV4)
                ipv6 = Observable.find(value=IPV6)
                assert ipv4 is not None and ipv6 is not None
                self.assertEqual(ipv4.type, "ipv4")
                self.assertEqual(ipv6.type, "ipv6")
                for obs in (ipv4, ipv6):
                    self.assertEqual(set(obs.get_tags()), tags)
                    self.assertEqual(
                        obs.context, [{"source": feed_class._defaults["name"]}]
                    )

    def test_blank_lines_and_lines_that_are_not_addresses_are_skipped(self) -> None:
        with self.assertLogs(level=logging.WARNING) as logs:
            self.run_feed(
                blocklistde_all.BlocklistdeAll,
                f"\n{IPV4}\nnot an address\n  \n2001:db8::zz\n",
            )

        self.assertEqual([obs.value for obs in Observable.list()], [IPV4])
        self.assertEqual(
            logs.output,
            ["WARNING:root:BlocklistdeAll: skipping a line that is not an IP address"]
            * 2,
        )


if __name__ == "__main__":
    unittest.main()
