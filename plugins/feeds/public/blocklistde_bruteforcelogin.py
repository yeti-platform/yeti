from datetime import timedelta
from typing import ClassVar

from core import taskmanager
from core.schemas import task
from plugins.feeds.public import blocklistde


class BlocklistdeBruteforceLogin(task.FeedTask):
    _SOURCE: ClassVar["str"] = "https://lists.blocklist.de/lists/bruteforcelogin.txt"
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "BlocklistdeBruteforceLogin",
        "description": "All IPs which attacks Joomlas, Wordpress and other Web-Logins with Brute-Force Logins.",
    }

    def run(self):
        response = self._make_request(self._SOURCE)
        if response:
            data = response.text
            for item in data.split("\n"):
                self.analyze(item)

    def analyze(self, item):
        blocklistde.save_address(self, item, ["blocklist", "bruteforce"])


taskmanager.TaskManager.register_task(BlocklistdeBruteforceLogin)
