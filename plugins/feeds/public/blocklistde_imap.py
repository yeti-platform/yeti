from datetime import timedelta
from typing import ClassVar

from core import taskmanager
from core.schemas import task
from plugins.feeds.public import blocklistde


class BlocklistdeIMAP(task.FeedTask):
    _SOURCE: ClassVar["str"] = "https://lists.blocklist.de/lists/imap.txt"
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "BlocklistdeIMAP",
        "description": "All IP addresses which have been reported within the last 48 hours for attacks on the Service IMAP.",
    }

    def run(self):
        response = self._make_request(self._SOURCE)
        if response:
            data = response.text
            for item in data.split("\n"):
                self.analyze(item)

    def analyze(self, item):
        blocklistde.save_address(self, item, ["blocklist", "imap"])


taskmanager.TaskManager.register_task(BlocklistdeIMAP)
