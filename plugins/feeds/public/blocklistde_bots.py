from datetime import timedelta
from typing import ClassVar

from core import taskmanager
from core.schemas import task
from plugins.feeds.public import blocklistde


class BlocklistdeBots(task.FeedTask):
    _SOURCE: ClassVar["str"] = "https://lists.blocklist.de/lists/bots.txt"
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "BlocklistdeBots",
        "description": "All IP addresses which have been reported within the last 48 hours as having run attacks attacks on the RFI-Attacks, REG-Bots, IRC-Bots or BadBots (BadBots = he has posted a Spam-Comment on a open Forum or Wiki).",
    }

    def run(self):
        response = self._make_request(self._SOURCE)
        if response:
            data = response.text
            for item in data.split("\n"):
                self.analyze(item)

    def analyze(self, item):
        blocklistde.save_address(self, item, ["blocklist", "bots"])


taskmanager.TaskManager.register_task(BlocklistdeBots)
