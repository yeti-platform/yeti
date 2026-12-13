from datetime import timedelta
from typing import ClassVar

from core import taskmanager
from core.schemas import task
from plugins.feeds.public import blocklistde


class BlocklistdeAll(task.FeedTask):
    _SOURCE: ClassVar["str"] = "https://lists.blocklist.de/lists/all.txt"
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "BlocklistdeAll",
        "description": "All IP addresses that have attacked one of our customers/servers in the last 48 hours. It's not recommended to use this feed due to the lesser amount of contextual information, it's better to use each blocklist.de feed separately.",
    }

    def run(self):
        response = self._make_request(self._SOURCE)
        if response:
            data = response.text
            for item in data.split("\n"):
                self.analyze(item)

    def analyze(self, item):
        blocklistde.save_address(self, item, ["blocklist"])


taskmanager.TaskManager.register_task(BlocklistdeAll)
