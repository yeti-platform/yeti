from datetime import timedelta
from typing import ClassVar

from core import taskmanager
from core.schemas import task
from plugins.feeds.public import blocklistde


class BlocklistdeApache(task.FeedTask):
    _SOURCE: ClassVar["str"] = "https://lists.blocklist.de/lists/apache.txt"
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "BlocklistdeApache",
        "description": "All IP addresses which have been reported within the last 48 hours as having run attacks on the service Apache, Apache-DDOS, RFI-Attacks.",
    }

    def run(self):
        response = self._make_request(self._SOURCE)
        if response:
            data = response.text
            for item in data.split("\n"):
                self.analyze(item)

    def analyze(self, item):
        blocklistde.save_address(self, item, ["blocklist", "apache"])


taskmanager.TaskManager.register_task(BlocklistdeApache)
