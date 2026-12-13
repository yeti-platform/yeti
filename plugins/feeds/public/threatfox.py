from datetime import timedelta
from typing import ClassVar

import pandas as pd

from core import taskmanager
from core.schemas import task
from core.schemas.observables import hostname, ipv4, md5, sha1, sha256, url
from plugins.feeds.public import abusech

# The observable for each ioc_type of the export; other types are skipped.
OBSERVABLES = {
    "domain": hostname.Hostname,
    "ip:port": ipv4.IPv4,
    "md5_hash": md5.MD5,
    "sha1_hash": sha1.SHA1,
    "sha256_hash": sha256.SHA256,
    "url": url.Url,
}


class ThreatFox(task.FeedTask):
    _defaults = {
        "frequency": timedelta(hours=1),
        "name": "ThreatFox",
        "description": "This feed contains malware hashes and network IOCs",
    }
    _SOURCE: ClassVar["str"] = (
        "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/recent.json"
    )

    def run(self):
        r = abusech.fetch_export(self, self._SOURCE, sort=False)
        if not r:
            return

        data = r.json()

        values = [r[0] for r in data.values()]

        df = pd.DataFrame(values)

        df["first_seen_utc"] = pd.to_datetime(df["first_seen_utc"])
        df["last_seen_utc"] = pd.to_datetime(df["last_seen_utc"])

        df = self._filter_observables_by_time(df, "first_seen_utc")
        df["last_seen_utc"] = df["last_seen_utc"].replace(pd.NaT, False)
        for _, line in df.iterrows():
            self.analyze(line)

    def analyze(self, item):
        first_seen = item["first_seen_utc"]
        ioc_value = item["ioc_value"]
        ioc_type = item["ioc_type"]
        threat_type = item["threat_type"]
        malware_alias = item["malware_alias"]
        malware_printable = item["malware_printable"]
        last_seen_utc = item["last_seen_utc"]
        confidence_level = item["confidence_level"]
        reference = item["reference"]
        reporter = item["reporter"]
        tags = []

        context = {"source": self.name}
        context["first_seen"] = first_seen

        if reference:
            context["reference"] = reference
        else:
            context["reference"] = "Unknown"

        if reporter:
            context["reporter"] = reporter
        else:
            context["reporter"] = "Unknown"

        if threat_type:
            context["threat_type"] = threat_type

        if item["tags"]:
            tags.extend(item["tags"].split(","))

        if malware_printable:
            tags.append(malware_printable)

        if malware_alias:
            context["malware_alias"] = malware_alias

        if last_seen_utc:
            context["last_seen_utc"] = last_seen_utc

        if confidence_level:
            context["confidence_level"] = confidence_level

        if ioc_type in OBSERVABLES:
            value = ioc_value
            if ioc_type == "ip:port":
                value, port = ioc_value.rsplit(":", 1)
                context["port"] = port
            obs = OBSERVABLES[ioc_type](value=value).save()
            obs.add_context(self.name, context)
            if malware_alias:
                tags.extend(malware_alias.split(","))
            tags.append(malware_printable)
            obs.tag(tags)


taskmanager.TaskManager.register_task(ThreatFox)
