"""Saves the addresses of blocklist.de's lists.

The lists hold IPv4 and IPv6 addresses, one per line. The observable models
don't check their value when they are built, so each address is saved with the
model of its own version.
"""

import ipaddress
import logging

from core.schemas import task
from core.schemas.observables import ipv4, ipv6


def save_address(feed: task.FeedTask, line: str, tags: list[str]) -> None:
    """Saves the address on ``line`` as an ipv4 or ipv6 observable, with the
    feed's context and ``tags``.

    A blank line is skipped, and so is a line that isn't an IP address, with a
    warning.
    """
    value = line.strip()
    if not value:
        return
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        logging.warning(f"{feed.name}: skipping a line that is not an IP address")
        return
    model = ipv6.IPv6 if address.version == 6 else ipv4.IPv4
    obs = model(value=value).save()
    obs.add_context(feed.name, {"source": feed.name})
    obs.tag(tags)
