"""On-demand VPN, Tor and relay lookup of an IP address with VPNDetection."""

import ipaddress

import requests

from core import taskmanager
from core.config.config import yeti_config
from core.schemas import task
from core.schemas.observable import Observable, ObservableType

API_URL = "https://api.vpndetection.io"


def fetch_answer(address: str) -> dict:
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("VPNDetection only knows public IP addresses.")
    headers = {"Accept": "application/json"}
    api_key = yeti_config.get("vpndetection", "api_key")
    if api_key:
        headers["X-Api-Key"] = api_key
    try:
        response = requests.get(
            f"{API_URL}/{address}",
            headers=headers,
            proxies=yeti_config.get("proxy"),
            timeout=30,
            # requests keeps custom headers when it follows a redirect to another host.
            allow_redirects=False,
        )
    except requests.RequestException:
        # The exception may hold the request, and the key with it.
        raise RuntimeError("VPNDetection request failed or timed out.") from None
    if response.status_code != 200:
        if response.status_code in (401, 403):
            message = "VPNDetection refused the key; check api_key."
        elif response.status_code == 429:
            message = "VPNDetection quota or rate limit reached."
        else:
            message = f"VPNDetection returned HTTP {response.status_code}."
        raise RuntimeError(message)
    try:
        answer = response.json()
    except ValueError:
        raise RuntimeError("VPNDetection returned invalid JSON.") from None
    if not isinstance(answer, dict) or "ip" not in answer:
        raise RuntimeError("VPNDetection returned an invalid answer.")
    return answer


class VPNDetectionLookup(task.OneShotTask):
    _defaults = {
        "group": "VPNDetection",
        "name": "VPNDetection Lookup",
        "description": "Look up whether an IP address is a VPN, Tor or a relay.",
    }
    acts_on: list[ObservableType] = [ObservableType.ipv4, ObservableType.ipv6]

    def each(self, observable: Observable):
        answer = fetch_answer(observable.value)
        # The API leaves out a flag that the key's plan does not answer. That means
        # nobody checked, so it is listed here instead of being read as "no".
        not_checked = [
            flag for flag in ("is_vpn", "is_tor", "is_relay") if flag not in answer
        ]
        observable.add_context(
            "VPNDetection",
            {
                "report_url": f"https://vpndetection.io/{observable.value}",
                "not_checked": not_checked,
                "answer": answer,
            },
            overwrite=True,
        )


taskmanager.TaskManager.register_task(VPNDetectionLookup)
