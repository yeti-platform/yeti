"""On-demand IsMalicious reputation enrichment, without automatic verdict tags."""

import base64
import binascii
from urllib.parse import urlencode

import requests

from core import taskmanager
from core.config.config import yeti_config
from core.schemas import task
from core.schemas.observable import Observable, ObservableType

API_URL = "https://api.ismalicious.com/check"

KEY_WITHOUT_SECRET = (
    "IsMalicious api_credential looks like an API key without its secret: set the"
    " X-API-KEY value from your IsMalicious account page, or set api_secret."
)


def _decoded_pair(value: str) -> tuple[str, str] | None:
    """The (key, secret) a standard Base64 value encodes, or None."""
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    key, sep, secret = decoded.partition(":")
    if sep and key.strip() and secret.strip():
        return key, secret
    return None


def build_credential(api_credential: str, api_secret: str | None = None) -> str:
    """The X-API-KEY value, Base64 of apiKey:apiSecret, from the configuration.

    api_credential is either that value, as shown on the IsMalicious account page,
    or the API key alone with its secret in api_secret. A key:secret pair in clear
    is encoded too. An API key without its secret is refused before any request:
    the API rejects it on every call.
    """
    api_credential = api_credential.strip()
    api_secret = (api_secret or "").strip()
    if _decoded_pair(api_credential):
        return api_credential
    if api_secret:
        if ":" in api_credential:
            raise RuntimeError(
                "IsMalicious api_credential must be the API key alone when"
                " api_secret is set."
            )
        pair = f"{api_credential}:{api_secret}"
    else:
        key, sep, secret = api_credential.partition(":")
        if not (sep and key.strip() and secret.strip()):
            raise RuntimeError(KEY_WITHOUT_SECRET)
        pair = api_credential
    return base64.b64encode(pair.encode("utf-8")).decode("ascii")


def _refusal_message(response) -> str | None:
    """The API's own explanation of a refusal (its JSON "message"), or None."""
    try:
        body = response.json()
    except ValueError:
        return None
    message = body.get("message") if isinstance(body, dict) else None
    if isinstance(message, str) and message.strip():
        return message.strip()
    return None


def fetch_report(indicator: str) -> dict:
    configured = yeti_config.get("ismalicious", "api_credential")
    if not configured:
        raise RuntimeError(
            "Configure IsMalicious api_credential (Base64 of apiKey:apiSecret)."
        )
    if not indicator.strip():
        raise ValueError("An indicator is required.")
    credential = build_credential(
        configured, yeti_config.get("ismalicious", "api_secret")
    )
    try:
        response = requests.get(
            API_URL,
            params={"query": indicator, "enrichment": "standard"},
            headers={"X-API-KEY": credential, "Accept": "application/json"},
            proxies=yeti_config.get("proxy"),
            timeout=30,
            allow_redirects=False,
        )
    except requests.RequestException:
        # Request exceptions may contain request details; do not log credentials.
        raise RuntimeError("IsMalicious request failed or timed out.") from None
    if response.status_code != 200:
        if response.status_code in (401, 403):
            message = "IsMalicious authentication failed; check api_credential."
            # The API says what is wrong with the credential, without echoing it.
            if explanation := _refusal_message(response):
                message = f"{message} {explanation}"
        elif response.status_code == 429:
            message = "IsMalicious quota or rate limit reached; retry later."
        else:
            message = f"IsMalicious returned HTTP {response.status_code}."
        raise RuntimeError(message)
    try:
        report = response.json()
    except ValueError:
        raise RuntimeError("IsMalicious returned invalid JSON.") from None
    if not isinstance(report, dict) or "error" in report:
        raise RuntimeError("IsMalicious returned an invalid report.")
    return report


class IsMaliciousReport(task.OneShotTask):
    _defaults = {
        "group": "IsMalicious",
        "name": "IsMalicious Report",
        "description": "Look up indicator reputation and evidence with IsMalicious.",
    }
    acts_on: list[ObservableType] = [
        ObservableType.ipv4,
        ObservableType.ipv6,
        ObservableType.hostname,
        ObservableType.url,
        ObservableType.md5,
        ObservableType.sha1,
        ObservableType.sha256,
    ]

    def each(self, observable: Observable):
        report = fetch_report(observable.value)
        observable.add_context(
            "IsMalicious",
            {
                "source": "IsMalicious",
                "report_url": "https://ismalicious.com/report?"
                + urlencode({"query": observable.value}),
                # Keep unknown hashes, delisting, contradictions, and provenance intact.
                "report": report,
            },
            overwrite=True,
        )


taskmanager.TaskManager.register_task(IsMaliciousReport)
