"""On-demand Nano (XNO) wallet lookup through a Nano node RPC."""

import hashlib

import requests

from core import taskmanager
from core.config.config import yeti_config
from core.schemas import task
from core.schemas.observable import Observable, ObservableType
from core.schemas.observables import wallet

DEFAULT_NODE_URL = "https://node.somenano.com/proxy"
HISTORY_ROWS = 25
ALPHABET = "13456789abcdefghijkmnopqrstuwxyz"
PREFIXES = ("nano_", "xrb_")
COINS = {
    "xno": "XNO",
    "nano": "XNO",
    "xrb": "XNO",
}


def is_address(value) -> bool:
    """Whether a value is a Nano address with a valid BLAKE2b checksum."""
    if not isinstance(value, str) or not value.isascii():
        return False
    prefix = next((p for p in PREFIXES if value.startswith(p)), None)
    if prefix is None:
        return False
    body = value[len(prefix) :]
    if len(body) != 60 or body[0] not in "13":
        return False
    if any(char not in ALPHABET for char in body):
        return False
    bits = "".join(f"{ALPHABET.index(char):05b}" for char in body)
    public_key = int(bits[4:260], 2).to_bytes(32, "big")
    checksum = int(bits[260:], 2).to_bytes(5, "big")
    digest = hashlib.blake2b(public_key, digest_size=5).digest()
    return digest[::-1] == checksum


def node_url() -> str:
    """The configured node RPC URL, or the public default."""
    configured = yeti_config.get("nano", "node_url")
    return (configured or DEFAULT_NODE_URL).strip() or DEFAULT_NODE_URL


def rpc(action: str, **params) -> dict:
    """Calls a Nano node RPC action and returns its answer."""
    headers = {"Accept": "application/json"}
    try:
        response = requests.post(
            node_url(),
            json={"action": action, **params},
            headers=headers,
            proxies=yeti_config.get("proxy"),
            timeout=15,
            allow_redirects=False,
        )
    except requests.RequestException:
        raise RuntimeError("Nano node request failed or timed out.") from None
    if response.status_code != 200:
        raise RuntimeError(f"Nano node returned HTTP {response.status_code}.")
    try:
        payload = response.json()
    except ValueError:
        raise RuntimeError("Nano node returned invalid JSON.") from None
    if not isinstance(payload, dict):
        raise RuntimeError("Nano node returned an invalid answer.")
    if "error" in payload:
        raise RuntimeError(f"Nano node returned an error: {payload['error']}")
    return payload


def _field(data: dict, key: str):
    """data[key], or a clear error when the node's answer lacks it."""
    try:
        return data[key]
    except (KeyError, TypeError):
        raise RuntimeError(f"Nano node's answer has no {key!r} field.") from None


def _raw(data: dict, key: str) -> str:
    """A raw amount as a decimal string; never a float."""
    value = _field(data, key)
    if not isinstance(value, str) or not value.isdigit():
        raise RuntimeError(f"Nano node's {key!r} is not a raw amount.")
    return value


def parse_wallet(observable: Observable) -> tuple[str | None, str]:
    """The network named by the wallet's coin (None if none) and its address."""
    coin = getattr(observable, "coin", None)
    address = getattr(observable, "address", None)
    if not address:
        # "<coin>:<address>", "<coin>/<address>" or just the address
        value = observable.value.strip()
        for separator in (":", "/"):
            if separator in value:
                coin, address = value.split(separator, 1)
                break
        else:
            address = value
    address = address.strip()
    if not is_address(address):
        raise ValueError(f"{address!r} is not a Nano address.")
    if coin and coin.strip():
        network = COINS.get(coin.strip().lower())
        if network is None:
            raise ValueError(f"The Nano task looks up XNO wallets, not {coin}.")
        return network, address
    return None, address


def _recent_blocks(history: dict) -> list[dict]:
    blocks = history.get("history") or []
    if not isinstance(blocks, list):
        raise RuntimeError("Nano node returned an invalid history.")
    recent = []
    for entry in blocks:
        if not isinstance(entry, dict):
            raise RuntimeError("Nano node returned an invalid history block.")
        recent.append(
            {
                "type": entry.get("type"),
                "account": entry.get("account"),
                "amount": entry.get("amount"),
                "hash": entry.get("hash"),
                "height": entry.get("height"),
                "confirmed": entry.get("confirmed") is True
                or entry.get("confirmed") == "true",
            }
        )
    return recent


def lookup(network: str | None, address: str) -> dict:
    """The node's balance, receivable, representative and recent blocks."""
    if network is None:
        network = "XNO"
    elif network != "XNO":
        raise ValueError(f"The Nano task looks up XNO wallets, not {network}.")
    try:
        info = rpc("account_info", account=address)
    except RuntimeError as error:
        # An address that was sent XNO but never received a block has no
        # account yet; account_balance still reports what is waiting for it.
        if "Account not found" not in str(error):
            raise
        info = None
    balances = rpc("account_balance", account=address)
    # Some nodes answer account_history with an error for an unopened account.
    history = (
        rpc("account_history", account=address, count=HISTORY_ROWS)
        if info is not None
        else {}
    )
    return {
        "network": network,
        "address": address,
        "balance": _raw(balances, "balance"),
        "receivable": _raw(balances, "receivable"),
        "frontier": _field(info, "frontier") if info is not None else None,
        "representative": (
            _field(info, "representative") if info is not None else None
        ),
        "recent_blocks": _recent_blocks(history),
    }


class NanoWallet(task.OneShotTask):
    _defaults = {
        "group": "Nano",
        "name": "Nano Wallet",
        "description": "Look up an XNO (Nano) wallet's balance, receivable, "
        "representative and recent blocks through a Nano node.",
    }
    acts_on: list[ObservableType] = [ObservableType.wallet]

    def each(self, observable: Observable):
        network, address = parse_wallet(observable)
        report = lookup(network, address)
        observable.add_context("Nano", report, overwrite=True)


taskmanager.TaskManager.register_task(NanoWallet)
