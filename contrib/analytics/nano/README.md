# Nano wallet enrichment

The built-in `NanoWallet` one-shot task looks up a `wallet` observable on a
[Nano](https://docs.nano.org/) node RPC. It attaches a `Nano` context to the
observable with:

- the account balance and receivable, in raw (1 XNO = 10^30 raw);
- the frontier block and representative;
- recent blocks from the account history, with type, account, amount, hash,
  height and whether the node reports them confirmed.

The address is checked before any request: `nano_` or legacy `xrb_` followed by
60 Nano base32 characters, with the BLAKE2b checksum of the public key. A
wallet's `coin` (`xno`, `nano` or `xrb`) or a `<coin>:<address>` /
`<coin>/<address>` value selects Nano; a bare address is accepted too. The task
does not tag observables, and repeated lookups replace the previous `Nano`
context.

Each lookup sends the address to the configured node, a third-party service.
Avoid running it on addresses you are not willing to disclose.

The node URL defaults to the public node `https://node.somenano.com/proxy`. Set another
node as `node_url` under `[nano]` in `yeti.conf`, or with
`YETI_NANO_NODE_URL` in the task worker's environment. No API key is needed.

Requests are JSON over HTTP POST with the RPC `action` field, a 15-second
timeout, no redirects and the Yeti proxy configuration. Transport, HTTP,
malformed-answer and RPC errors leave existing context unchanged and fail the
task. No automatic retries are made.

Actions used: `account_info`, `account_balance` and `account_history`. API
reference: <https://docs.nano.org/commands/rpc-protocol/>.
