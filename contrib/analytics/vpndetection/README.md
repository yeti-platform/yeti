# VPNDetection lookup

The built-in `VPNDetectionLookup` one-shot task looks up an IPv4 or IPv6
observable and says whether the address is a VPN, a Tor node or a privacy
relay, with its country and network. The answer goes into the observable's
`VPNDetection` context. The task adds no tag, since plenty of ordinary people
use a VPN.

Each lookup sends the IP address to `api.vpndetection.io`, a third-party
service. Avoid running it on addresses you are not willing to disclose. Private
and reserved addresses are refused before anything is sent. Repeated lookups
replace the previous `VPNDetection` context and leave other sources' context
intact.

[Sign up](https://app.vpndetection.io/auth/signup) for a free key, with no
card, and set it in the task worker's environment:

```text
YETI_VPNDETECTION_API_KEY=<API key>
```

Alternatively, set `api_key` under `[vpndetection]` in `yeti.conf`. Restart the
task workers, then run **VPNDetection Lookup** from an address's one-shot
actions. Each lookup counts toward the key's quota.

## Reading the answer

- `answer.is_relay` is iCloud Private Relay, Cloudflare WARP or a company's web
  gateway, and `answer.relay.provider_name` says which. These are ordinary
  users, so look at it before the other two.
- `answer.is_tor` is any Tor relay, not exit nodes alone.
- `answer.is_vpn` is a VPN server.
- `not_checked` lists the flags among those three that the API left out. It means
  that nobody looked, never "no".
- A key on a paid plan also gets proxies, hosting networks and which VPN service
  it is, in the same `answer`.

The answer describes the address on the day of the lookup, so an old log line
may have been somebody else's.

Requests use verified TLS, a 30-second timeout and no redirects, and the
existing Yeti HTTP/HTTPS proxy configuration applies. When a lookup fails, the
task fails with the reason and leaves the existing context unchanged.

API reference: <https://docs.vpndetection.io/api>. Terms and privacy:
<https://vpndetection.io/terms> and <https://vpndetection.io/privacy>.
