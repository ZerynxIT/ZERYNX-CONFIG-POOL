# ZERYNX CONFIG POOL

Automated public configuration collector and validator. Runs on GitHub Actions every 15 minutes across 100 enabled public source feeds; no Pages, Worker, VPS, or dashboard is required.

## Output

- `output/ZERYNX-CONFIG.txt` — public subscription-style output
- `output/status.json` — run health and counts (never includes credentials)

Raw output URL:
`https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG.txt`

## Pipeline

1. Fetch 100 enabled public sources with bounded response sizes and a 10-second read timeout; failed sources are isolated.
2. Extract common share-link protocols, recursively decode Base64 feeds, and convert Clash YAML plus sing-box JSON outbound lists into portable share links.
3. Validate supported protocol syntax, convert proxy objects, and deduplicate endpoint identities.
4. Test candidates concurrently through isolated sing-box SOCKS instances (12 probe workers to reduce runner contention).
5. Run up to three independent HTTPS probe rounds against Cloudflare, Google and gstatic destinations, with one fallback destination for fast non-timeout failures.
6. Require at least two successful rounds, rank by median latency, then reliability and jitter, and keep only results strictly below 2000 ms.
7. Balance candidate intake across sources so high-volume feeds cannot starve smaller feeds; select the fastest adaptive pool of 50–200.
8. Apply ZERYNX naming, validate output integrity, and atomically publish while preserving the previous known-good pool on failure.

## Format and protocol support

The parser accepts plain-text URI feeds, Base64-wrapped subscriptions, Clash YAML `proxies` lists, and sing-box JSON `outbounds` for protocols that can be represented as portable share links. Supported share-link families include VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, AnyTLS, ShadowTLS, Snell, SSH, SOCKS and HTTP(S). Unsupported or non-portable objects are skipped rather than published as broken links.

## Probe quality

The engine uses sing-box 1.14 and three independent real HTTPS request rounds, rotating across Google and Cloudflare probe endpoints. TCP preflight is used only for TCP-based protocols; Hysteria and TUIC are tested through their actual UDP-based proxy path. A node must pass at least two rounds. Selection is based on median successful latency; ties prefer more successful rounds and lower jitter. The probe pool is concurrency-limited and source intake is round-robin balanced.

## Important measurement note

The recorded latency is an HTTPS request through the proxy from the GitHub Actions runner. It is not ICMP ping and is not a guarantee of latency from every user's network. Results depend on the runner's region and network. Configurations are public third-party endpoints; use only for lawful testing. The engine does not send personal traffic through them.

## Run

The scheduled workflow runs every 15 minutes. You can also use **Actions → ZERYNX Pool Update → Run workflow**.

The workflow requires the default `GITHUB_TOKEN` with repository Contents write permission. No secrets are needed.

## Safety and reliability

- No source can make the workflow execute downloaded code.
- Source fetches have size limits, timeouts, retries, HTML-entity normalization, and per-source error isolation.\n- Probe health counters distinguish timeouts and invalid configurations from reachable but over-limit (slow) proxies.
- Tests are concurrency-limited and time-bounded.
- A failed run never overwrites a previous valid output.
- Logs avoid printing full configuration URIs and credentials.

## Sources

See `sources/sources.json`. Enable only public sources whose terms permit redistribution. This repository republishes selected public configurations, which may change or disappear without notice.


## Import links for mobile clients

Use the raw subscription URL that matches your app; each file contains only validated share links for protocols supported by that app's importer.

- NPV Tunnel: https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG-NPV-TUNNEL.txt
- V2Box: https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG-V2BOX.txt
- v2rayNG: https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG-V2RAYNG.txt
- Full collected share-link pool: https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG.txt

Add the matching URL as a subscription in the client. A client-specific list avoids showing entries the selected app cannot import.

## Timeout protection

Each workflow run has a hard budget of 20 actual ping/probe timeout events across TCP preflight and HTTPS proxy probes. A candidate is stopped after its first timed-out probe unless it has already passed the required two successful rounds; this prevents repeated waits against the same dead or filtered node. Once the budget is consumed, new timeout-prone probes stop. The engine prioritizes feeds marked with a lower `priority` value, then round-robins across source buckets. If at least 50 validated nodes remain, the run publishes the healthy pool; otherwise the previous known-good files are preserved. Connection-refused, invalid-config and startup errors are tracked separately and are not mislabeled as timeouts. Source-download failures are separately reported under `sources_errors` and are not part of the 20 ping-timeout budget.
