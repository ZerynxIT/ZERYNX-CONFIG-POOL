# ZERYNX CONFIG POOL

Automated public configuration collector and validator. Runs on GitHub Actions every 15 minutes across more than 100 enabled public source feeds (and growing as quality feeds are verified); no Pages, Worker, VPS, or dashboard is required.

## Output

- `output/ZERYNX-CONFIG.txt` — public subscription-style output
- `output/status.json` — run health and counts (never includes credentials)

Raw output URL:
`https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG.txt`

## Pipeline

1. Fetch all enabled, unique public source feeds concurrently (up to 32 source workers) with bounded response sizes and a 15-second read timeout; failed sources are isolated.
2. Extract common share-link protocols, recursively decode Base64 feeds, and convert Clash YAML plus sing-box JSON outbound lists into portable share links.
3. Validate supported protocol syntax, convert proxy objects, and deduplicate endpoint identities.
4. Preflight a rotating window of up to 6,000 source-balanced candidates per run with a short 450 ms TCP reachability screen using up to 96 workers; the cursor advances across runs so large feeds are fully covered over time. UDP protocols are kept for sing-box testing and unreachable TCP endpoints are removed before the HTTPS timeout budget is used.
5. Run five independent HTTPS probe rounds against Cloudflare, Google and gstatic destinations; require at least three successful rounds; a timeout fails only that round, and the remaining rounds still run.
6. Require at least four successful rounds out of five with zero HTTPS timeouts, rank by median latency, then reliability and jitter, and keep only results strictly below 2000 ms.
7. Round-robin every unique candidate from every enabled source without a per-source truncation; publish a minimum of 50 and a maximum of 200 verified configurations; if fewer than 50 pass, fail the run and preserve the previous subscription instead of publishing an undersized list.
8. Apply ZERYNX naming, validate output integrity, and atomically publish while preserving the previous known-good pool on failure.

## Format and protocol support

The parser accepts plain-text URI feeds, Base64-wrapped subscriptions, Clash YAML `proxies` lists, and sing-box JSON `outbounds` for protocols that can be represented as portable share links. Supported share-link families include VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, AnyTLS, ShadowTLS, Snell, SSH, SOCKS and HTTP(S). Unsupported or non-portable objects are skipped rather than published as broken links.

## Probe quality

The engine uses a fast TCP reachability/handshake-latency preflight across all collected candidates, then tests survivors through isolated sing-box SOCKS proxies. It runs five independent real HTTPS request rounds, rotating across Cloudflare, Google and gstatic probe endpoints. Hysteria and TUIC skip TCP preflight and are tested through their actual UDP-based proxy path. A node must pass at least three of five rounds. A timed-out request counts as one failed round; the node is not discarded if it still reaches three successful rounds. The timed-out request itself is not retried. The published pool is strictly capped at 2000 ms and contains 50–200 nodes; runs with fewer than 50 validated nodes do not replace the last published subscription. Selection is based on median successful latency; ties prefer more successful rounds and lower jitter. The probe pool is concurrency-limited and source intake is round-robin balanced. Full validation rotates across the complete preflighted candidate pool between scheduled runs so lower-priority sources are not starved by the timeout budget.

## Important measurement note

The recorded latency is an HTTPS request through the proxy from the GitHub Actions runner. It is not ICMP ping and is not a guarantee of latency from every user's network. Results depend on the runner's region and network. Configurations are public third-party endpoints; use only for lawful testing. The engine does not send personal traffic through them.

## Run

The workflow is scheduled every 15 minutes and checks freshness before starting; GitHub Actions schedules are best-effort, so exact wall-clock starts cannot be guaranteed. A 14-minute job limit and a single concurrency group prevent overlapping publishers; a queued check re-reads the latest published timestamp before doing work. Manual **Actions → ZERYNX Pool Update → Run workflow** always forces a refresh. GitHub Actions schedules are best-effort, so exact wall-clock starts cannot be guaranteed. A 14-minute job limit and a single concurrency group prevent overlapping publishers; a queued check re-reads the latest published timestamp before doing work. Manual **Actions → ZERYNX Pool Update → Run workflow** always forces a refresh.

The workflow requires the default `GITHUB_TOKEN` with repository Contents write permission. No secrets are needed. Freshly collected source candidates receive first priority for the HTTPS probe budget; previous published nodes are only rechecked if the fresh pool is still below the minimum. Fatal Python exceptions are recorded in `output/status.json`, while the previous validated subscription remains untouched.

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


## Barry-Far source integration

The pool now uses Barry-Far's two aggregate subscription feeds as active inputs:
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_base64_Sub.txt

All 57 subscription-file URLs present in the upstream repository tree (aggregate, split, protocol-specific and Base64 files) are registered in the `subscription_links` section of `sources/sources.json`. The two aggregate feeds are used for ingestion to avoid downloading dozens of overlapping split files on every 15-minute cycle. The individual subscription URLs remain catalogued for direct use and future source rotation.

Additional feeds now include morpheusadam's scored `best` bundle, SoliSpirit's Iran and Germany lists, ALIILAPRO's subscription, Barabama's merged list, Leon406/SubCrawler, looomix's all-protocol feed, mohammadaz2, two verified Au1rxx chunks, Nexus Nodes (all/light), and mrdevmohamed's aggregate and Base64 feeds. These were checked for live raw-file responses before activation; live proxy validation still determines what reaches the published subscription.

The collector URLs embedded in Barry-Far's `Files/app.py` were audited too. Any missing feeds were added to the source catalog; existing matching feeds were retained and prioritized. The catalog currently contains 137 source records: 127 active feeds and 10 known-invalid or unavailable feeds kept disabled for auditability. The active feeds are collected and validated, including the original collector feeds, Barry-Far, and additional independently maintained public aggregators. Duplicate URLs are rejected.

Quality-oriented feeds are active from [BIN Network's verified catalog](https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/all.txt), including its [VLESS](https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/vless.txt) and [Hysteria2](https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/hysteria2.txt) feeds. BIN publishes verification timestamps and an expiry manifest under CC BY 4.0 with attribution. [Qode's full speed-sorted live-node list](https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_full.txt) and curated node list are also included under its MIT repository licence. BIN Network attribution: [source repository](https://github.com/BIN-Network/Free-VPN-Configs).

Ten upstream feeds that returned 404 errors were disabled and replaced with verified Barry-Far subscription files and BIN protocol feeds. They remain catalogued as inactive records where useful for auditability.

## Timeout protection

Each workflow run has a hard budget of 50 actual HTTPS-through-proxy probe timeout events. TCP preflight is a separate, fast reachability filter: no-response results are counted under `preflight_no_response` and do not consume the HTTPS timeout budget. Each candidate can use up to five independent HTTPS rounds and must pass at least four. Any HTTPS timeout rejects that candidate immediately, so the engine never spends more timeout attempts retrying the same dead node. The probe timeout is 2.5 seconds, allowing the full configured 2000 ms latency threshold plus connection overhead. The budget reserves capacity for in-flight requests, so concurrent probes cannot exceed the configured ceiling. Once the budget is consumed, new HTTPS probes stop. All unique candidates are ingested with no per-source or global candidate truncation and round-robin tested by priority tier. The previous known-good pool is rechecked first, then fresh candidates use the same shared timeout budget. Candidate work is submitted in bounded waves so candidates skipped after budget exhaustion are not falsely reported as tested. A run publishes only when at least 50 independently validated nodes remain; otherwise the previous known-good files are preserved. Connection-refused, invalid-config and startup errors are tracked separately. Source-download failures are separately reported under `sources_errors` and are not part of the 50 HTTPS-probe-timeout budget.
