# ZERYNX CONFIG POOL

Automated public configuration collector and validator. Runs on GitHub Actions every 15 minutes; no Pages, Worker, VPS, or dashboard is required.

## Output

- `output/ZERYNX-CONFIG.txt` — public subscription-style output
- `output/status.json` — run health and counts (never includes credentials)

Raw output URL:
`https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG.txt`

## Pipeline

1. Fetch enabled public sources with bounded timeouts and retries.
2. Extract supported URI configurations and decode base64 subscription feeds.
3. Validate syntax and deduplicate endpoint identities.
4. Test each candidate through sing-box using a local SOCKS inbound and a small HTTPS probe.
5. Keep candidates with measured proxy request latency below 2000 ms.
6. Select an adaptive pool of 50–200, apply ZERYNX naming, and atomically publish.
7. Preserve the last known-good output if collection, validation, or publishing prerequisites fail.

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
