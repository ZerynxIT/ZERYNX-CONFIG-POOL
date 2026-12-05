# ZERYNX CONFIG POOL

Automated public configuration collector and validator. Runs on GitHub Actions every 15 minutes using public source feeds; no VPS or Cloudflare Worker is required.

## One subscription link

`https://raw.githubusercontent.com/ZerynxIT/ZERYNX-CONFIG-POOL/main/output/ZERYNX-CONFIG.txt`

- `output/ZERYNX-CONFIG.txt` — the single universal subscription.
- `output/status.json` — run health and probe statistics.

## Pipeline

1. Fetch enabled public sources concurrently, with bounded response sizes, timeouts, retries and per-source error isolation.
2. Extract supported share links, decode Base64 feeds, convert Clash YAML and sing-box JSON, normalize and deduplicate endpoint identities.
3. Rotate a 10,000-candidate source-balanced preflight window each run. TCP endpoints are ranked by handshake latency; UDP-based Hysteria/TUIC nodes skip TCP preflight and proceed to real sing-box validation.
4. Deep-test up to 3,000 eligible candidates per run through isolated sing-box proxy instances, with three independent HTTPS requests across Cloudflare, Google and gstatic destinations. A node must succeed on at least two of three rounds.
5. Reject nodes whose median successful HTTPS request latency is 2,000 ms or higher. Rank 3/3 nodes ahead of 2/3 nodes, then by median latency and jitter.
6. Publish up to 400 validated nodes in one universal file. If fewer than 50 pass, preserve the last successful subscription rather than replacing it with a weak or undersized pool.
7. Revalidate a rotating sample of previous known-good nodes with a separate timeout budget, so stale entries cannot starve fresh candidates.

## Probe quality and measurement

The engine measures real HTTPS request latency through each proxy, not just whether a port is open. TCP preflight is only a cheap filter; it is never counted as a successful proxy ping. Hysteria/Hysteria2/TUIC skip the TCP-only preflight and are checked using their actual sing-box proxy path.

The latency shown in `status.json` is measured from the GitHub Actions runner. It is not ICMP ping and cannot guarantee the same latency from every phone, ISP or country. The final client-side test is still the user's VPN app. Public third-party nodes may expire or disappear at any time.

## Refresh schedule

GitHub Actions requests a refresh every 15 minutes at minutes 7, 22, 37 and 52 UTC. Runs have a 14-minute timeout and a single concurrency group. GitHub cron is best-effort, so exact start times can be delayed by GitHub. Manual refresh is available under **Actions → ZERYNX Pool Update → Run workflow**.

The workflow uses the repository's default `GITHUB_TOKEN` with Contents write permission; no external secrets are required. Failed attempts do not suppress the next scheduled refresh, and failed/undersized runs preserve the last successful subscription.

## Protocol support

Supported share-link families include VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, AnyTLS, ShadowTLS, Snell, SSH, SOCKS and HTTP(S), subject to sing-box support and available URI metadata. Unsupported or incomplete entries are skipped.

## Source catalog

See `sources/sources.json`. Several feeds may contain the same configurations, so 100+ sources do not mean 100+ independent pools. All unique candidate endpoints are deduplicated before testing. Source errors and per-source test outcomes are recorded in `output/status.json`.

## Important

Only public sources whose terms permit redistribution should be enabled. This repository republishes selected public configurations for lawful testing; use responsibly.
