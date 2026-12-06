# Security and privacy boundaries

## Supported deployment

Normal-user localhost application on Linux; the launcher binds to 127.0.0.1:8765 and disables proxy headers. Root execution is rejected by the launcher, API lifespan and Rust bridge. Host and peer checks, same-origin request checks, a custom POST header, no CORS, restrictive CSP, no external assets, no-store responses and size/concurrency limits reduce local-browser attack surface. This is not a multi-tenant authentication system, a sandbox for hostile parsers or an Internet-facing service. A local process with access to the user's account can still interact with the service and files. Do not use a reverse proxy, expose the port, or run it as a service with elevated privileges.

The optional lab is a separate, explicitly privileged CLI. It checks the dedicated bridge's exact membership, veth peer relationships, namespace identity, expected addressing and server socket ownership. These checks reduce accidental exposure but cannot defend against a malicious root user or concurrent privileged topology changes. Use reviewed code in a dedicated VM. Never run source or a virtual environment obtained from an untrusted repository as root. The lab has no HTTP control surface.

## Import threat model

JSON inputs are size-limited, reject duplicate keys and non-finite numbers, validate counters, and retain only recognized fields. Classic PCAP headers and frame sizes are checked before decoding with Scapy; unsupported link types and malformed input are rejected or counted as decode errors. The parser is not formally verified or fuzzed; treat captures from unknown sources as untrusted and inspect in a disposable VM. No raw imported filenames are used as server filesystem paths. The UI renders strings using textContent rather than injecting HTML. No imported bytes are written to disk by the API; results are held in memory and can be downloaded by the user. Rust receives normalized packet JSON, not capture paths or shell arguments.

## Before publishing

- Publish the clean source tree, not the original development directory or archive.
- Never publish raw PCAPs, diagnostic output, logs, lease files, .env files, private keys, internal device names, network topology screenshots or real device identifiers without explicit permission.
- Synthetic fixtures use documentation IPv4 ranges and locally administered placeholder MACs; test fixture MACs copied from the original laboratory have been replaced with placeholders. The fixed 10.99.0.0/24 lab configuration is intentionally retained.
- .gitignore helps prevent future accidental commits but cannot remove already tracked or previously published files. If uploading into an existing repository, inspect its history and tracked files separately.
- No license was chosen on the owner's behalf. Select a license if you intend to grant redistribution rights.
- Keep dependencies current and review advisories before publishing. The Python dependency ranges are not a fully locked or audited supply chain; Cargo.lock is included. No live advisory scan, formal pentest or complete dependency audit was performed during packaging.

## Reporting limitations

Lease overlap is inferred from ACK evidence, not proof of an IP conflict. A pool coverage percentage is not actual server occupancy. A missing packet is not proof that it was never sent. A zero-millisecond latency can reflect timestamp resolution. Relay indicators do not reconstruct the network topology. Findings are not a determination of malicious intent.
