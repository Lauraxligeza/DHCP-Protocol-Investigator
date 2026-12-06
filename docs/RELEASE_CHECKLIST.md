# Release candidate checklist

## Verified in packaging environment

- TypeScript strict compilation and included browser assets.
- 1,045 Python tests passing, including 29 new offline evidence, PCAP and API tests.
- Existing mock-based namespace, packet and lifecycle tests preserved.
- Rust-dependent tests excluded explicitly because a fresh Rust build is unavailable. The uploaded compiled executable was deliberately not reused.
- API success path tested with a mocked Rust response; this is not full end-to-end Rust verification.
- Source archive excludes local reports, Git metadata, virtual environment, build output, caches and backups.
- Original lab CLI and Rust implementation retained (Rust test fixture MACs anonymized); new cross-transaction lease analysis implemented in Python.

## Verify on your Linux machine before publication

- [ ] Install requirements in a fresh virtual environment.
- [ ] Build Rust using `cargo build --release --locked --manifest-path rust/Cargo.toml`.
- [ ] Run all 1,052 Python tests without sudo; run the 147 Rust tests and Clippy.
- [ ] Launch the API as a normal user and load the synthetic demo.
- [ ] Inspect transaction detail, inferred lease warnings, relay information, pool range coverage, packet replay and JSON export.
- [ ] Import a fresh authorized lab JSON report and classic PCAP; confirm timings and evidence match tcpdump.
- [ ] Confirm no capture/report files are included in Git, and do not publish the original ZIP.
- [ ] Review dependency advisories and select a repository license.

## Known limitations / deferred features

No React dependency (TypeScript DOM interface instead); no persistent SQLite history; no PCAPNG, DHCPv6 or active web-based experiments. Pool exhaustion cannot be established from partial captures. Client identifiers, complete option overload, relay topology and real connectivity checks are not fully reconstructed. Incident replay uses imported observations rather than a persistent incident database. No independent live namespace test, fresh Rust compilation, full dependency vulnerability scan or penetration test was possible in the packaging environment. Treat this as a release candidate until the local checklist passes.

Browser automation was attempted but the container browser policy blocked localhost navigation (`ERR_BLOCKED_BY_ADMINISTRATOR`). The browser runtime and visual layout require the local smoke test above; compilation and API asset serving were verified.
