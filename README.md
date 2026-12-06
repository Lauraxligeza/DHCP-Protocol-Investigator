# DHCP Protocol Investigator

## Why DHCP?

My interest in DHCP started when I was working with enterprise printers. I became increasingly curious about what was happening behind the network configuration itself, particularly when a device wasn't receiving an IP address or ended up with an APIPA address.

Understanding the theory behind DHCP is one thing, but I wanted to be able to observe its behaviour, reproduce different scenarios and investigate the results myself.

I was particularly interested in a few questions:

- What actually happens between a Discover and an Offer?
- How does a client behave when it cannot renew its lease?
- What happens when an address is associated with more than one device?
- How much information about a network can we reconstruct from DHCP and ARP traffic?
- How do we distinguish an actual network problem from something that simply looks unusual?

Another project that became considerably bigger than I initially intended...

![Packet inspector](docs/images/packet-inspector.png)

*Packet inspection and replay using synthetic DHCP and ARP observations.*

## Building my own DHCP laboratory

Rather than experimenting on my existing network, I created a separate networking environment on Linux using network namespaces, virtual Ethernet interfaces, a bridge and dnsmasq.

The topology is relatively simple:

```mermaid
flowchart TD
    B["br-dhcp — Linux Bridge"]
    S["dhcp-srv — 10.99.0.1"]
    C1["client1"]
    C2["client2"]
    S --- B
    B --- C1
    B --- C2
```

The DHCP server operates within the `10.99.0.0/24` subnet, with an address pool ranging from `10.99.0.10` to `10.99.0.50`.

I deliberately configured a relatively short lease duration of 120 seconds, which made experimenting with different stages of the lease lifecycle considerably easier.

| Parameter | Value |
|---|---|
| Lease duration | 120 seconds |
| T1 — Renewal | 60 seconds |
| T2 — Rebinding | 105 seconds |
| Subnet mask | 255.255.255.0 |

Within this environment, I experimented with:

- Initial lease acquisition
- Lease renewal
- Rebinding
- DHCP rejection
- Lease expiration
- Lease release

![DHCP laboratory server logs](docs/images/dnsmasq-lab-log.png)

*Actual dnsmasq server logs from an isolated laboratory experiment. Client identifiers have been partially redacted.*

## Three seconds for an IP address?

One of the more interesting observations during development was a consistent Discover–Offer latency of approximately 3,000 ms.

Considering that the entire network was operating on my laptop, this seemed rather strange. My initial assumption was that something was wrong with the way I was capturing packets or calculating timestamps.

I changed the capture timeout from three to five seconds.

| Measurement | 3s capture timeout | 5s capture timeout |
|---|---:|---:|
| Discover → Offer | 3,006 ms | 3,005 ms |
| Request → ACK | 0 ms | 1 ms |
| Total transaction | 3,145 ms | 5,203 ms |

The Discover–Offer latency remained practically identical.

I then captured the traffic independently using tcpdump and found something rather interesting: three ARP requests were being transmitted by the server before it offered the IP address.

| Relative time | Observed event |
|---:|---|
| 0 ms | DHCP Discover |
| 0.347 ms | First ARP request |
| 1,022.428 ms | Second ARP request |
| 2,050.252 ms | Third ARP request |
| 3,005.280 ms | DHCP Offer |
| 5,123.449 ms | DHCP Request |
| 5,123.846 ms | DHCP ACK |

The server was checking whether the address it intended to offer was already occupied.

What initially appeared to be a problem with my implementation turned out to be expected server behaviour.

I particularly enjoyed this investigation because it demonstrated the difference between detecting unusual behaviour and actually understanding it. A high response time is not necessarily an indication of poor network performance.

## From individual packets to transactions

Capturing packets with Python and Scapy was only the first part of the project. I also wanted to reconstruct DHCP exchanges and understand the relationships between individual packets.

This is where I introduced Rust.

I wanted to explore how Python and Rust could work together in a networking application, while becoming more comfortable with Rust's type system, enums, pattern matching and state-based modelling.

Python is responsible for packet capture, normalization and laboratory management. The Rust engine processes normalized observations, groups packets by transaction identifiers and client MAC addresses, and generates structured transaction reports.

![Transaction explorer](docs/images/transaction-analysis.png)

*Exploring grouped DHCP transactions and their observed outcomes using synthetic data.*

The engine examines transaction outcomes, missing messages, observed DORA sequences, responding servers, address discrepancies and response latency.

Not every transaction necessarily contains a complete DORA sequence. A standalone Release, for example, should not automatically be interpreted as a failed address acquisition.

## Investigating lease behaviour

I also wanted to investigate what could be established about IP address allocation without having direct access to the DHCP server's lease database.

By analysing ACK messages, lease durations, client identifiers and subsequent Release observations, it is possible to infer lease windows and identify potentially conflicting address allocations.

![Lease windows](docs/images/lease-conflict.png)

*Lease windows inferred from synthetic DHCP observations.*

These are inferred lease windows rather than confirmed records from the server itself. An incomplete capture may produce an incomplete picture of the network.

## When DHCP and ARP disagree

Another question I wanted to investigate was whether combining DHCP and ARP observations could reveal inconsistencies that would not necessarily be apparent when analysing either protocol independently.

For example, what if an ARP sender claims an IP address that appears to be associated with another client's DHCP lease?

![Diagnostic findings](docs/images/findings_view.png)

*Synthetic demonstration of overlapping lease windows and an ARP lease mismatch.*

The application identifies evidence of:

- Overlapping lease windows within the same inferred scope
- Discrepancies between observed DHCP leases and ARP senders
- Changes in observed IP ownership
- Lease churn and observed pool coverage

These findings are indicators worth investigating, not definitive proof of an attack, an address conflict or DHCP pool exhaustion.

Proxy ARP, incomplete captures, network segmentation and other legitimate circumstances need to be considered before reaching a conclusion.

## DHCP beyond a single subnet

I wanted the analysis to account for some of the complexities introduced by DHCP relays and segmented networks.

The investigator therefore examines relay addresses (`giaddr`), observed VLAN tags, hop counts and DHCP Option 82 indicators where available.

It also extracts configuration evidence from ACK messages, including subnet masks, router addresses and DNS servers.

![Relay and options](docs/images/replay-and-options.png)

*Synthetic relay observations and ACK-derived configuration evidence.*

The presence of a router or DNS server address in a DHCP response does not establish that either service is actually reachable. That would require additional connectivity testing.

## Putting everything together

The project eventually evolved into an offline protocol analysis workstation.

I wanted the interface to resemble a technical investigation tool rather than a conventional dashboard, with the actual packet observations remaining the central focus.

The application supports JSON laboratory reports, PCAP imports, packet filtering, decoded protocol fields, chronological replay, transaction inspection and diagnostic report export.

The synthetic demonstration is included to make the application accessible without requiring users to configure the Linux laboratory.

### Architecture

```mermaid
flowchart TD
    A["Isolated Linux DHCP Laboratory"]
    B["Scapy Packet Capture"]
    C["PCAP / JSON Import"]
    D["Python Normalization and Validation"]
    E["Rust Transaction Engine"]
    F["Python Cross-Transaction Diagnostics"]
    G["FastAPI"]
    H["TypeScript Workstation"]

    A --> B
    B --> D
    C --> D
    D --> E
    D --> F
    E --> G
    F --> G
    G --> H
```

One important architectural decision was separating privileged laboratory operations from unprivileged analysis.

Packet capture and active laboratory experiments require elevated privileges. The diagnostic engine and web interface do not.

## Running the project

### Requirements

- Linux
- Python 3.10 or later
- Rust and Cargo
- dnsmasq and iproute2 for laboratory experiments
- tcpdump for independent packet verification

### Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Compile the Rust diagnostic engine:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

Launch the workstation without root privileges:

```bash
python -m python.api
```

Open `http://127.0.0.1:8765` and select **Load synthetic demo**.

The synthetic demo does not require active network experiments or root privileges.

### Laboratory analysis

Once the isolated laboratory topology has been configured, a diagnostic report can be generated using:

```bash
sudo .venv/bin/python -m python.laboratory.controller client1 \
    --timeout 5 --diagnostics > lab_report.json
```

Analyse the report independently, without root privileges:

```bash
python -m python.integration.diagnostic_runner lab_report.json
```

The generated JSON report can also be imported into the workstation.
Review the laboratory setup code before running it with elevated
privileges. A dedicated Linux virtual machine is recommended.

Initialize the isolated laboratory:

```bash
sudo .venv/bin/python -m python.laboratory.setup
```
## Testing

Testing became a rather substantial part of this project, particularly when working with lease state transitions, packet validation, namespace isolation and Python–Rust integration.

| Test suite | Passing tests |
|---|---:|
| Python | 1,052 |
| Rust | 147 |
| Total | 1,199 |

Run the Python tests:

```bash
python -m pytest tests/ -q
```

Run the Rust tests:

```bash
cargo test --manifest-path rust/Cargo.toml
```

Run Clippy:

```bash
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
```

The final local regression tests passed, with no Clippy warnings and two Python dependency deprecation warnings.

In addition to automated tests, I verified live laboratory behaviour using actual DHCP exchanges and independent packet captures.

## Security and limitations

Active DHCP experiments are restricted to the isolated laboratory. The web interface operates locally, without root privileges, and does not initiate active DHCP experiments.

The application is intended for educational purposes and authorised network investigations.

A few limitations are worth mentioning:

- Captured traffic may not represent the entire network.
- Inferred leases are not equivalent to the server's lease database.
- Observed pool coverage does not establish actual pool occupancy.
- Diagnostic findings do not constitute proof of malicious activity.
- Packet replay illustrates recorded observations rather than transmitting packets again.

Actual capture reports are not included in the repository. The demonstration uses synthetic network identifiers.

The project has undergone preliminary security checks, but has not been formally security audited.

## What I would investigate further

There are still several areas of DHCP that I would like to explore in more depth, particularly relay behaviour across multiple network segments, larger address pools, post-DHCP connectivity diagnostics and more complex lease conflicts.

I also became increasingly interested in the security implications of trusting network configuration information and the relationship between DHCP, ARP and network segmentation.

This project taught me considerably more than how DHCP works. It gave me a better understanding of how to approach network investigations, how to question my own assumptions and how to verify an explanation rather than simply accepting the first result that appears reasonable.
