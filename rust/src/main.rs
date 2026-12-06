use dhcp_engine::{DhcpPacket, TransactionTracker};
use serde_json::json;
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;

    let packets: Vec<DhcpPacket> = serde_json::from_str(&input)?;

    let mut tracker = TransactionTracker::new();

    for packet in packets {
        tracker.ingest_packet(packet);
    }

    let output = json!({
        "statistics": tracker.statistics(),
        "transactions": tracker.reports()
    });

    println!("{}", serde_json::to_string_pretty(&output)?);

    Ok(())
}
