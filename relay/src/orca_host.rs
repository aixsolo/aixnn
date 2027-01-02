use std::{
    io::{self, IsTerminal},
    num::NonZeroU16,
};
#[path = "../../headless-node/src/orca_host.rs"]
mod shared;
use shared::connect_host;
pub async fn run(port: Option<String>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let port = port.as_deref().unwrap_or("6768").parse::<NonZeroU16>()?;
    if io::stdin().is_terminal() {
        eprintln!("Paste the private Orca WSS pairing link:");
    }
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    connect_host(input.trim(), port.get(), None, None).await
}
