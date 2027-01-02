//! Minimal RFC 5389 Binding discovery for the native QUIC socket.
//!
//! This module only discovers the server-reflexive address of a socket that
//! will subsequently be handed to Quinn. It does not accept credentials,
//! arbitrary packet parsers, or application payloads from the WebView.

use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    time::Duration,
};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const MAPPED_ADDRESS: u16 = 0x0001;
const HEADER_LEN: usize = 20;

#[derive(Debug, thiserror::Error)]
pub enum StunError {
    #[error("STUN server address is invalid")]
    InvalidServer,
    #[error("STUN request failed: {0}")]
    Io(#[from] io::Error),
    #[error("STUN response was malformed or did not match the request")]
    InvalidResponse,
    #[error("STUN server returned no mapped address")]
    MissingMappedAddress,
}

pub fn parse_server(value: &str) -> Result<SocketAddr, StunError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 {
        return Err(StunError::InvalidServer);
    }
    value.parse().map_err(|_| StunError::InvalidServer)
}

/// Sends one bounded Binding request on `socket` and returns the mapped address.
/// The socket remains owned by the caller and can be wrapped by Quinn after the
/// probe, preserving the observed local port.
pub fn discover(socket: &UdpSocket, server: SocketAddr) -> Result<SocketAddr, StunError> {
    let transaction_id = transaction_id();
    let mut request = [0_u8; HEADER_LEN];
    request[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    request[2..4].copy_from_slice(&0_u16.to_be_bytes());
    request[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    request[8..].copy_from_slice(&transaction_id);
    let previous_timeout = socket.read_timeout()?;
    socket.set_read_timeout(Some(Duration::from_millis(1200)))?;
    let result = (|| {
        socket.send_to(&request, server)?;
        let mut response = [0_u8; 2048];
        let (length, source) = socket.recv_from(&mut response)?;
        if source != server || length < HEADER_LEN {
            return Err(StunError::InvalidResponse);
        }
        parse_response(&response[..length], transaction_id)
    })();
    let restore = socket.set_read_timeout(previous_timeout);
    match (result, restore) {
        (Ok(address), Ok(())) => Ok(address),
        (Err(error), Ok(())) => Err(error),
        (_, Err(error)) => Err(StunError::Io(error)),
    }
}

fn transaction_id() -> [u8; 12] {
    let mut transaction_id = [0_u8; 12];
    getrandom::fill(&mut transaction_id).expect("OS randomness is required for STUN transactions");
    transaction_id
}

fn parse_response(response: &[u8], transaction_id: [u8; 12]) -> Result<SocketAddr, StunError> {
    let message_type = u16::from_be_bytes(response[0..2].try_into().expect("header"));
    let message_length = u16::from_be_bytes(response[2..4].try_into().expect("header")) as usize;
    let cookie = u32::from_be_bytes(response[4..8].try_into().expect("header"));
    if message_type != BINDING_SUCCESS
        || cookie != MAGIC_COOKIE
        || response[8..20] != transaction_id
        || message_length + HEADER_LEN != response.len()
        || !message_length.is_multiple_of(4)
    {
        return Err(StunError::InvalidResponse);
    }
    let mut offset = HEADER_LEN;
    while offset < response.len() {
        if offset + 4 > response.len() {
            return Err(StunError::InvalidResponse);
        }
        let attribute =
            u16::from_be_bytes(response[offset..offset + 2].try_into().expect("attribute"));
        let length = u16::from_be_bytes(
            response[offset + 2..offset + 4]
                .try_into()
                .expect("attribute"),
        ) as usize;
        let value_start = offset + 4;
        let value_end = value_start
            .checked_add(length)
            .ok_or(StunError::InvalidResponse)?;
        if value_end > response.len() {
            return Err(StunError::InvalidResponse);
        }
        if attribute == XOR_MAPPED_ADDRESS || attribute == MAPPED_ADDRESS {
            if let Some(address) = mapped_address(
                &response[value_start..value_end],
                attribute,
                cookie,
                &transaction_id,
            ) {
                return Ok(address);
            }
        }
        offset = value_start + length.div_ceil(4) * 4;
    }
    Err(StunError::MissingMappedAddress)
}

fn mapped_address(
    value: &[u8],
    attribute: u16,
    cookie: u32,
    transaction_id: &[u8; 12],
) -> Option<SocketAddr> {
    if value.len() < 4 || value[1] != 0x01 && value[1] != 0x02 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]])
        ^ if attribute == XOR_MAPPED_ADDRESS {
            (cookie >> 16) as u16
        } else {
            0
        };
    match value[1] {
        0x01 if value.len() >= 8 => {
            let raw = u32::from_be_bytes(value[4..8].try_into().ok()?);
            let raw = if attribute == XOR_MAPPED_ADDRESS {
                raw ^ cookie
            } else {
                raw
            };
            Some(SocketAddr::new(std::net::Ipv4Addr::from(raw).into(), port))
        }
        0x02 if value.len() >= 20 && attribute == XOR_MAPPED_ADDRESS => {
            let mut mask = [0_u8; 16];
            mask[..4].copy_from_slice(&cookie.to_be_bytes());
            mask[4..].copy_from_slice(transaction_id);
            let mut raw = [0_u8; 16];
            for (index, byte) in raw.iter_mut().enumerate() {
                *byte = value[4 + index] ^ mask[index];
            }
            Some(SocketAddr::new(IpAddr::from(raw), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_parser_accepts_socket_addresses_only() {
        assert!(matches!(
            parse_server("stun.example:3478"),
            Err(StunError::InvalidServer)
        ));
        assert_eq!(
            parse_server("127.0.0.1:3478").unwrap(),
            "127.0.0.1:3478".parse().unwrap()
        );
        assert!(parse_server("").is_err());
    }

    #[test]
    fn parses_xor_mapped_ipv4_response() {
        let tid = [7_u8; 12];
        let mapped = 0x0102_0304_u32 ^ MAGIC_COOKIE;
        let port = 5000_u16 ^ (MAGIC_COOKIE >> 16) as u16;
        let mut response = Vec::from(BINDING_SUCCESS.to_be_bytes());
        response.extend_from_slice(&12_u16.to_be_bytes());
        response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        response.extend_from_slice(&tid);
        response.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
        response.extend_from_slice(&8_u16.to_be_bytes());
        response.extend_from_slice(&[0, 1]);
        response.extend_from_slice(&port.to_be_bytes());
        response.extend_from_slice(&mapped.to_be_bytes());
        assert_eq!(
            parse_response(&response, tid).unwrap(),
            "1.2.3.4:5000".parse().unwrap()
        );
    }

    #[test]
    fn discover_uses_the_same_bound_socket() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let task = std::thread::spawn(move || {
            let mut request = [0_u8; HEADER_LEN];
            let (length, source) = server.recv_from(&mut request).unwrap();
            assert_eq!(length, HEADER_LEN);
            let tid: [u8; 12] = request[8..20].try_into().unwrap();
            let cookie = MAGIC_COOKIE;
            let mapped = u32::from_be_bytes([127, 0, 0, 1]) ^ cookie;
            let port = source.port() ^ (cookie >> 16) as u16;
            let mut response = Vec::from(BINDING_SUCCESS.to_be_bytes());
            response.extend_from_slice(&12_u16.to_be_bytes());
            response.extend_from_slice(&cookie.to_be_bytes());
            response.extend_from_slice(&tid);
            response.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
            response.extend_from_slice(&8_u16.to_be_bytes());
            response.extend_from_slice(&[0, 1]);
            response.extend_from_slice(&port.to_be_bytes());
            response.extend_from_slice(&mapped.to_be_bytes());
            server.send_to(&response, source).unwrap();
            source.port()
        });
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local_port = socket.local_addr().unwrap().port();
        let mapped = discover(&socket, server_addr).unwrap();
        assert_eq!(mapped.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(mapped.port(), task.join().unwrap());
        assert_eq!(socket.local_addr().unwrap().port(), local_port);
        assert_eq!(socket.read_timeout().unwrap(), None);
    }
}
