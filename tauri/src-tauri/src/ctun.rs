//! Desktop CTUN adapters for TURN and typed media and input.
use aixnn_node::ctun as shared;
use quinn::{Endpoint, EndpointConfig, Runtime};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
pub use shared::{
    mutually_pinned_client, pinned_client, pinned_client_for, pinned_client_via_relay,
};
pub use shared::{
    CtunError, CtunFrame, CtunStreamKind, GrantAuthorizer, GrantBinding, GrantRegistry,
};
use std::{net::SocketAddr, ops::Deref, sync::Arc, time::Duration};

pub struct CtunEndpoint(shared::CtunEndpoint);

impl Deref for CtunEndpoint {
    type Target = shared::CtunEndpoint;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl CtunEndpoint {
    pub fn bind_pinned_identity(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        bind_addr: SocketAddr,
    ) -> Result<Self, CtunError> {
        shared::CtunEndpoint::bind_pinned_identity(certificate, key, bind_addr).map(Self)
    }

    pub fn bind_pinned_identity_with_socket(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, CtunError> {
        shared::CtunEndpoint::bind_pinned_identity_with_socket(certificate, key, socket, runtime)
            .map(Self)
    }

    #[cfg(test)]
    pub(crate) fn bind_mutually_pinned_identity(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        peer: CertificateDer<'static>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, CtunError> {
        shared::CtunEndpoint::bind_mutually_pinned_identity(certificate, key, peer, socket, runtime)
            .map(Self)
    }

    pub fn bind_pinned_identity_via_relay(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        relay: SocketAddr,
        route: &str,
    ) -> Result<Self, CtunError> {
        shared::CtunEndpoint::bind_pinned_identity_via_relay(certificate, key, relay, route)
            .map(Self)
    }

    pub(crate) fn bind_pinned_identity_via_relay_with_websocket(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        relay: SocketAddr,
        route: &str,
        websocket_url: Option<&str>,
    ) -> Result<Self, CtunError> {
        shared::CtunEndpoint::bind_pinned_identity_via_relay_with_websocket(
            certificate,
            key,
            relay,
            route,
            websocket_url,
        )
        .map(Self)
    }

    pub async fn bind_pinned_identity_via_turn(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        credentials: crate::turn::TurnCredentials,
    ) -> Result<Self, CtunError> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| CtunError::Certificate("QUIC runtime unavailable".into()))?;
        let server_ip = credentials.server.ip();
        let (socket, _) =
            crate::turn::TurnUdpSocket::allocate(credentials, &[SocketAddr::new(server_ip, 0)])
                .await
                .map_err(|error| CtunError::Certificate(error.to_string()))?;
        shared::CtunEndpoint::bind_pinned_identity_with_abstract_socket(
            certificate,
            key,
            socket,
            runtime,
        )
        .map(Self)
    }

    pub async fn accept(
        &self,
        authorizer: Arc<dyn GrantAuthorizer>,
    ) -> Result<CtunConnection, CtunError> {
        self.0.accept(authorizer).await.map(CtunConnection)
    }
}

pub async fn connect_pinned(
    client: &Endpoint,
    address: SocketAddr,
    authorizer: Arc<dyn GrantAuthorizer>,
) -> Result<CtunConnection, CtunError> {
    shared::connect_pinned(client, address, authorizer)
        .await
        .map(CtunConnection)
}

pub async fn connect_pinned_with_timeout(
    client: &Endpoint,
    address: SocketAddr,
    authorizer: Arc<dyn GrantAuthorizer>,
    timeout: Duration,
) -> Result<CtunConnection, CtunError> {
    shared::connect_pinned_with_timeout(client, address, authorizer, timeout)
        .await
        .map(CtunConnection)
}

#[derive(Clone)]
pub struct CtunConnection(shared::CtunConnection);

impl Deref for CtunConnection {
    type Target = shared::CtunConnection;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl CtunConnection {
    /// Sends one validated native media frame over a grant-bound CTUN media
    /// stream. The pixels are never inspected or persisted by CTUN.
    pub async fn send_media(
        &self,
        binding: GrantBinding,
        media: MediaFrame,
    ) -> Result<(), CtunError> {
        self.send(CtunFrame {
            kind: CtunStreamKind::Media,
            binding,
            payload: media.encode()?,
        })
        .await
    }

    /// Opens a fixed desktop control channel and waits for the target's exact
    /// empty control acknowledgement. This is the only control payload used by
    /// desktop flows; it establishes the grant-bound connection before local
    /// target consent can activate capture or input.
    pub async fn open_desktop_control_channel(
        &self,
        binding: GrantBinding,
    ) -> Result<(), CtunError> {
        self.send(CtunFrame {
            kind: CtunStreamKind::Control,
            binding: binding.clone(),
            payload: Vec::new(),
        })
        .await?;
        let acknowledgement = self.recv().await?;
        if acknowledgement.kind != CtunStreamKind::Control
            || acknowledgement.binding != binding
            || !acknowledgement.payload.is_empty()
        {
            return Err(CtunError::MalformedFrame(
                "invalid desktop control acknowledgement",
            ));
        }
        Ok(())
    }

    /// Sends exactly one validated native input event. Unlike control or bulk
    /// channels, this accepts no caller-provided byte payload.
    pub async fn send_desktop_input(
        &self,
        binding: GrantBinding,
        event: DesktopInputEvent,
    ) -> Result<(), CtunError> {
        self.send(CtunFrame {
            kind: CtunStreamKind::DesktopInput,
            binding,
            payload: event.encode()?,
        })
        .await
    }

    pub async fn send_clipboard(
        &self,
        binding: GrantBinding,
        message: ClipboardMessage,
    ) -> Result<(), CtunError> {
        self.send(CtunFrame {
            kind: CtunStreamKind::Clipboard,
            binding,
            payload: message.encode()?,
        })
        .await
    }
}

/// Creates a pinned QUIC client over a native TURN allocation. The TURN
/// server address and peer relay candidates must have come from authenticated
/// control-plane material; this function accepts no browser-provided route.
pub async fn pinned_client_via_turn(
    cert: CertificateDer<'static>,
    credentials: crate::turn::TurnCredentials,
    peer_relays: &[SocketAddr],
) -> Result<(Endpoint, SocketAddr), CtunError> {
    let config = shared::pinned_client_config(cert)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| CtunError::Certificate("QUIC runtime unavailable".into()))?;
    let (socket, _) = crate::turn::TurnUdpSocket::allocate(credentials, peer_relays)
        .await
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    let relay_addr = socket.relay_addr();
    let mut endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
    endpoint.set_default_client_config(config);
    Ok((endpoint, relay_addr))
}
/// Fixed clipboard protocol. Reads and writes are separate capabilities at
/// the grant boundary; the wire carries only bounded UTF-8 text and never a
/// generic serialized command or binary clipboard format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClipboardMessage {
    Read,
    Write(String),
    Text(String),
    Acknowledged,
}

const CLIPBOARD_MAGIC: &[u8; 4] = b"AXCB";
const CLIPBOARD_VERSION: u8 = 1;
const CLIPBOARD_HEADER_BYTES: usize = 4 + 1 + 1 + 4;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 64 * 1024;

impl ClipboardMessage {
    pub fn encode(&self) -> Result<Vec<u8>, CtunError> {
        let (kind, text) = match self {
            Self::Read => (1, None),
            Self::Write(text) => (2, Some(text.as_str())),
            Self::Text(text) => (3, Some(text.as_str())),
            Self::Acknowledged => (4, None),
        };
        let bytes = text.map(str::as_bytes).unwrap_or_default();
        if bytes.len() > MAX_CLIPBOARD_TEXT_BYTES || text.is_some_and(|value| value.contains('\0'))
        {
            return Err(CtunError::PayloadTooLarge);
        }
        let mut out = Vec::with_capacity(CLIPBOARD_HEADER_BYTES + bytes.len());
        out.extend_from_slice(CLIPBOARD_MAGIC);
        out.push(CLIPBOARD_VERSION);
        out.push(kind);
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data.len() < CLIPBOARD_HEADER_BYTES
            || &data[..4] != CLIPBOARD_MAGIC
            || data[4] != CLIPBOARD_VERSION
        {
            return Err(CtunError::MalformedFrame("bad clipboard magic or version"));
        }
        let kind = data[5];
        let length =
            u32::from_be_bytes(data[6..10].try_into().expect("fixed clipboard header")) as usize;
        if length > MAX_CLIPBOARD_TEXT_BYTES || data.len() != CLIPBOARD_HEADER_BYTES + length {
            return Err(CtunError::MalformedFrame(
                "invalid clipboard payload length",
            ));
        }
        let text = if length == 0 {
            None
        } else {
            Some(
                std::str::from_utf8(&data[CLIPBOARD_HEADER_BYTES..])
                    .map_err(|_| CtunError::MalformedFrame("clipboard text is not UTF-8"))?,
            )
        };
        match (kind, text) {
            (1, None) => Ok(Self::Read),
            (2, None) => Ok(Self::Write(String::new())),
            (3, None) => Ok(Self::Text(String::new())),
            (2, Some(text)) if !text.contains('\0') => Ok(Self::Write(text.to_owned())),
            (3, Some(text)) if !text.contains('\0') => Ok(Self::Text(text.to_owned())),
            (4, None) => Ok(Self::Acknowledged),
            _ => Err(CtunError::MalformedFrame("invalid clipboard operation")),
        }
    }
}

/// Payload carried only on [`CtunStreamKind::Media`].  CTUN authenticates the
/// enclosing frame and grant binding; this envelope makes dimensions and the
/// native pixel layout explicit without putting any image content in logs.
#[derive(Clone, Eq, PartialEq)]
pub struct MediaFrame {
    pub sequence: u64,
    pub captured_at_micros: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    /// `1` is native macOS premultiplied BGRA8888.
    pub pixel_format: u8,
    pub pixels: Vec<u8>,
}

/// Request carried on the media channel before a captured frame.  The index
/// is an endpoint-local display ordinal; no OS display identifiers cross the
/// trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayCaptureRequest {
    pub display_index: u32,
}

const DISPLAY_REQUEST_MAGIC: &[u8; 4] = b"AXDS";
const DISPLAY_REQUEST_VERSION: u8 = 1;
const DISPLAY_PREVIEW_V3_VERSION: u8 = 3;
const DISPLAY_REQUEST_BYTES: usize = 4 + 1 + 4;
const DISPLAY_PREVIEW_V3_BYTES: usize = DISPLAY_REQUEST_BYTES + 5;
const MIN_PREVIEW_WIDTH: u16 = 640;
const MAX_PREVIEW_WIDTH: u16 = 3840;
const MIN_PREVIEW_HEIGHT: u16 = 360;
const MAX_PREVIEW_HEIGHT: u16 = 2160;
const MAX_DISPLAY_INDEX: u32 = 255;

impl DisplayCaptureRequest {
    /// Version two opts into bounded JPEG; snapshots retain their lossless v1 path.
    pub fn encode_preview(self, quality: u8) -> Result<Vec<u8>, CtunError> {
        if !(30..=90).contains(&quality) {
            return Err(CtunError::MalformedFrame("invalid JPEG quality"));
        }
        let mut data = self.encode()?;
        data[4] = 2;
        data.push(quality);
        Ok(data)
    }
    /// Version three carries an explicit bounded preview cap `(max_width, max_height)` alongside
    /// JPEG quality so the controller toolbar can switch remote viewing resolution without altering
    /// logical display coordinates used by mouse/keyboard input.
    pub fn encode_preview_with_resolution(
        self,
        quality: u8,
        max_width: u16,
        max_height: u16,
    ) -> Result<Vec<u8>, CtunError> {
        if !(30..=90).contains(&quality) {
            return Err(CtunError::MalformedFrame("invalid JPEG quality"));
        }
        if !(MIN_PREVIEW_WIDTH..=MAX_PREVIEW_WIDTH).contains(&max_width)
            || !(MIN_PREVIEW_HEIGHT..=MAX_PREVIEW_HEIGHT).contains(&max_height)
        {
            return Err(CtunError::MalformedFrame("invalid preview resolution"));
        }
        let mut data = self.encode()?;
        data[4] = DISPLAY_PREVIEW_V3_VERSION;
        data.push(quality);
        data.extend_from_slice(&max_width.to_be_bytes());
        data.extend_from_slice(&max_height.to_be_bytes());
        Ok(data)
    }
    pub fn decode_preview(data: &[u8]) -> Result<(Self, bool, Option<u8>), CtunError> {
        if data.len() == DISPLAY_REQUEST_BYTES + 1
            && data.starts_with(DISPLAY_REQUEST_MAGIC)
            && data[4] == 2
        {
            let quality = data[9];
            if !(30..=90).contains(&quality) {
                return Err(CtunError::MalformedFrame("invalid JPEG quality"));
            }
            let mut legacy = data[..9].to_vec();
            legacy[4] = 1;
            return Self::decode(&legacy).map(|request| (request, false, Some(quality)));
        }
        Self::decode_operation(data).map(|(request, screenshot)| (request, screenshot, None))
    }
    /// 解码支持分辨率上限的 v3 预览请求，同时向下兼容 v1/v2/AXSS 帧格式。
    pub fn decode_preview_with_resolution(
        data: &[u8],
    ) -> Result<(Self, bool, Option<u8>, Option<(u32, u32)>), CtunError> {
        if data.len() == DISPLAY_PREVIEW_V3_BYTES
            && data.starts_with(DISPLAY_REQUEST_MAGIC)
            && data[4] == DISPLAY_PREVIEW_V3_VERSION
        {
            let quality = data[9];
            if !(30..=90).contains(&quality) {
                return Err(CtunError::MalformedFrame("invalid JPEG quality"));
            }
            let max_width = u16::from_be_bytes([data[10], data[11]]);
            let max_height = u16::from_be_bytes([data[12], data[13]]);
            if !(MIN_PREVIEW_WIDTH..=MAX_PREVIEW_WIDTH).contains(&max_width)
                || !(MIN_PREVIEW_HEIGHT..=MAX_PREVIEW_HEIGHT).contains(&max_height)
            {
                return Err(CtunError::MalformedFrame("invalid preview resolution"));
            }
            let mut legacy = data[..9].to_vec();
            legacy[4] = DISPLAY_REQUEST_VERSION;
            return Self::decode(&legacy).map(|request| {
                (
                    request,
                    false,
                    Some(quality),
                    Some((u32::from(max_width), u32::from(max_height))),
                )
            });
        }
        Self::decode_preview(data)
            .map(|(request, screenshot, quality)| (request, screenshot, quality, None))
    }
    pub fn encode_operation(self, screenshot: bool) -> Result<Vec<u8>, CtunError> {
        let mut data = self.encode()?;
        if screenshot {
            data[..4].copy_from_slice(b"AXSS");
        }
        Ok(data)
    }
    pub fn decode_operation(data: &[u8]) -> Result<(Self, bool), CtunError> {
        if data.len() == DISPLAY_REQUEST_BYTES && data.starts_with(b"AXSS") {
            let mut copy = data.to_vec();
            copy[..4].copy_from_slice(DISPLAY_REQUEST_MAGIC);
            return Self::decode(&copy).map(|request| (request, true));
        }
        Self::decode(data).map(|request| (request, false))
    }

    pub fn encode(self) -> Result<Vec<u8>, CtunError> {
        if self.display_index > MAX_DISPLAY_INDEX {
            return Err(CtunError::MalformedFrame("display index is out of range"));
        }
        let mut out = Vec::with_capacity(DISPLAY_REQUEST_BYTES);
        out.extend_from_slice(DISPLAY_REQUEST_MAGIC);
        out.push(DISPLAY_REQUEST_VERSION);
        out.extend_from_slice(&self.display_index.to_be_bytes());
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data.len() != DISPLAY_REQUEST_BYTES
            || &data[..4] != DISPLAY_REQUEST_MAGIC
            || data[4] != DISPLAY_REQUEST_VERSION
        {
            return Err(CtunError::MalformedFrame("invalid display capture request"));
        }
        let display_index =
            u32::from_be_bytes(data[5..9].try_into().expect("fixed display request"));
        if display_index > MAX_DISPLAY_INDEX {
            return Err(CtunError::MalformedFrame("display index is out of range"));
        }
        Ok(Self { display_index })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayInventoryRequest;

const DISPLAY_INVENTORY_REQUEST_MAGIC: &[u8; 4] = b"AXDI";
const DISPLAY_INVENTORY_MAGIC: &[u8; 4] = b"AXDL";
const DISPLAY_INVENTORY_VERSION: u8 = 1;
const DISPLAY_DESCRIPTOR_BYTES: usize = 4 + 4 + 4 + 4 + 4 + 4 + 4 + 1;
const MAX_DISPLAY_COUNT: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayDescriptor {
    pub index: u32,
    pub width: u32,
    pub height: u32,
    pub origin_x: i32,
    pub origin_y: i32,
    pub input_width: u32,
    pub input_height: u32,
    pub primary: bool,
}

impl DisplayInventoryRequest {
    pub fn encode(self) -> Vec<u8> {
        [
            DISPLAY_INVENTORY_REQUEST_MAGIC.as_slice(),
            &[DISPLAY_INVENTORY_VERSION],
        ]
        .concat()
    }

    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data == Self.encode().as_slice() {
            Ok(Self)
        } else {
            Err(CtunError::MalformedFrame(
                "invalid display inventory request",
            ))
        }
    }
}

impl DisplayDescriptor {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.origin_x.to_be_bytes());
        out.extend_from_slice(&self.origin_y.to_be_bytes());
        out.extend_from_slice(&self.input_width.to_be_bytes());
        out.extend_from_slice(&self.input_height.to_be_bytes());
        out.push(u8::from(self.primary));
    }

    fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data.len() != DISPLAY_DESCRIPTOR_BYTES || data[28] > 1 {
            return Err(CtunError::MalformedFrame("invalid display descriptor"));
        }
        Ok(Self {
            index: u32::from_be_bytes(data[0..4].try_into().expect("fixed descriptor")),
            width: u32::from_be_bytes(data[4..8].try_into().expect("fixed descriptor")),
            height: u32::from_be_bytes(data[8..12].try_into().expect("fixed descriptor")),
            origin_x: i32::from_be_bytes(data[12..16].try_into().expect("fixed descriptor")),
            origin_y: i32::from_be_bytes(data[16..20].try_into().expect("fixed descriptor")),
            input_width: u32::from_be_bytes(data[20..24].try_into().expect("fixed descriptor")),
            input_height: u32::from_be_bytes(data[24..28].try_into().expect("fixed descriptor")),
            primary: data[28] == 1,
        })
    }
}

pub fn encode_display_inventory(displays: &[DisplayDescriptor]) -> Result<Vec<u8>, CtunError> {
    if displays.is_empty() || displays.len() > MAX_DISPLAY_COUNT {
        return Err(CtunError::MalformedFrame("invalid display inventory count"));
    }
    let mut out = Vec::with_capacity(6 + displays.len() * DISPLAY_DESCRIPTOR_BYTES);
    out.extend_from_slice(DISPLAY_INVENTORY_MAGIC);
    out.push(DISPLAY_INVENTORY_VERSION);
    out.push(displays.len() as u8);
    for display in displays {
        if display.index > MAX_DISPLAY_INDEX
            || display.width == 0
            || display.height == 0
            || display.input_width == 0
            || display.input_height == 0
        {
            return Err(CtunError::MalformedFrame("invalid display inventory entry"));
        }
        display.encode(&mut out);
    }
    Ok(out)
}

pub fn decode_display_inventory(data: &[u8]) -> Result<Vec<DisplayDescriptor>, CtunError> {
    if data.len() < 6
        || &data[..4] != DISPLAY_INVENTORY_MAGIC
        || data[4] != DISPLAY_INVENTORY_VERSION
        || data[5] == 0
    {
        return Err(CtunError::MalformedFrame("invalid display inventory"));
    }
    let count = data[5] as usize;
    if data.len() != 6 + count * DISPLAY_DESCRIPTOR_BYTES {
        return Err(CtunError::MalformedFrame(
            "display inventory length mismatch",
        ));
    }
    (0..count)
        .map(|offset| {
            DisplayDescriptor::decode(
                &data[6 + offset * DISPLAY_DESCRIPTOR_BYTES
                    ..6 + (offset + 1) * DISPLAY_DESCRIPTOR_BYTES],
            )
        })
        .collect()
}

const MEDIA_MAGIC: &[u8; 4] = b"AXMF";
const MEDIA_VERSION: u8 = 1;
const MEDIA_HEADER_BYTES: usize = 4 + 1 + 1 + 2 + 8 + 8 + 4 + 4 + 4 + 4;

/// One fixed, native desktop-input action. This wire model has no command,
/// text, script, path, or arbitrary-data variant. Coordinates are bounded
/// signed virtual-desktop points; display selection and OS interaction remain
/// solely in the endpoint-native adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopInputEvent {
    PointerMove {
        sequence: u64,
        x: i32,
        y: i32,
    },
    PointerButton {
        sequence: u64,
        button: DesktopPointerButton,
        down: bool,
    },
    Scroll {
        sequence: u64,
        horizontal: i16,
        vertical: i16,
    },
    Key {
        sequence: u64,
        /// USB HID keyboard usage, not an OS-specific virtual keycode.
        key_code: u16,
        down: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPointerButton {
    Primary,
    Secondary,
    Middle,
}

const DESKTOP_INPUT_MAGIC: &[u8; 4] = b"AXDI";
const DESKTOP_INPUT_VERSION: u8 = 1;
const DESKTOP_INPUT_BYTES: usize = 26;

impl DesktopInputEvent {
    pub fn sequence(self) -> u64 {
        match self {
            Self::PointerMove { sequence, .. }
            | Self::PointerButton { sequence, .. }
            | Self::Scroll { sequence, .. }
            | Self::Key { sequence, .. } => sequence,
        }
    }

    pub fn encode(self) -> Result<Vec<u8>, CtunError> {
        if self.sequence() == 0 {
            return Err(CtunError::MalformedFrame("zero desktop input sequence"));
        }
        let mut out = Vec::with_capacity(DESKTOP_INPUT_BYTES);
        out.extend_from_slice(DESKTOP_INPUT_MAGIC);
        out.push(DESKTOP_INPUT_VERSION);
        match self {
            Self::PointerMove { sequence, x, y } => {
                out.push(1);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.extend_from_slice(&[0, 0, 0, 0]);
            }
            Self::PointerButton {
                sequence,
                button,
                down,
            } => {
                out.push(2);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.push(match button {
                    DesktopPointerButton::Primary => 1,
                    DesktopPointerButton::Secondary => 2,
                    DesktopPointerButton::Middle => 3,
                });
                out.push(u8::from(down));
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            }
            Self::Scroll {
                sequence,
                horizontal,
                vertical,
            } => {
                out.push(3);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(&horizontal.to_be_bytes());
                out.extend_from_slice(&vertical.to_be_bytes());
                out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            }
            Self::Key {
                sequence,
                key_code,
                down,
            } => {
                out.push(4);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(&key_code.to_be_bytes());
                out.push(u8::from(down));
                out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
        }
        debug_assert_eq!(out.len(), DESKTOP_INPUT_BYTES);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data.len() != DESKTOP_INPUT_BYTES
            || &data[..4] != DESKTOP_INPUT_MAGIC
            || data[4] != DESKTOP_INPUT_VERSION
        {
            return Err(CtunError::MalformedFrame(
                "bad desktop-input magic or version",
            ));
        }
        let sequence = u64::from_be_bytes(data[6..14].try_into().expect("fixed input frame"));
        if sequence == 0 {
            return Err(CtunError::MalformedFrame("zero desktop input sequence"));
        }
        match data[5] {
            1 => {
                if data[22..26].iter().any(|byte| *byte != 0) {
                    return Err(CtunError::MalformedFrame("invalid desktop pointer fields"));
                }
                Ok(Self::PointerMove {
                    sequence,
                    x: i32::from_be_bytes(data[14..18].try_into().expect("fixed input frame")),
                    y: i32::from_be_bytes(data[18..22].try_into().expect("fixed input frame")),
                })
            }
            2 => {
                if data[15] > 1 || data[16..22].iter().any(|byte| *byte != 0) {
                    return Err(CtunError::MalformedFrame("invalid desktop button fields"));
                }
                let button = match data[14] {
                    1 => DesktopPointerButton::Primary,
                    2 => DesktopPointerButton::Secondary,
                    3 => DesktopPointerButton::Middle,
                    _ => return Err(CtunError::MalformedFrame("unknown desktop button")),
                };
                Ok(Self::PointerButton {
                    sequence,
                    button,
                    down: data[15] == 1,
                })
            }
            3 => Ok(Self::Scroll {
                sequence,
                horizontal: i16::from_be_bytes(data[14..16].try_into().expect("fixed input frame")),
                vertical: i16::from_be_bytes(data[16..18].try_into().expect("fixed input frame")),
            }),
            4 => {
                if data[16] > 1 || data[17..22].iter().any(|byte| *byte != 0) {
                    return Err(CtunError::MalformedFrame("invalid desktop key fields"));
                }
                Ok(Self::Key {
                    sequence,
                    key_code: u16::from_be_bytes(
                        data[14..16].try_into().expect("fixed input frame"),
                    ),
                    down: data[16] == 1,
                })
            }
            _ => Err(CtunError::MalformedFrame("unknown desktop input event")),
        }
    }
}

impl std::fmt::Debug for MediaFrame {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("MediaFrame")
            .field("sequence", &self.sequence)
            .field("captured_at_micros", &self.captured_at_micros)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .field("pixel_format", &self.pixel_format)
            .field("pixels_len", &self.pixels.len())
            .finish()
    }
}

impl MediaFrame {
    pub fn validate(&self) -> Result<(), CtunError> {
        if self.pixel_format == 2 {
            if self.width == 0
                || self.height == 0
                || self.width > 1920
                || self.height > 1080
                || self.stride != 0
                || self.pixels.len() > 2 * 1024 * 1024
                || !self.pixels.starts_with(&[0xff, 0xd8])
                || !self.pixels.ends_with(&[0xff, 0xd9])
            {
                return Err(CtunError::MalformedFrame("invalid bounded JPEG frame"));
            }
            let decoder = image::codecs::jpeg::JpegDecoder::new(std::io::Cursor::new(&self.pixels))
                .map_err(|_| CtunError::MalformedFrame("invalid JPEG"))?;
            use image::ImageDecoder;
            if decoder.dimensions() != (self.width, self.height) {
                return Err(CtunError::MalformedFrame("JPEG dimensions mismatch"));
            }
            return Ok(());
        }
        if self.width == 0
            || self.height == 0
            || self.stride < self.width.saturating_mul(4)
            || self.pixel_format != 1
            || self.width > 16_384
            || self.height > 16_384
        {
            return Err(CtunError::MalformedFrame(
                "invalid media dimensions or format",
            ));
        }
        let expected = (self.stride as usize)
            .checked_mul(self.height as usize)
            .ok_or(CtunError::PayloadTooLarge)?;
        if expected != self.pixels.len()
            || expected + MEDIA_HEADER_BYTES > CtunStreamKind::Media.max_payload()
        {
            return Err(CtunError::PayloadTooLarge);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, CtunError> {
        self.validate()?;
        let mut out = Vec::with_capacity(MEDIA_HEADER_BYTES + self.pixels.len());
        out.extend_from_slice(MEDIA_MAGIC);
        out.push(if self.pixel_format == 2 {
            2
        } else {
            MEDIA_VERSION
        });
        out.push(self.pixel_format);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.captured_at_micros.to_be_bytes());
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.stride.to_be_bytes());
        out.extend_from_slice(&(self.pixels.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.pixels);
        Ok(out)
    }
    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        if data.len() < MEDIA_HEADER_BYTES
            || &data[..4] != MEDIA_MAGIC
            || !matches!((data[4], data[5]), (1, 1) | (2, 2))
        {
            return Err(CtunError::MalformedFrame("bad media magic or version"));
        }
        if data[6] != 0 || data[7] != 0 {
            return Err(CtunError::MalformedFrame("unsupported media flags"));
        }
        let sequence = u64::from_be_bytes(data[8..16].try_into().expect("fixed media header"));
        let captured_at_micros =
            u64::from_be_bytes(data[16..24].try_into().expect("fixed media header"));
        let width = u32::from_be_bytes(data[24..28].try_into().expect("fixed media header"));
        let height = u32::from_be_bytes(data[28..32].try_into().expect("fixed media header"));
        let stride = u32::from_be_bytes(data[32..36].try_into().expect("fixed media header"));
        let length =
            u32::from_be_bytes(data[36..40].try_into().expect("fixed media header")) as usize;
        if data.len() != MEDIA_HEADER_BYTES + length {
            return Err(CtunError::MalformedFrame("media payload length mismatch"));
        }
        let frame = Self {
            sequence,
            captured_at_micros,
            width,
            height,
            stride,
            pixel_format: data[5],
            pixels: data[MEDIA_HEADER_BYTES..].to_vec(),
        };
        frame.validate()?;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("../../../headless-node/src/ctun_wire_vector.rs");

    #[test]
    fn screenshots_have_a_distinct_capture_operation_without_legacy_view_bypass() {
        let preview = DisplayCaptureRequest { display_index: 2 }
            .encode_operation(false)
            .unwrap();
        let snapshot = DisplayCaptureRequest { display_index: 2 }
            .encode_operation(true)
            .unwrap();
        assert_ne!(preview, snapshot);
        assert!(!DisplayCaptureRequest::decode_operation(&preview).unwrap().1);
        let (request, screenshot) = DisplayCaptureRequest::decode_operation(&snapshot).unwrap();
        assert!(screenshot);
        assert_eq!(request.display_index, 2);
        assert!(DisplayCaptureRequest::decode(&snapshot).is_err());
        assert!(DisplayCaptureRequest::decode_operation(b"AXSS").is_err());
    }
    #[test]
    fn clipboard_messages_are_fixed_text_only_and_bounded() {
        for message in [
            ClipboardMessage::Read,
            ClipboardMessage::Write("write me".into()),
            ClipboardMessage::Text("read me".into()),
            ClipboardMessage::Acknowledged,
        ] {
            assert_eq!(
                ClipboardMessage::decode(&message.encode().unwrap()).unwrap(),
                message
            );
        }
        assert_eq!(
            ClipboardMessage::decode(&ClipboardMessage::Write(String::new()).encode().unwrap())
                .unwrap(),
            ClipboardMessage::Write(String::new())
        );
        assert!(ClipboardMessage::Write("bad\0text".into())
            .encode()
            .is_err());
        assert!(ClipboardMessage::Write("x".repeat(64 * 1024 + 1))
            .encode()
            .is_err());
    }
    #[test]
    fn desktop_input_events_are_fixed_size_and_reject_non_typed_fields() {
        let events = [
            DesktopInputEvent::PointerMove {
                sequence: 1,
                x: -1920,
                y: 1080,
            },
            DesktopInputEvent::PointerButton {
                sequence: 2,
                button: DesktopPointerButton::Secondary,
                down: true,
            },
            DesktopInputEvent::Scroll {
                sequence: 3,
                horizontal: -2,
                vertical: 4,
            },
            DesktopInputEvent::Key {
                sequence: 4,
                key_code: 0x31,
                down: false,
            },
        ];
        for event in events {
            let encoded = event.encode().unwrap();
            assert_eq!(encoded.len(), DESKTOP_INPUT_BYTES);
            assert!(encoded.len() <= CtunStreamKind::DesktopInput.max_payload());
            assert_eq!(DesktopInputEvent::decode(&encoded).unwrap(), event);
        }
        let mut button = events[1].encode().unwrap();
        button[15] = 2;
        assert!(DesktopInputEvent::decode(&button).is_err());
        let mut pointer = events[0].encode().unwrap();
        pointer[22] = 1;
        assert!(DesktopInputEvent::decode(&pointer).is_err());
        assert!(DesktopInputEvent::decode(b"command=do-anything").is_err());
    }

    #[test]
    fn media_envelope_is_bounded_and_round_trips_without_content_logging() {
        let media = MediaFrame {
            sequence: 9,
            captured_at_micros: 42,
            width: 2,
            height: 1,
            stride: 8,
            pixel_format: 1,
            pixels: vec![7; 8],
        };
        let encoded = media.encode().unwrap();
        assert_eq!(MediaFrame::decode(&encoded).unwrap(), media);
        let debug = format!("{media:?}");
        assert!(debug.contains("pixels_len: 8"));
        assert!(!debug.contains("[7, 7"));
        let mut malformed = encoded;
        malformed[5] = 9;
        assert!(MediaFrame::decode(&malformed).is_err());
    }

    #[test]
    fn display_capture_request_is_fixed_and_bounded() {
        let request = DisplayCaptureRequest { display_index: 2 };
        let encoded = request.encode().unwrap();
        assert_eq!(encoded.len(), 9);
        assert_eq!(DisplayCaptureRequest::decode(&encoded).unwrap(), request);
        assert!(DisplayCaptureRequest { display_index: 256 }
            .encode()
            .is_err());
        assert!(DisplayCaptureRequest::decode(b"empty").is_err());

        let v3 = request
            .encode_preview_with_resolution(70, 1600, 900)
            .unwrap();
        assert_eq!(v3.len(), 14);
        assert_eq!(
            DisplayCaptureRequest::decode_preview_with_resolution(&v3).unwrap(),
            (request, false, Some(70), Some((1600, 900)))
        );
        assert!(request.encode_preview_with_resolution(70, 320, 240).is_err());
        assert!(request
            .encode_preview_with_resolution(70, 7680, 4320)
            .is_err());
    }

    #[test]
    fn display_inventory_is_bounded_and_round_trips_metadata_only() {
        let displays = vec![
            DisplayDescriptor {
                index: 0,
                width: 2560,
                height: 1440,
                origin_x: 0,
                origin_y: 0,
                input_width: 2560,
                input_height: 1440,
                primary: true,
            },
            DisplayDescriptor {
                index: 1,
                width: 1920,
                height: 1080,
                origin_x: -1920,
                origin_y: 120,
                input_width: 1920,
                input_height: 1080,
                primary: false,
            },
        ];
        let encoded = encode_display_inventory(&displays).unwrap();
        assert_eq!(decode_display_inventory(&encoded).unwrap(), displays);
        assert!(encode_display_inventory(&[]).is_err());
        assert!(decode_display_inventory(b"AXDL\x01\x00").is_err());
    }
}
