//! 被控端无线投屏接收与局域网发现宿主模块。
//!
//! 职责边界：
//! - 仅在远端授权（`permissions.mirror`）生效时由被控端启动，绑定随机本地端口、注册局域网 mDNS，
//!   并在授权撤销、会话结束或轮询超时时立即关闭所有监听、子进程与内存帧缓存。
//! - 同时承载四条移动设备投屏接入通道：
//!   1. 内置纯 Rust 局域网 HTTP/WebSocket 接收端（支持 6 位 PIN 与扫码页面 `GET /cast`，iOS Safari / Android Chrome 免装 App 可直接投屏，也支持移动端 Aixnn 直接推送 JPEG 帧）；
//!   2. 内置纯 Rust UPnP / DLNA MediaRenderer（SSDP 组播广播与 `M-SEARCH` 响应 + `AVTransport` SOAP 控制），使同局域网 Android / iOS 相册及视频 App 原生「投屏 / DLNA」菜单可直接发现被控端；
//!   3. Android 局域网/无线调试发现（`_adb-tls-connect._tcp.local.`、`_aixnn._udp.local.` 及受控 `adb devices -l` 探测，按用户选择抓取 `screencap -p` PNG 并压缩为有界 JPEG）；
//!   4. 原生 iOS AirPlay 接收桥接（检测到本机已安装 `uxplay` 时按外部进程拉起并解析其 stdout JPEG 帧，未安装时保持纯 Apache-2.0 构建且清晰上报 `airplay_available: false`）。

use axum::{
    // 本地代理已移除后仅保留 Bytes 解析上传帧体，避免多余依赖与告警。
    body::Bytes,
    extract::{
        ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::StreamExt;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use image::{codecs::jpeg::JpegDecoder, ImageDecoder, ImageReader};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rustls::pki_types::PrivateKeyDer;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket as Socket2, Type as SocketType};
use std::{
    collections::{BTreeMap, HashMap},
    io::{Cursor, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;

pub const MAX_JPEG_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = MAX_JPEG_BYTES + 4096;
const CAST_SERVICE_TYPE: &str = "_aixnn-cast._tcp.local.";
const ADB_TLS_SERVICE_TYPE: &str = "_adb-tls-connect._tcp.local.";
const AIXNN_SERVICE_TYPE: &str = "_aixnn._udp.local.";
const MAX_DISCOVERED_DEVICES: usize = 32;
const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const DLNA_MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// 局域网发现到的可投屏移动设备摘要（仅包含非敏感展示字段）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastDiscoveredDevice {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub protocol: String,
    #[serde(default)]
    pub address: Option<String>,
    pub connectable: bool,
}

/// 被控端当前各投屏接收引擎的实时可用状态。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastEngineStatus {
    pub airplay_available: bool,
    pub airplay_active: bool,
    pub airplay_detail: String,
    pub adb_available: bool,
    pub mdns_active: bool,
    /// 内置 UPnP / DLNA MediaRenderer SSDP 发现是否处于激活状态。
    #[serde(default)]
    pub dlna_active: bool,
    /// Windows 系统内置无线显示器（Miracast）接收器是否已安装，决定 Android 系统「无线显示」能否直接发现本机。
    #[serde(default)]
    pub miracast_available: bool,
    /// 本机是否已安装外部 FFmpeg（为控制安装包体积，不内置打包 FFmpeg，仅在缺失时提示用户按需下载）。
    #[serde(default)]
    pub ffmpeg_available: bool,
}

/// 经严格尺寸与大小边界校验后的投屏画面帧。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastFrame {
    pub width: u32,
    pub height: u32,
    pub jpeg_base64: String,
    pub sequence: u64,
    pub sender_name: String,
    pub platform: String,
    pub protocol: String,
}

/// 被控端无线投屏宿主的完整状态快照。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastSnapshot {
    pub receiver_name: String,
    pub pin: String,
    pub lan_urls: Vec<String>,
    pub engines: CastEngineStatus,
    pub discovered_devices: Vec<CastDiscoveredDevice>,
    /// 当前活跃帧的全局序列号；为 0 表示目前无任何手机投屏画面（控制端据此清空残留画面）。
    #[serde(default)]
    pub latest_sequence: u64,
    pub frame: Option<CastFrame>,
    /// 当 DLNA 推送了视频流但本机未安装外部 FFmpeg 时，记录该视频名称以在被控端与控制端提示用户下载安装。
    #[serde(default)]
    pub dlna_missing_ffmpeg: Option<String>,
}

struct CastRuntimeState {
    receiver_name: String,
    pin: String,
    lan_urls: Vec<String>,
    dlna_udn: String,
    sequence: AtomicU64,
    next_sender_token: AtomicU64,
    active_sender_token: AtomicU64,
    active_dlna_token: AtomicU64,
    dlna_task_generation: AtomicU64,
    dlna_current_uri: Mutex<Option<String>>,
    dlna_title: Mutex<String>,
    dlna_transport_state: Mutex<String>,
    dlna_play_started_at: Mutex<Option<Instant>>,
    dlna_missing_ffmpeg: Mutex<Option<String>>,
    engines: Mutex<CastEngineStatus>,
    discovered_devices: Mutex<Vec<CastDiscoveredDevice>>,
    frame: Mutex<Option<CastFrame>>,
    capture_generation: AtomicU64,
    uxplay_child: Mutex<Option<Child>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl CastRuntimeState {
    fn allocate_sender_token(&self) -> u64 {
        self.next_sender_token
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    fn publish_raw_jpeg(
        &self,
        jpeg_bytes: &[u8],
        sender_name: &str,
        platform: &str,
        protocol: &str,
        sender_token: Option<u64>,
    ) -> Result<CastFrame, String> {
        let (width, height, normalized) = validate_and_normalize_jpeg(jpeg_bytes)?;
        let token = sender_token.unwrap_or_else(|| self.allocate_sender_token());
        self.active_sender_token.store(token, Ordering::Release);
        let sequence = self
            .sequence
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let frame = CastFrame {
            width,
            height,
            jpeg_base64: STANDARD.encode(normalized),
            sequence,
            sender_name: sanitize_label(sender_name, "Mobile device"),
            platform: sanitize_platform(platform),
            protocol: sanitize_protocol(protocol),
        };
        if let Ok(mut guard) = self.frame.lock() {
            *guard = Some(frame.clone());
        }
        // 已成功收到真实投屏帧时同步清除缺失 FFmpeg 提示，避免浏览器扫码或静态图片投屏被旧提示干扰。
        if let Ok(mut guard) = self.dlna_missing_ffmpeg.lock() {
            *guard = None;
        }
        Ok(frame)
    }

    fn clear_frame(&self) {
        self.active_sender_token.store(0, Ordering::Release);
        if let Ok(mut guard) = self.frame.lock() {
            *guard = None;
        }
    }

    /// 清理 DLNA 播放计时与缺失 FFmpeg 提示状态，避免切换媒体或停止投屏后仍残留旧提示。
    fn clear_dlna_state(&self) {
        if let Ok(mut guard) = self.dlna_missing_ffmpeg.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.dlna_play_started_at.lock() {
            *guard = None;
        }
    }

    /// 仅当关闭方仍是当前活跃推流源时才清空画面，避免晚到的断连覆盖新连接上的手机画面。
    fn clear_frame_if_owner(&self, token: u64) {
        if token == 0 {
            return;
        }
        if self
            .active_sender_token
            .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Ok(mut guard) = self.frame.lock() {
                *guard = None;
            }
        }
    }

    fn snapshot(&self, after_sequence: Option<u64>) -> CastSnapshot {
        // 每次生成快照时实时检测外部 FFmpeg，确保用户按提示安装后无需重启投屏会话即可立即识别。
        let ffmpeg_available = find_ffmpeg_binary().is_some();
        let engines = if let Ok(mut guard) = self.engines.lock() {
            guard.ffmpeg_available = ffmpeg_available;
            guard.clone()
        } else {
            CastEngineStatus {
                airplay_available: false,
                airplay_active: false,
                airplay_detail: "Engine status unavailable".into(),
                adb_available: false,
                mdns_active: false,
                dlna_active: false,
                miracast_available: false,
                ffmpeg_available,
            }
        };
        let dlna_missing_ffmpeg = self
            .dlna_missing_ffmpeg
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let discovered_devices = self
            .discovered_devices
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let (latest_sequence, frame) = self
            .frame
            .lock()
            .ok()
            .map(|guard| match guard.as_ref() {
                Some(current) => {
                    let seq = current.sequence;
                    // 仅当控制端已持有的序号与当前帧完全一致时才跳过载荷；
                    // 若序列号回绕或状态重建导致差异，立即下发完整帧避免画面卡在等待状态。
                    let payload = if after_sequence == Some(seq) {
                        None
                    } else {
                        Some(current.clone())
                    };
                    (seq, payload)
                }
                None => (0, None),
            })
            .unwrap_or((0, None));
        CastSnapshot {
            receiver_name: self.receiver_name.clone(),
            pin: self.pin.clone(),
            lan_urls: self.lan_urls.clone(),
            engines,
            discovered_devices,
            latest_sequence,
            frame,
            dlna_missing_ffmpeg,
        }
    }
}

/// 检测 Windows 宿主机是否已安装系统「无线显示器 / Miracast 接收端」(PPIProjection Receiver.exe)。
fn is_windows_miracast_available() -> bool {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join(r"SystemApps\Microsoft.PPIProjection_cw5n1h2txyewy\Receiver.exe")
            .is_file()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 被控端无线投屏会话宿主：Drop 时自动注销 mDNS、停止 HTTP/HTTPS/WS 并清理子进程。
pub struct WirelessCastHost {
    state: Arc<CastRuntimeState>,
    shutdown_tx: watch::Sender<bool>,
    mdns_advertiser: Mutex<Option<(ServiceDaemon, String)>>,
    _fallback_listener: Option<StdTcpListener>,
    #[cfg(test)]
    http_port: u16,
    #[cfg(test)]
    https_port: Option<u16>,
}

impl WirelessCastHost {
    pub fn start(receiver_name: String) -> Result<Self, String> {
        let receiver_name = sanitize_label(&receiver_name, "Aixnn Cast Receiver");
        let pin = generate_pin()?;
        let listener = StdTcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|error| format!("Unable to bind wireless cast receiver: {error}"))?;
        let http_port = listener
            .local_addr()
            .map_err(|error| format!("Unable to read cast receiver port: {error}"))?
            .port();
        let lan_ips = lan_ipv4_addresses();

        // 在局域网独立端口上生成包含本机 LAN IP SAN 的自签名 HTTPS 监听器，
        // 让手机浏览器进入 Secure Context 以启用 getUserMedia 实时相机投屏。
        let https_setup = StdTcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .ok()
            .and_then(|tls_listener| {
                let tls_port = tls_listener.local_addr().ok()?.port();
                let acceptor = build_cast_tls_acceptor(&lan_ips).ok()?;
                Some((tls_listener, tls_port, acceptor))
            });
        let has_runtime = tokio::runtime::Handle::try_current().is_ok();
        let active_https_port = if has_runtime {
            https_setup.as_ref().map(|(_, p, _)| *p)
        } else {
            None
        };
        let (cast_scheme, cast_port) = match active_https_port {
            Some(p) => ("https", p),
            None => ("http", http_port),
        };
        let lan_urls = if lan_ips.is_empty() {
            vec![format!("{cast_scheme}://127.0.0.1:{cast_port}/cast?pin={pin}")]
        } else {
            lan_ips
                .iter()
                .map(|ip| format!("{cast_scheme}://{ip}:{cast_port}/cast?pin={pin}"))
                .collect()
        };

        let uxplay_path = find_uxplay_binary();
        let adb_path = find_adb_binary();
        let airplay_detail = if uxplay_path.is_some() {
            "AirPlay receiver ready (uxplay)".to_owned()
        } else {
            "AirPlay binary (uxplay) not found; use Safari / QR code or install uxplay for native AirPlay".to_owned()
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let dlna_udn = generate_dlna_udn()?;
        let state = Arc::new(CastRuntimeState {
            receiver_name: receiver_name.clone(),
            pin: pin.clone(),
            lan_urls,
            dlna_udn,
            sequence: AtomicU64::new(0),
            next_sender_token: AtomicU64::new(0),
            active_sender_token: AtomicU64::new(0),
            active_dlna_token: AtomicU64::new(0),
            dlna_task_generation: AtomicU64::new(0),
            dlna_current_uri: Mutex::new(None),
            dlna_title: Mutex::new("DLNA 设备".to_owned()),
            dlna_transport_state: Mutex::new("STOPPED".to_owned()),
            dlna_play_started_at: Mutex::new(None),
            dlna_missing_ffmpeg: Mutex::new(None),
            engines: Mutex::new(CastEngineStatus {
                airplay_available: uxplay_path.is_some(),
                airplay_active: false,
                airplay_detail,
                adb_available: adb_path.is_some(),
                mdns_active: false,
                dlna_active: false,
                miracast_available: is_windows_miracast_available(),
                ffmpeg_available: find_ffmpeg_binary().is_some(),
            }),
            discovered_devices: Mutex::new(Vec::new()),
            frame: Mutex::new(None),
            capture_generation: AtomicU64::new(0),
            uxplay_child: Mutex::new(None),
            shutdown_rx: shutdown_rx.clone(),
        });

        let mut mdns_advertiser = None;
        let mut fallback_listener = None;

        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            listener
                .set_nonblocking(true)
                .map_err(|error| format!("Unable to configure cast listener: {error}"))?;
            let state_for_http = Arc::clone(&state);
            let mut http_shutdown = shutdown_rx.clone();
            runtime.spawn(async move {
                let Ok(tokio_listener) = tokio::net::TcpListener::from_std(listener) else {
                    return;
                };
                let app = build_cast_router(state_for_http);
                let server = axum::serve(tokio_listener, app).with_graceful_shutdown(async move {
                    wait_for_shutdown(&mut http_shutdown).await;
                });
                let _ = server.await;
            });

            if let Some((https_listener, _tls_port, tls_acceptor)) = https_setup {
                if https_listener.set_nonblocking(true).is_ok() {
                    spawn_cast_https_server(
                        https_listener,
                        tls_acceptor,
                        Arc::clone(&state),
                        shutdown_rx.clone(),
                    );
                }
            }

            if let Ok((daemon, fullname)) =
                start_cast_mdns_advertiser(&receiver_name, cast_port, &lan_ips, cast_scheme)
            {
                if let Ok(mut engines) = state.engines.lock() {
                    engines.mdns_active = true;
                }
                mdns_advertiser = Some((daemon, fullname));
            }

            // 启动纯 Rust UPnP/DLNA SSDP 响应器，LOCATION 固定使用明文 http:// 端口以兼容所有手机 DLNA 客户端。
            if let Some(&primary_ip) = lan_ips.first() {
                spawn_dlna_ssdp_responder(
                    Arc::clone(&state),
                    primary_ip,
                    http_port,
                    shutdown_rx.clone(),
                );
            }

            // 后台定期发现局域网内 Android 无线调试设备与移动 Aixnn 节点。
            let state_for_discovery = Arc::clone(&state);
            let mut discovery_shutdown = shutdown_rx.clone();
            runtime.spawn(async move {
                loop {
                    let discovered = tokio::task::spawn_blocking(discover_mobile_cast_targets)
                        .await
                        .unwrap_or_default();
                    if let Ok(mut guard) = state_for_discovery.discovered_devices.lock() {
                        *guard = discovered;
                    }
                    tokio::select! {
                        _ = wait_for_shutdown(&mut discovery_shutdown) => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            });

            // 若宿主机存在 uxplay，则拉起外部 AirPlay 镜像接收进程并把 stdout JPEG 写入共享帧槽。
            if let Some(uxplay_bin) = uxplay_path {
                spawn_uxplay_bridge(Arc::clone(&state), uxplay_bin, shutdown_rx);
            }
        } else {
            fallback_listener = Some(listener);
        }

        Ok(Self {
            state,
            shutdown_tx,
            mdns_advertiser: Mutex::new(mdns_advertiser),
            _fallback_listener: fallback_listener,
            #[cfg(test)]
            http_port,
            #[cfg(test)]
            https_port: active_https_port,
        })
    }

    pub fn snapshot(&self, after_sequence: Option<u64>) -> CastSnapshot {
        self.state.snapshot(after_sequence)
    }

    #[cfg(test)]
    pub fn port(&self) -> Option<u16> {
        self.state.lan_urls.first().and_then(|url| {
            let without_scheme = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))?;
            let host_port = without_scheme.split('/').next()?;
            host_port.rsplit(':').next()?.parse::<u16>().ok()
        })
    }

    #[cfg(test)]
    pub fn http_port(&self) -> u16 {
        self.http_port
    }

    #[cfg(test)]
    pub fn https_port(&self) -> Option<u16> {
        self.https_port
    }

    #[cfg(test)]
    pub fn pin(&self) -> &str {
        &self.state.pin
    }

    /// 控制端主动选择已发现的 Android 设备并启动受控屏幕抓取流。
    pub fn select_device(&self, device_id: &str) -> Result<(), String> {
        let target = self
            .state
            .discovered_devices
            .lock()
            .map_err(|_| "Discovered device list unavailable")?
            .iter()
            .find(|item| item.id == device_id)
            .cloned()
            .ok_or_else(|| "Selected mobile device is no longer visible on LAN".to_owned())?;

        if !target.connectable {
            return Err(format!(
                "{} must initiate projection from its screen or AirPlay menu",
                target.name
            ));
        }
        let Some(adb_bin) = find_adb_binary() else {
            return Err("Android platform tools (adb) were not found on target device".into());
        };
        let generation = self
            .state
            .capture_generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let state = Arc::clone(&self.state);
        let mut shutdown = self.shutdown_tx.subscribe();

        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Err("Wireless cast runtime unavailable".into());
        };
        runtime.spawn(async move {
            let serial = match target.protocol.as_str() {
                "adb_lan" => {
                    let Some(address) = target.address.clone() else {
                        return;
                    };
                    let adb_connect_bin = adb_bin.clone();
                    let addr_for_connect = address.clone();
                    let ok = tokio::task::spawn_blocking(move || {
                        run_adb_bounded(&adb_connect_bin, &["connect", &addr_for_connect]).is_ok()
                    })
                    .await
                    .unwrap_or(false);
                    if !ok {
                        return;
                    }
                    address
                }
                "adb_usb" => target.address.unwrap_or(target.id),
                _ => return,
            };

            let adb_token = state.allocate_sender_token();
            loop {
                if *shutdown.borrow_and_update()
                    || state.capture_generation.load(Ordering::Acquire) != generation
                {
                    break;
                }
                let adb_cap_bin = adb_bin.clone();
                let serial_clone = serial.clone();
                let frame_result = tokio::task::spawn_blocking(move || {
                    capture_adb_screencap_jpeg(&adb_cap_bin, &serial_clone)
                })
                .await;
                match frame_result {
                    Ok(Ok(jpeg)) => {
                        let _ = state.publish_raw_jpeg(
                            &jpeg,
                            &target.name,
                            &target.platform,
                            &target.protocol,
                            Some(adb_token),
                        );
                    }
                    _ => {
                        tokio::select! {
                            _ = wait_for_shutdown(&mut shutdown) => break,
                            _ = tokio::time::sleep(Duration::from_millis(600)) => {}
                        }
                        continue;
                    }
                }
                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown) => break,
                    _ = tokio::time::sleep(Duration::from_millis(180)) => {}
                }
            }
            state.clear_frame_if_owner(adb_token);
        });
        Ok(())
    }

    pub fn disconnect_sender(&self) {
        self.state
            .capture_generation
            .fetch_add(1, Ordering::AcqRel);
        self.state
            .dlna_task_generation
            .fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.dlna_transport_state.lock() {
            *guard = "STOPPED".to_owned();
        }
        self.state.clear_dlna_state();
        self.state.clear_frame();
    }
}

impl Drop for WirelessCastHost {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state
            .capture_generation
            .fetch_add(1, Ordering::AcqRel);
        self.state
            .dlna_task_generation
            .fetch_add(1, Ordering::AcqRel);
        self.state.clear_dlna_state();
        self.state.clear_frame();
        if let Ok(mut child_guard) = self.state.uxplay_child.lock() {
            if let Some(mut child) = child_guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Ok(mut mdns_guard) = self.mdns_advertiser.lock() {
            if let Some((daemon, fullname)) = mdns_guard.take() {
                let _ = daemon.unregister(&fullname);
                let _ = daemon.shutdown();
            }
        }
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 为局域网 /cast 页面生成含本机 LAN IP SAN 的自签名 HTTPS 接收器，使手机浏览器进入安全上下文以启用实时相机。
fn build_cast_tls_acceptor(lan_ips: &[Ipv4Addr]) -> Result<TlsAcceptor, String> {
    crate::tls::initialize();
    let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    for ip in lan_ips {
        let s = ip.to_string();
        if !sans.contains(&s) {
            sans.push(s);
        }
    }
    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|error| format!("Unable to generate wireless cast TLS certificate: {error}"))?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|error| format!("Unable to configure wireless cast TLS server: {error}"))?;
    // 强制 HTTP/1.1 ALPN，确保 HTTPS 下 WebSocket Upgrade 与 fetch 帧推流均稳定工作。
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn spawn_cast_https_server(
    std_listener: StdTcpListener,
    tls_acceptor: TlsAcceptor,
    state: Arc<CastRuntimeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let Ok(tokio_listener) = tokio::net::TcpListener::from_std(std_listener) else {
            return;
        };
        let app = build_cast_router(state);
        loop {
            let accepted = tokio::select! {
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                res = tokio_listener.accept() => res,
            };
            let Ok((tcp, _peer)) = accepted else {
                continue;
            };
            let acceptor = tls_acceptor.clone();
            let router = app.clone();
            let mut conn_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(Duration::from_secs(8), acceptor.accept(tcp)).await
                else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let mut r = router.clone();
                    async move { r.call(req.map(axum::body::Body::new)).await }
                });
                let conn = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades();
                tokio::pin!(conn);
                tokio::select! {
                    _ = wait_for_shutdown(&mut conn_shutdown) => {}
                    _ = &mut conn => {}
                }
            });
        }
    });
}

fn build_cast_router(state: Arc<CastRuntimeState>) -> Router {
    Router::new()
        .route("/cast", get(serve_cast_page))
        .route("/api/cast/info", get(cast_info_handler))
        .route("/api/cast/frame", post(post_cast_frame_handler))
        .route("/ws/cast", get(cast_ws_handler))
        // 标准 UPnP / DLNA MediaRenderer 描述、SOAP 控制与 GENA 事件订阅接口。
        .route("/dlna/device.xml", get(dlna_device_xml_handler))
        .route("/dlna/avtransport.xml", get(dlna_avtransport_scpd_handler))
        .route("/dlna/rendering.xml", get(dlna_rendering_scpd_handler))
        .route("/dlna/connection.xml", get(dlna_connection_scpd_handler))
        .route("/dlna/control/avtransport", post(dlna_avtransport_control_handler))
        .route("/dlna/control/rendering", post(dlna_rendering_control_handler))
        .route("/dlna/control/connection", post(dlna_connection_control_handler))
        .route("/dlna/event/:service", any(dlna_event_handler))
        .with_state(state)
}

#[derive(Deserialize)]
struct CastQueryParams {
    #[serde(default)]
    pin: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    protocol: String,
}

async fn serve_cast_page(State(state): State<Arc<CastRuntimeState>>) -> impl IntoResponse {
    // 移动端免装 App 无线投屏页面：同时兼容 iOS Safari（相机/媒体投影）与 Android Chrome（屏幕共享/相机/媒体）。
    let title = html_escape(&state.receiver_name);
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>{title} · 无线投屏</title>
<style>
  :root {{ color-scheme: light dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
  body {{ margin: 0; padding: 20px; background: #0f172a; color: #f8fafc; }}
  .card {{ max-width: 460px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 18px; }}
  h1 {{ font-size: 18px; margin: 0 0 6px; }}
  p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 16px; }}
  label {{ display: block; font-size: 13px; margin-bottom: 12px; }}
  input {{ width: 100%; box-sizing: border-box; margin-top: 6px; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 15px; }}
  .actions {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }}
  button, label.file-btn {{ display: inline-flex; justify-content: center; align-items: center; gap: 7px; min-height: 40px; padding: 8px 12px; border-radius: 10px; border: 1px solid #3b82f6; background: #2563eb; color: #fff; font-size: 13.5px; font-weight: 500; cursor: pointer; text-align: center; box-sizing: border-box; }}
  button svg, label.file-btn svg {{ width: 16px; height: 16px; flex: none; }}
  button.sec, label.file-btn.sec {{ background: #334155; border-color: #475569; }}
  button.stop {{ background: #dc2626; border-color: #ef4444; grid-column: 1 / -1; }}
  #status {{ margin-top: 12px; font-size: 13px; color: #cbd5e1; }}
  /* 镜头/视频预览容器：将切换前后镜头悬浮于右上角而非挤占主功能按钮区，贴合移动相机交互习惯。 */
  .video-stage {{ position: relative; margin-top: 12px; border-radius: 12px; overflow: hidden; background: #020617; }}
  .video-stage[hidden] {{ display: none; }}
  .video-stage video {{ display: block; width: 100%; max-height: 280px; object-fit: contain; background: #020617; margin: 0; border-radius: 0; }}
  .cam-flip-overlay {{ position: absolute; top: 10px; right: 10px; z-index: 2; min-height: 32px; padding: 5px 10px; border-radius: 999px; border: 1px solid rgba(255, 255, 255, 0.24); background: rgba(15, 23, 42, 0.72); backdrop-filter: blur(8px); color: #f8fafc; font-size: 12px; font-weight: 500; }}
  .cam-flip-overlay[hidden] {{ display: none; }}
  @media (prefers-color-scheme: light) {{
    body {{ background: #f1f5f9; color: #0f172a; }}
    .card {{ background: #ffffff; border-color: #cbd5e1; }}
    p.sub {{ color: #64748b; }}
    input {{ background: #f8fafc; color: #0f172a; border-color: #cbd5e1; }}
    button.sec, label.file-btn.sec {{ background: #e2e8f0; border-color: #cbd5e1; color: #0f172a; }}
    #status {{ color: #334155; }}
  }}
</style>
</head>
<body>
<div class="card">
  <h1>{title}</h1>
  <p class="sub">无线投屏接收端 · 请输入投屏码或直接开始投影到控制端与被控端双屏</p>
  <label>设备名称<input id="devName" placeholder="例如：iPhone / Android 手机"></label>
  <label>6 位投屏 PIN 码<input id="pin" inputmode="numeric" maxlength="6" placeholder="请输入 6 位数字投屏码"></label>
  <div class="actions">
    <button id="btnScreen" type="button" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/></svg><span>共享屏幕</span></button>
    <button id="btnCam" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m16 13 5.223 3.482a.5.5 0 0 0 .777-.416V7.87a.5.5 0 0 0-.752-.432L16 10.5"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><span>实时相机投屏</span></button>
    <label class="file-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg><span>照片或视频投影</span><input id="photoInput" type="file" accept="image/*,video/*" hidden></label>
    <label class="file-btn sec"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z"/><circle cx="12" cy="13" r="3"/></svg><span>拍照直接投影</span><input id="cameraPhotoInput" type="file" accept="image/*" capture="environment" hidden></label>
    <button id="btnStop" type="button" class="stop" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg><span>停止投屏</span></button>
  </div>
  <p class="sub" style="margin:12px 0 0;font-size:12px;">DLNA 视频/相册投屏：请在视频或相册 App 内点击「投屏 / TV / DLNA」并选择 <strong>Aixnn - {title}</strong>（Android 系统设置里的「无线显示/投屏」仅支持 Miracast，不支持 DLNA）；或直接使用上方按钮开启实时相机 / 照片视频双端投影。</p>
  <div id="status">待命：可开启实时相机，或选择照片/视频立即双端投影</div>
  <div id="videoStage" class="video-stage" hidden>
    <video id="preview" playsinline muted autoplay></video>
    <button id="btnFlipCam" type="button" class="cam-flip-overlay" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 19H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"/><path d="M13 5h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-5"/><circle cx="12" cy="12" r="3"/><path d="m18 22-3-3 3-3"/><path d="m6 2 3 3-3 3"/></svg><span id="flipLabel">切换镜头</span></button>
  </div>
  <canvas id="canvas" hidden></canvas>
</div>
<script>
const params = new URLSearchParams(location.search);
const pinEl = document.getElementById('pin');
const nameEl = document.getElementById('devName');
const statusEl = document.getElementById('status');
const videoStage = document.getElementById('videoStage');
const videoEl = document.getElementById('preview');
const canvasEl = document.getElementById('canvas');
const stopBtn = document.getElementById('btnStop');
const screenBtn = document.getElementById('btnScreen');
const camBtn = document.getElementById('btnCam');
const flipBtn = document.getElementById('btnFlipCam');
const flipLabel = document.getElementById('flipLabel');
if (params.get('pin')) pinEl.value = params.get('pin');
const isIos = /iPhone|iPad|iPod/i.test(navigator.userAgent);
const isAndroid = /Android/i.test(navigator.userAgent);
nameEl.value = isIos ? 'iPhone / iPad' : isAndroid ? 'Android 手机' : '移动设备';
// 手机浏览器普遍不提供网页端 getDisplayMedia；仅在浏览器支持且非移动端时展示共享屏幕按钮，避免误导。
if (navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === 'function' && !isIos && !isAndroid) {{
  screenBtn.hidden = false;
}}
if (!window.isSecureContext || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {{
  const camSpan = camBtn.querySelector('span');
  if (camSpan) camSpan.textContent = '实时相机需 HTTPS 链接';
  camBtn.disabled = true;
  flipBtn.hidden = true;
}}
let ws = null, stream = null, timer = null, fileUrl = null, camActive = false;
let facingMode = 'environment';
let wsOpen = false, useHttpFallback = false, httpPosting = false, activeSession = false;

function stopCast() {{
  activeSession = false;
  camActive = false;
  wsOpen = false;
  useHttpFallback = false;
  httpPosting = false;
  if (timer) {{ clearInterval(timer); timer = null; }}
  if (stream) {{ stream.getTracks().forEach(t => t.stop()); stream = null; }}
  if (fileUrl) {{ URL.revokeObjectURL(fileUrl); fileUrl = null; }}
  if (ws) {{ try {{ ws.close(); }} catch (_e) {{}} ws = null; }}
  videoEl.removeAttribute('src');
  videoEl.srcObject = null;
  videoStage.hidden = true;
  flipBtn.hidden = true;
  stopBtn.hidden = true;
  statusEl.textContent = '已停止投屏';
}}

function castHeaders(pin) {{
  const platform = isIos ? 'ios' : isAndroid ? 'android' : 'mobile';
  return {{
    'X-Cast-Pin': pin,
    'X-Cast-Sender': encodeURIComponent(nameEl.value.trim() || 'Mobile'),
    'X-Cast-Platform': platform,
    'X-Cast-Protocol': 'lan_web'
  }};
}}

// 限制单帧编码体积（<= 110 KiB），避免高清摄像头帧经 CTUN 中继传输时超出读取超时并维持流畅帧率。
const SOFT_TARGET_JPEG_BYTES = 110 * 1024;
function encodeAndSendCanvasFrame() {{
  if (!activeSession) return;
  if (ws && ws.readyState === 1) {{
    // WebSocket 发送缓冲区积压超过 256 KiB 时丢弃当前采样帧，防止延迟累积。
    if (ws.bufferedAmount > 256 * 1024) return;
  }} else if (!useHttpFallback || httpPosting) {{
    return;
  }}
  canvasEl.toBlob(blob => {{
    if (!blob || !activeSession) return;
    if (blob.size > SOFT_TARGET_JPEG_BYTES) {{
      canvasEl.toBlob(compact => sendFrameBlob(compact || blob), 'image/jpeg', 0.45);
      return;
    }}
    sendFrameBlob(blob);
  }}, 'image/jpeg', 0.62);
}}

function sendFrameBlob(blob) {{
  if (!blob || !activeSession) return;
  if (ws && ws.readyState === 1) {{
    blob.arrayBuffer().then(buf => {{ if (ws && ws.readyState === 1) ws.send(buf); }});
    return;
  }}
  if (!useHttpFallback || httpPosting) return;
  const pin = pinEl.value.trim();
  if (!pin) return;
  httpPosting = true;
  fetch('/api/cast/frame', {{
    method: 'POST',
    headers: castHeaders(pin),
    body: blob
  }}).then(resp => {{
    if (resp.status === 401 && activeSession) {{
      statusEl.textContent = 'PIN 校验失败，请核对 6 位投屏码';
      stopCast();
    }}
  }}).catch(() => {{}}).finally(() => {{ httpPosting = false; }});
}}

function connectTransport() {{
  const pin = pinEl.value.trim();
  if (!pin) {{ statusEl.textContent = '请先输入 6 位投屏码'; return false; }}
  activeSession = true;
  wsOpen = false;
  useHttpFallback = false;
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const platform = isIos ? 'ios' : isAndroid ? 'android' : 'mobile';
  const url = `${{proto}}//${{location.host}}/ws/cast?pin=${{encodeURIComponent(pin)}}&name=${{encodeURIComponent(nameEl.value.trim() || 'Mobile')}}&platform=${{platform}}&protocol=lan_web`;
  const sock = new WebSocket(url);
  // iOS Safari 对自签名证书页面内的 wss:// 可能静默阻断；1.2s 内未连上则自动切换同源 HTTPS POST 推流。
  const fallbackTimer = setTimeout(() => {{
    if (activeSession && ws === sock && !wsOpen) {{
      useHttpFallback = true;
      statusEl.textContent = '已连接接收端（HTTPS 通道），正在双端同步投影…';
    }}
  }}, 1200);
  sock.onopen = () => {{
    clearTimeout(fallbackTimer);
    wsOpen = true;
    statusEl.textContent = '已连接接收端，正在双端同步投影…';
  }};
  sock.onerror = () => {{
    if (activeSession && ws === sock && !wsOpen) {{
      clearTimeout(fallbackTimer);
      useHttpFallback = true;
      statusEl.textContent = '已切换至 HTTPS 通道，正在双端同步投影…';
    }}
  }};
  sock.onclose = () => {{
    clearTimeout(fallbackTimer);
    if (ws !== sock || !activeSession) return;
    if (!wsOpen) {{
      useHttpFallback = true;
      statusEl.textContent = '已切换至 HTTPS 通道，正在双端同步投影…';
      return;
    }}
    statusEl.textContent = '连接已断开（PIN 错误或对方已关闭接收）';
    stopCast();
  }};
  ws = sock;
  return true;
}}

async function startMedia(captureFn, showFlip) {{
  stopCast();
  if (!connectTransport()) return;
  try {{
    stream = await captureFn();
    camActive = Boolean(showFlip);
    videoEl.srcObject = stream;
    videoStage.hidden = false;
    flipBtn.hidden = !camActive;
    stopBtn.hidden = false;
    const ctx = canvasEl.getContext('2d');
    timer = setInterval(() => {{
      if (!activeSession || !videoEl.videoWidth || !videoEl.videoHeight) return;
      if ((!ws || ws.readyState !== 1) && !useHttpFallback) return;
      // 实时视频流缩放至长边 <= 960、短边 <= 540，降低跨节点 CTUN 帧负载并保障端到端流畅同步。
      const scale = Math.min(960 / Math.max(videoEl.videoWidth, videoEl.videoHeight), 540 / Math.min(videoEl.videoWidth, videoEl.videoHeight), 1);
      const w = Math.max(1, Math.round(videoEl.videoWidth * scale));
      const h = Math.max(1, Math.round(videoEl.videoHeight * scale));
      canvasEl.width = w; canvasEl.height = h;
      ctx.drawImage(videoEl, 0, 0, w, h);
      encodeAndSendCanvasFrame();
    }}, 180);
  }} catch (err) {{
    stopCast();
    statusEl.textContent = '无法采集画面：' + (err && err.message ? err.message : err);
  }}
}}
screenBtn.onclick = () => startMedia(() => navigator.mediaDevices.getDisplayMedia({{ video: true, audio: false }}), false);
camBtn.onclick = () => startMedia(() => navigator.mediaDevices.getUserMedia({{ video: {{ facingMode }}, audio: false }}), true);
flipBtn.onclick = () => {{
  facingMode = facingMode === 'environment' ? 'user' : 'environment';
  if (flipLabel) flipLabel.textContent = facingMode === 'environment' ? '切换前置' : '切换后置';
  if (stream && camActive) camBtn.click();
}};
async function handleMediaFileChange(e) {{
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const pin = pinEl.value.trim();
  if (!pin) {{ statusEl.textContent = '请先输入 6 位投屏码'; return; }}
  if (file.type && file.type.startsWith('video/')) {{
    stopCast();
    if (!connectTransport()) return;
    fileUrl = URL.createObjectURL(file);
    videoEl.src = fileUrl;
    videoEl.loop = true;
    videoStage.hidden = false;
    flipBtn.hidden = true;
    stopBtn.hidden = false;
    await videoEl.play().catch(() => {{}});
    const ctx = canvasEl.getContext('2d');
    timer = setInterval(() => {{
      if (!activeSession || !videoEl.videoWidth || !videoEl.videoHeight) return;
      if ((!ws || ws.readyState !== 1) && !useHttpFallback) return;
      const scale = Math.min(960 / Math.max(videoEl.videoWidth, videoEl.videoHeight), 540 / Math.min(videoEl.videoWidth, videoEl.videoHeight), 1);
      const w = Math.max(1, Math.round(videoEl.videoWidth * scale)), h = Math.max(1, Math.round(videoEl.videoHeight * scale));
      canvasEl.width = w; canvasEl.height = h;
      ctx.drawImage(videoEl, 0, 0, w, h);
      encodeAndSendCanvasFrame();
    }}, 180);
    return;
  }}
  const img = new Image();
  const objectUrl = URL.createObjectURL(file);
  img.onload = () => {{
    URL.revokeObjectURL(objectUrl);
    const scale = Math.min(1280 / Math.max(img.width, img.height), 720 / Math.min(img.width, img.height), 1);
    const w = Math.max(1, Math.round(img.width * scale)), h = Math.max(1, Math.round(img.height * scale));
    canvasEl.width = w; canvasEl.height = h;
    canvasEl.getContext('2d').drawImage(img, 0, 0, w, h);
    canvasEl.toBlob(async blob => {{
      const platform = isIos ? 'ios' : isAndroid ? 'android' : 'mobile';
      const resp = await fetch('/api/cast/frame', {{
        method: 'POST',
        headers: {{ 'X-Cast-Pin': pin, 'X-Cast-Sender': encodeURIComponent(nameEl.value.trim() || 'Mobile'), 'X-Cast-Platform': platform, 'X-Cast-Protocol': 'lan_web' }},
        body: blob
      }});
      statusEl.textContent = resp.ok ? '照片已投影到控制端与被控端' : '投影失败（请检查 PIN）';
    }}, 'image/jpeg', 0.8);
  }};
  img.onerror = () => URL.revokeObjectURL(objectUrl);
  img.src = objectUrl;
}}
document.getElementById('photoInput').onchange = handleMediaFileChange;
document.getElementById('cameraPhotoInput').onchange = handleMediaFileChange;
stopBtn.onclick = stopCast;
</script>
</body>
</html>"#
    );
    Html(html)
}

async fn cast_info_handler(State(state): State<Arc<CastRuntimeState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "receiver_name": state.receiver_name,
        "version": 1,
        "pin_required": true,
    }))
}

async fn post_cast_frame_handler(
    State(state): State<Arc<CastRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pin = headers
        .get("x-cast-pin")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(pin.as_bytes(), state.pin.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "Invalid cast PIN").into_response();
    }
    if body.len() > MAX_HTTP_BODY_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "Cast frame too large").into_response();
    }
    let raw_sender = headers
        .get("x-cast-sender")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("Mobile device");
    let sender = percent_decode_utf8(raw_sender);
    let platform = headers
        .get("x-cast-platform")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("mobile");
    let protocol = headers
        .get("x-cast-protocol")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("lan_http");
    match state.publish_raw_jpeg(&body, &sender, platform, protocol, None) {
        Ok(frame) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "ok": true, "sequence": frame.sequence })),
        )
            .into_response(),
        Err(reason) => (StatusCode::BAD_REQUEST, reason).into_response(),
    }
}

async fn cast_ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<CastQueryParams>,
    State(state): State<Arc<CastRuntimeState>>,
) -> Response {
    if !constant_time_eq(query.pin.as_bytes(), state.pin.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "Invalid cast PIN").into_response();
    }
    ws.max_message_size(MAX_HTTP_BODY_BYTES)
        .on_upgrade(move |socket| handle_cast_ws(socket, state, query))
}

async fn handle_cast_ws(
    mut socket: WebSocket,
    state: Arc<CastRuntimeState>,
    query: CastQueryParams,
) {
    let token = state.allocate_sender_token();
    let mut shutdown = state.shutdown_rx.clone();
    let mut sender_name = sanitize_label(&query.name, "Mobile device");
    let mut platform = sanitize_platform(&query.platform);
    let mut protocol = sanitize_protocol(&query.protocol);
    loop {
        let next = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => break,
            msg = socket.next() => msg,
        };
        let Some(Ok(message)) = next else { break };
        match message {
            AxumWsMsg::Binary(bytes) => {
                let _ = state.publish_raw_jpeg(
                    &bytes,
                    &sender_name,
                    &platform,
                    &protocol,
                    Some(token),
                );
            }
            AxumWsMsg::Text(text) => {
                if let Ok(meta) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(name) = meta.get("name").and_then(|v| v.as_str()) {
                        sender_name = sanitize_label(name, &sender_name);
                    }
                    if let Some(p) = meta.get("platform").and_then(|v| v.as_str()) {
                        platform = sanitize_platform(p);
                    }
                    if let Some(proto) = meta.get("protocol").and_then(|v| v.as_str()) {
                        protocol = sanitize_protocol(proto);
                    }
                }
            }
            AxumWsMsg::Close(_) => break,
            _ => {}
        }
    }
    state.clear_frame_if_owner(token);
}

/// 常量时间比对 6 位投屏 PIN，防止侧信道逐位猜解。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_pin() -> Result<String, String> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| "Unable to generate cast PIN".to_owned())?;
    let val = u32::from_le_bytes(bytes) % 1_000_000;
    Ok(format!("{val:06}"))
}

fn generate_dlna_udn() -> Result<String, String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|_| "Unable to generate DLNA device UDN".to_owned())?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// 通过向公网/网关探针执行无发包 UDP `connect`，读取系统默认路由所使用的真实局域网出口 IPv4。
fn default_route_ipv4() -> Option<Ipv4Addr> {
    for probe in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
    ] {
        let Ok(sock) = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            continue;
        };
        if sock.connect(SocketAddrV4::new(probe, 80)).is_err() {
            continue;
        }
        if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
            let ip = *local.ip();
            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
            {
                return Some(ip);
            }
        }
    }
    None
}

/// 识别 WSL / Hyper-V / Docker / VPN 等虚拟网卡，避免手机扫码与 mDNS 误选仅本机可达的虚拟网段。
pub fn is_virtual_or_tunnel_interface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if matches!(lower.as_str(), "lo" | "lo0") {
        return true;
    }
    if lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("br-")
    {
        return true;
    }
    [
        "vethernet",
        "wsl",
        "hyper-v",
        "default switch",
        "docker",
        "podman",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "zerotier",
        "tailscale",
        "wintun",
        "wireguard",
        "npcap",
        "virbr",
        "cni",
        "flannel",
        "hamachi",
        "radmin",
        "awdl",
        "llw",
        "anpi",
        "loopback",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 100 && (64..=127).contains(&oct[1])
}

fn rfc1918_subnet_rank(ip: Ipv4Addr) -> u8 {
    let oct = ip.octets();
    if oct[0] == 192 && oct[1] == 168 {
        0
    } else if oct[0] == 10 {
        1
    } else {
        2
    }
}

/// 按真实默认路由、物理网卡私有网段（192.168 > 10 > 172.16-31）对候选局域网 IPv4 排序，
/// 仅在不存在任何物理 LAN 地址时才回退至 CGNAT 或虚拟网卡地址。
pub fn rank_lan_ipv4_candidates(
    ifaces: &[(String, Ipv4Addr)],
    default_route: Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    let mut physical_rfc1918: Vec<Ipv4Addr> = Vec::new();
    let mut physical_cgnat: Vec<Ipv4Addr> = Vec::new();
    let mut virtual_private: Vec<Ipv4Addr> = Vec::new();
    let mut virtual_cgnat: Vec<Ipv4Addr> = Vec::new();

    for (name, ip) in ifaces {
        if ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            continue;
        }
        let is_virt = is_virtual_or_tunnel_interface(name);
        if ip.is_private() {
            let bucket = if is_virt {
                &mut virtual_private
            } else {
                &mut physical_rfc1918
            };
            if !bucket.contains(ip) {
                bucket.push(*ip);
            }
        } else if is_cgnat_ipv4(*ip) {
            let bucket = if is_virt {
                &mut virtual_cgnat
            } else {
                &mut physical_cgnat
            };
            if !bucket.contains(ip) {
                bucket.push(*ip);
            }
        }
    }

    physical_rfc1918.sort_by_key(|ip| {
        let is_default = u8::from(default_route != Some(*ip));
        (is_default, rfc1918_subnet_rank(*ip), ip.octets())
    });

    if !physical_rfc1918.is_empty() {
        return physical_rfc1918;
    }

    if !physical_cgnat.is_empty() {
        return physical_cgnat;
    }

    virtual_private.extend(virtual_cgnat);
    virtual_private
}

fn lan_ipv4_addresses() -> Vec<Ipv4Addr> {
    let Ok(ifaces) = get_if_addrs::get_if_addrs() else {
        return default_route_ipv4().into_iter().collect();
    };
    let candidates: Vec<(String, Ipv4Addr)> = ifaces
        .into_iter()
        .filter_map(|iface| match iface.ip() {
            IpAddr::V4(ip) => Some((iface.name, ip)),
            IpAddr::V6(_) => None,
        })
        .collect();
    rank_lan_ipv4_candidates(&candidates, default_route_ipv4())
}

fn start_cast_mdns_advertiser(
    receiver_name: &str,
    port: u16,
    lan_ips: &[Ipv4Addr],
    scheme: &str,
) -> Result<(ServiceDaemon, String), String> {
    let daemon = ServiceDaemon::new().map_err(|error| error.to_string())?;
    let mut ip_list: Vec<IpAddr> = lan_ips.iter().copied().map(IpAddr::V4).collect();
    if ip_list.is_empty() {
        ip_list.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let safe_instance = receiver_name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(32)
        .collect::<String>();
    let instance = if safe_instance.is_empty() {
        "aixnn-cast".to_owned()
    } else {
        safe_instance
    };
    let hostname = format!("{instance}.local.");
    let properties = HashMap::from([
        ("v".to_owned(), "1".to_owned()),
        ("name".to_owned(), receiver_name.to_owned()),
        ("proto".to_owned(), "lan_web".to_owned()),
        ("scheme".to_owned(), scheme.to_owned()),
    ]);
    let service = ServiceInfo::new(
        CAST_SERVICE_TYPE,
        &instance,
        &hostname,
        ip_list.as_slice(),
        port,
        properties,
    )
    .map_err(|error| error.to_string())?;
    let fullname = service.get_fullname().to_owned();
    daemon
        .register(service)
        .map_err(|error| error.to_string())?;
    Ok((daemon, fullname))
}

fn discover_mobile_cast_targets() -> Vec<CastDiscoveredDevice> {
    let mut devices = BTreeMap::<String, CastDiscoveredDevice>::new();
    // 1. 通过 mDNS 探测同局域网的 Android 无线调试设备与移动端 Aixnn 节点。
    if let Ok(daemon) = ServiceDaemon::new() {
        let adb_rx = daemon.browse(ADB_TLS_SERVICE_TYPE).ok();
        let aixnn_rx = daemon.browse(AIXNN_SERVICE_TYPE).ok();
        let deadline = Instant::now() + Duration::from_millis(900);
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            let slice = remaining.min(Duration::from_millis(120));
            if let Some(rx) = adb_rx.as_ref() {
                while let Ok(event) = rx.recv_timeout(slice) {
                    if let ServiceEvent::ServiceResolved(service) = event {
                        if let Some(dev) = device_from_adb_mdns(&service) {
                            devices.insert(dev.id.clone(), dev);
                        }
                    }
                }
            }
            if let Some(rx) = aixnn_rx.as_ref() {
                while let Ok(event) = rx.try_recv() {
                    if let ServiceEvent::ServiceResolved(service) = event {
                        if let Some(dev) = device_from_aixnn_mdns(&service) {
                            devices.insert(dev.id.clone(), dev);
                        }
                    }
                }
            }
            if devices.len() >= MAX_DISCOVERED_DEVICES {
                break;
            }
        }
        let _ = daemon.stop_browse(ADB_TLS_SERVICE_TYPE);
        let _ = daemon.stop_browse(AIXNN_SERVICE_TYPE);
        let _ = daemon.shutdown();
    }

    // 2. 通过受控只读 `adb devices -l` 发现已授权的 Android LAN/USB 设备。
    if let Some(adb_bin) = find_adb_binary() {
        if let Ok(output) = run_adb_bounded(&adb_bin, &["devices", "-l"]) {
            for dev in parse_adb_devices_list(&output) {
                devices.entry(dev.id.clone()).or_insert(dev);
                if devices.len() >= MAX_DISCOVERED_DEVICES {
                    break;
                }
            }
        }
    }

    devices
        .into_values()
        .take(MAX_DISCOVERED_DEVICES)
        .collect()
}

fn device_from_adb_mdns(service: &mdns_sd::ResolvedService) -> Option<CastDiscoveredDevice> {
    let port = service.get_port();
    if port == 0 {
        return None;
    }
    let ip = service
        .get_addresses_v4()
        .into_iter()
        .find(|ip| !ip.is_loopback() && !ip.is_link_local())?;
    let addr = format!("{ip}:{port}");
    let raw_name = service
        .get_fullname()
        .split('.')
        .next()
        .unwrap_or("Android LAN");
    Some(CastDiscoveredDevice {
        id: format!("adb-lan:{addr}"),
        name: sanitize_label(raw_name, "Android 无线设备"),
        platform: "android".into(),
        protocol: "adb_lan".into(),
        address: Some(addr),
        connectable: true,
    })
}

fn device_from_aixnn_mdns(service: &mdns_sd::ResolvedService) -> Option<CastDiscoveredDevice> {
    let props: HashMap<_, _> = service
        .get_properties()
        .iter()
        .map(|p| (p.key().to_owned(), p.val_str().to_owned()))
        .collect();
    let platform = props.get("os")?.to_ascii_lowercase();
    if platform != "android" && platform != "ios" {
        return None;
    }
    let device_id = props.get("id")?.to_owned();
    let name = props
        .get("name")
        .cloned()
        .unwrap_or_else(|| device_id.clone());
    let ip = service
        .get_addresses_v4()
        .into_iter()
        .find(|addr| !addr.is_loopback() && !addr.is_link_local())
        .map(|addr| addr.to_string());
    Some(CastDiscoveredDevice {
        id: format!("aixnn:{device_id}"),
        name: sanitize_label(&name, "Mobile"),
        platform,
        protocol: "aixnn_lan".into(),
        address: ip,
        connectable: false,
    })
}

fn parse_adb_devices_list(output: &str) -> Vec<CastDiscoveredDevice> {
    let mut out = Vec::new();
    for line in output.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        if state != "device" {
            continue;
        }
        let mut model = None;
        for token in parts {
            if let Some(value) = token.strip_prefix("model:") {
                model = Some(value.replace('_', " "));
            }
        }
        let is_lan = serial.contains(':');
        out.push(CastDiscoveredDevice {
            id: format!("adb:{serial}"),
            name: sanitize_label(model.as_deref().unwrap_or(serial), serial),
            platform: "android".into(),
            protocol: if is_lan {
                "adb_lan".into()
            } else {
                "adb_usb".into()
            },
            address: Some(serial.to_owned()),
            connectable: true,
        });
    }
    out
}

fn find_adb_binary() -> Option<PathBuf> {
    find_executable_in_paths(
        if cfg!(windows) { "adb.exe" } else { "adb" },
        &[
            #[cfg(windows)]
            dirs_home_subpath(r"AppData\Local\aixautobot\bin\adb.exe"),
            #[cfg(windows)]
            dirs_home_subpath(r"AppData\Local\Android\Sdk\platform-tools\adb.exe"),
            #[cfg(target_os = "macos")]
            Some(PathBuf::from("/opt/homebrew/bin/adb")),
        ],
    )
}

fn find_uxplay_binary() -> Option<PathBuf> {
    #[allow(unused_mut)]
    let mut extras = vec![
        #[cfg(windows)]
        dirs_home_subpath(r"AppData\Local\aixnn\tools\uxplay\uxplay.exe"),
        #[cfg(windows)]
        dirs_home_subpath(r"AppData\Local\Programs\UxPlay\uxplay.exe"),
        #[cfg(windows)]
        std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join(r"UxPlay\uxplay.exe")),
        #[cfg(target_os = "macos")]
        Some(PathBuf::from("/opt/homebrew/bin/uxplay")),
        #[cfg(unix)]
        Some(PathBuf::from("/usr/local/bin/uxplay")),
    ];
    // 兼容通过 `winget install leapbtw.uxplay` 安装到用户 WinGet Packages 目录的可执行文件。
    #[cfg(windows)]
    if let Some(packages_dir) = dirs_home_subpath(r"AppData\Local\Microsoft\WinGet\Packages") {
        if let Ok(entries) = std::fs::read_dir(packages_dir) {
            for entry in entries.flatten().take(64) {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !name.contains("uxplay") {
                    continue;
                }
                let root = entry.path();
                extras.push(Some(root.join("uxplay.exe")));
                if let Ok(sub) = std::fs::read_dir(&root) {
                    for child in sub.flatten().take(16) {
                        extras.push(Some(child.path().join("uxplay.exe")));
                    }
                }
            }
        }
    }
    find_executable_in_paths(
        if cfg!(windows) {
            "uxplay.exe"
        } else {
            "uxplay"
        },
        &extras,
    )
}

/// 探测宿主机是否已安装外部 FFmpeg（支持 PATH 及 Windows 常见包管理器/工具目录），避免把几十 MB 二进制打包进安装包。
fn find_ffmpeg_binary() -> Option<PathBuf> {
    find_executable_in_paths(
        if cfg!(windows) {
            "ffmpeg.exe"
        } else {
            "ffmpeg"
        },
        &[
            #[cfg(windows)]
            dirs_home_subpath(r"AppData\Local\aixnn\tools\ffmpeg\ffmpeg.exe"),
            #[cfg(windows)]
            std::env::var_os("LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join(r"Microsoft\WinGet\Links\ffmpeg.exe")),
            #[cfg(windows)]
            dirs_home_subpath(r"scoop\shims\ffmpeg.exe"),
            #[cfg(windows)]
            Some(PathBuf::from(r"C:\ProgramData\chocolatey\bin\ffmpeg.exe")),
            #[cfg(windows)]
            std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join(r"ffmpeg\bin\ffmpeg.exe")),
            #[cfg(target_os = "macos")]
            Some(PathBuf::from("/opt/homebrew/bin/ffmpeg")),
            #[cfg(unix)]
            Some(PathBuf::from("/usr/local/bin/ffmpeg")),
        ],
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
fn dirs_home_subpath(rel: &str) -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(rel))
}

fn find_executable_in_paths(name: &str, extra: &[Option<PathBuf>]) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for candidate in extra.iter().flatten() {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }
    None
}

const ADB_CMD_TIMEOUT: Duration = Duration::from_secs(4);
const ADB_SCREENCAP_TIMEOUT: Duration = Duration::from_secs(5);
const ADB_TEXT_STDOUT_LIMIT: usize = 64 * 1024;
const ADB_IMAGE_STDOUT_LIMIT: usize = 16 * 1024 * 1024;

/// 以硬超时与 stdout 字节上限执行外部命令，防止挂死的 adb 子进程阻塞线程池。
fn run_command_with_timeout_and_limit(
    mut cmd: Command,
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<Vec<u8>, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|error| error.to_string())?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Unable to capture command stdout".to_owned())?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0_u8; 8192];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.len() + n > max_stdout_bytes {
                        return Err("Command output exceeded bounded size".to_owned());
                    }
                    out.extend_from_slice(&buf[..n]);
                }
            }
        }
        Ok(out)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err("Command timed out".into());
            }
        }
    };
    let output = reader
        .join()
        .map_err(|_| "Command reader panicked".to_owned())??;
    if !status.success() {
        return Err("Command exited with failure".into());
    }
    Ok(output)
}

fn run_adb_bounded(adb: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(adb);
    crate::configure_background_command(&mut cmd);
    cmd.args(args);
    let bytes = run_command_with_timeout_and_limit(cmd, ADB_CMD_TIMEOUT, ADB_TEXT_STDOUT_LIMIT)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn capture_adb_screencap_jpeg(adb: &Path, serial: &str) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(adb);
    crate::configure_background_command(&mut cmd);
    cmd.args(["-s", serial, "exec-out", "screencap", "-p"]);
    let bytes =
        run_command_with_timeout_and_limit(cmd, ADB_SCREENCAP_TIMEOUT, ADB_IMAGE_STDOUT_LIMIT)?;
    if bytes.is_empty() {
        return Err("ADB screencap failed".into());
    }
    let img = ImageReader::new(Cursor::new(&bytes))
        .with_guessed_format()
        .map_err(|_| "Invalid Android screenshot format")?
        .decode()
        .map_err(|_| "Unable to decode Android screenshot")?;
    let (_, _, jpeg) = encode_dynamic_image_bounded(img)?;
    Ok(jpeg)
}

fn spawn_uxplay_bridge(
    state: Arc<CastRuntimeState>,
    uxplay_bin: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut cmd = Command::new(uxplay_bin);
    crate::configure_background_command(&mut cmd);
    cmd.args([
        "-n",
        &state.receiver_name,
        "-nh",
        "-vs",
        "videoconvert ! jpegenc quality=72 ! fdsink fd=1",
        "-as",
        "0",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    if crate::child_process_guard::bind_child_to_app_lifecycle(&mut child).is_err() {
        return;
    }
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    let stderr_pipe = child.stderr.take();
    if let Ok(mut guard) = state.uxplay_child.lock() {
        *guard = Some(child);
    }
    if let Ok(mut engines) = state.engines.lock() {
        engines.airplay_active = true;
    }

    if let Some(mut stderr) = stderr_pipe {
        let state_err = Arc::clone(&state);
        std::thread::spawn(move || {
            let mut captured = Vec::<u8>::with_capacity(512);
            let mut buf = [0_u8; 256];
            while captured.len() < 512 {
                match stderr.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remain = 512 - captured.len();
                        captured.extend_from_slice(&buf[..n.min(remain)]);
                    }
                }
            }
            let summary = String::from_utf8_lossy(&captured)
                .lines()
                .rev()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(ToOwned::to_owned);
            if let Some(detail) = summary {
                if let Ok(mut engines) = state_err.engines.lock() {
                    if !engines.airplay_active {
                        engines.airplay_detail = format!("uxplay exited: {detail}");
                    }
                }
            }
        });
    }

    let reader_alive = Arc::new(AtomicBool::new(true));
    let reader_flag = Arc::clone(&reader_alive);
    let state_reader = Arc::clone(&state);
    std::thread::spawn(move || {
        let airplay_token = state_reader.allocate_sender_token();
        let mut buffer = Vec::<u8>::with_capacity(64 * 1024);
        let mut chunk = [0_u8; 16 * 1024];
        while reader_flag.load(Ordering::Acquire) {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    // 防止恶意或畸形输出导致无界缓存增长。
                    if buffer.len() > 2 * 1024 * 1024 {
                        buffer.clear();
                        continue;
                    }
                    while let Some((jpeg, consumed)) = extract_next_jpeg(&buffer) {
                        let _ = state_reader.publish_raw_jpeg(
                            &jpeg,
                            "iPhone / iPad",
                            "ios",
                            "airplay",
                            Some(airplay_token),
                        );
                        buffer.drain(..consumed);
                    }
                }
            }
        }
        state_reader.clear_frame_if_owner(airplay_token);
        if let Ok(mut engines) = state_reader.engines.lock() {
            engines.airplay_active = false;
        }
    });

    tokio::spawn(async move {
        wait_for_shutdown(&mut shutdown_rx).await;
        reader_alive.store(false, Ordering::Release);
        if let Ok(mut guard) = state.uxplay_child.lock() {
            if let Some(mut child) = child_guard_take(&mut guard) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    });
}

fn child_guard_take(guard: &mut Option<Child>) -> Option<Child> {
    guard.take()
}

/// 按 JPEG 段标记长度解析下一帧，避免 EXIF/APP 段内嵌缩略图的 `FF D9` 导致提前截断。
fn extract_next_jpeg(buffer: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut search_from = 0;
    while let Some(rel) = buffer[search_from..].windows(2).position(|p| p == [0xff, 0xd8]) {
        let start = search_from + rel;
        let mut pos = start + 2;
        let mut in_entropy = false;
        loop {
            if in_entropy {
                if pos + 1 >= buffer.len() {
                    return None;
                }
                if buffer[pos] != 0xff {
                    pos += 1;
                    continue;
                }
                let next = buffer[pos + 1];
                if next == 0x00 || (0xd0..=0xd7).contains(&next) || next == 0xff {
                    pos += if next == 0xff { 1 } else { 2 };
                    continue;
                }
                if next == 0xd9 {
                    let end = pos + 2;
                    return Some((buffer[start..end].to_vec(), end));
                }
                // 熵编码后意外遇到 SOI，说明当前帧不完整，从新 SOI 重试。
                if next == 0xd8 {
                    break;
                }
                pos += 2;
                continue;
            }

            while pos < buffer.len() && buffer[pos] == 0xff {
                pos += 1;
            }
            if pos >= buffer.len() {
                return None;
            }
            let marker = buffer[pos];
            pos += 1;
            if marker == 0x00 || (0xd0..=0xd8).contains(&marker) {
                continue;
            }
            if marker == 0xd9 {
                return Some((buffer[start..pos].to_vec(), pos));
            }
            if pos + 2 > buffer.len() {
                return None;
            }
            let seg_len = u16::from_be_bytes([buffer[pos], buffer[pos + 1]]) as usize;
            if seg_len < 2 {
                break;
            }
            if pos + seg_len > buffer.len() {
                return None;
            }
            pos += seg_len;
            if marker == 0xda {
                in_entropy = true;
            }
        }
        search_from = start + 2;
    }
    None
}

/// 校验传入 JPEG 尺寸与字节上限；超出 1280×720（兼容竖屏 720×1280）或 256 KiB 时自动等比缩放重编码。
pub fn validate_and_normalize_jpeg(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    if bytes.len() < 4 || !bytes.starts_with(&[0xff, 0xd8]) || !bytes.ends_with(&[0xff, 0xd9]) {
        return Err("Invalid cast JPEG stream".into());
    }
    let decoder = JpegDecoder::new(Cursor::new(bytes)).map_err(|_| "Invalid cast JPEG header")?;
    let (width, height) = decoder.dimensions();
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return Err("Invalid cast frame dimensions".into());
    }
    if bytes.len() <= MAX_JPEG_BYTES && width.max(height) <= 1280 && height.min(width) <= 720 {
        return Ok((width, height, bytes.to_vec()));
    }
    let img = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| "Invalid cast JPEG payload")?
        .decode()
        .map_err(|_| "Unable to decode oversized cast JPEG")?;
    encode_dynamic_image_bounded(img)
}

/// 保持横竖屏宽高比，将图像缩放至长边 ≤ 1280、短边 ≤ 720 且 JPEG ≤ 256 KiB。
pub fn encode_dynamic_image_bounded(img: image::DynamicImage) -> Result<(u32, u32, Vec<u8>), String> {
    let (orig_w, orig_h) = (img.width().max(1), img.height().max(1));
    let long_side = orig_w.max(orig_h) as f64;
    let short_side = orig_w.min(orig_h) as f64;
    let mut scale = (1280.0 / long_side).min(720.0 / short_side).min(1.0);
    loop {
        let out_w = ((orig_w as f64) * scale).round().max(1.0) as u32;
        let out_h = ((orig_h as f64) * scale).round().max(1.0) as u32;
        let resized = if out_w == orig_w && out_h == orig_h {
            img.to_rgb8()
        } else {
            img.resize_exact(out_w, out_h, image::imageops::FilterType::Triangle)
                .to_rgb8()
        };
        for quality in [72, 55, 38] {
            let mut jpeg = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, quality)
                .encode(
                    resized.as_raw(),
                    out_w,
                    out_h,
                    image::ExtendedColorType::Rgb8,
                )
                .map_err(|_| "Unable to encode cast JPEG")?;
            if jpeg.len() <= MAX_JPEG_BYTES {
                return Ok((out_w, out_h, jpeg));
            }
        }
        if out_w == 1 && out_h == 1 {
            return Err("Cast frame exceeds bounded size".into());
        }
        scale *= 0.5;
    }
}

fn sanitize_label(input: &str, fallback: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    trimmed
        .chars()
        .filter(|ch| !ch.is_control())
        .take(48)
        .collect()
}

fn sanitize_platform(input: &str) -> String {
    match input.trim().to_ascii_lowercase().as_str() {
        "ios" => "ios".into(),
        "android" => "android".into(),
        _ => "mobile".into(),
    }
}

fn sanitize_protocol(input: &str) -> String {
    match input.trim().to_ascii_lowercase().as_str() {
        "airplay" => "airplay".into(),
        "dlna" => "dlna".into(),
        "adb_lan" => "adb_lan".into(),
        "adb_usb" => "adb_usb".into(),
        "aixnn_lan" => "aixnn_lan".into(),
        "lan_http" => "lan_http".into(),
        _ => "lan_web".into(),
    }
}

/// 解码来自 HTTP Header 的 percent-encoded UTF-8 名称（如中文手机名称）。
pub fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(text: &str) -> String {
    text.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// 生成符合 UPnP / DLNA DMR-1.50 规范的设备描述 XML；`friendlyName` 固定以 `Aixnn - ` 开头便于手机端检索。
#[cfg(test)]
pub fn dlna_device_xml(receiver_name: &str, udn: &str) -> String {
    dlna_device_xml_with_base(receiver_name, udn, None)
}

/// 生成带可选 `<URLBase>` 的 DLNA 设备描述 XML，兼容依赖显式 URLBase 解析相对路径的 Android UPnP 库（如 Cling/CyberLink）。
pub fn dlna_device_xml_with_base(
    receiver_name: &str,
    udn: &str,
    url_base: Option<&str>,
) -> String {
    let friendly = html_escape(&format!("Aixnn - {receiver_name}"));
    let escaped_udn = html_escape(udn);
    let url_base_xml = url_base
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|base| format!("\n  <URLBase>{}</URLBase>", html_escape(base)))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:dlna="urn:schemas-dlna-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>{url_base_xml}
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <dlna:X_DLNADOC xmlns:dlna="urn:schemas-dlna-org:device-1-0">DMR-1.50</dlna:X_DLNADOC>
    <dlna:X_DLNACAP xmlns:dlna="urn:schemas-dlna-org:device-1-0"></dlna:X_DLNACAP>
    <friendlyName>{friendly}</friendlyName>
    <manufacturer>Aixnn</manufacturer>
    <manufacturerURL>https://aixnn.com</manufacturerURL>
    <modelDescription>Aixnn Wireless Cast DLNA MediaRenderer</modelDescription>
    <modelName>Aixnn Cast</modelName>
    <modelNumber>1.0</modelNumber>
    <modelURL>https://aixnn.com</modelURL>
    <serialNumber>0001</serialNumber>
    <UDN>{escaped_udn}</UDN>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <serviceId>urn:upnp-org:serviceId:AVTransport</serviceId>
        <SCPDURL>/dlna/avtransport.xml</SCPDURL>
        <controlURL>/dlna/control/avtransport</controlURL>
        <eventSubURL>/dlna/event/avtransport</eventSubURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
        <serviceId>urn:upnp-org:serviceId:RenderingControl</serviceId>
        <SCPDURL>/dlna/rendering.xml</SCPDURL>
        <controlURL>/dlna/control/rendering</controlURL>
        <eventSubURL>/dlna/event/rendering</eventSubURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType>
        <serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId>
        <SCPDURL>/dlna/connection.xml</SCPDURL>
        <controlURL>/dlna/control/connection</controlURL>
        <eventSubURL>/dlna/event/connection</eventSubURL>
      </service>
    </serviceList>
    <presentationURL>/cast</presentationURL>
  </device>
</root>"#
    )
}

// 完整包含 argumentList 与 serviceStateTable 的 AVTransport/RenderingControl/ConnectionManager SCPD，
// 防止严格校验 SCPD 参数列表的手机投屏库（如 Cling / Platinum / 第三方投屏 SDK）忽略该设备。
const DLNA_AVTRANSPORT_SCPD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <actionList>
    <action>
      <name>SetAVTransportURI</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>CurrentURI</name><direction>in</direction><relatedStateVariable>AVTransportURI</relatedStateVariable></argument>
        <argument><name>CurrentURIMetaData</name><direction>in</direction><relatedStateVariable>AVTransportURIMetaData</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>Play</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Speed</name><direction>in</direction><relatedStateVariable>TransportPlaySpeed</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>Stop</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>Pause</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>Seek</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Unit</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_SeekMode</relatedStateVariable></argument>
        <argument><name>Target</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_SeekTarget</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetTransportInfo</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>CurrentTransportState</name><direction>out</direction><relatedStateVariable>TransportState</relatedStateVariable></argument>
        <argument><name>CurrentTransportStatus</name><direction>out</direction><relatedStateVariable>TransportStatus</relatedStateVariable></argument>
        <argument><name>CurrentSpeed</name><direction>out</direction><relatedStateVariable>TransportPlaySpeed</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetPositionInfo</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Track</name><direction>out</direction><relatedStateVariable>CurrentTrack</relatedStateVariable></argument>
        <argument><name>TrackDuration</name><direction>out</direction><relatedStateVariable>CurrentTrackDuration</relatedStateVariable></argument>
        <argument><name>TrackMetaData</name><direction>out</direction><relatedStateVariable>CurrentTrackMetaData</relatedStateVariable></argument>
        <argument><name>TrackURI</name><direction>out</direction><relatedStateVariable>CurrentTrackURI</relatedStateVariable></argument>
        <argument><name>RelTime</name><direction>out</direction><relatedStateVariable>RelativeTimePosition</relatedStateVariable></argument>
        <argument><name>AbsTime</name><direction>out</direction><relatedStateVariable>AbsoluteTimePosition</relatedStateVariable></argument>
        <argument><name>RelCount</name><direction>out</direction><relatedStateVariable>RelativeCounterPosition</relatedStateVariable></argument>
        <argument><name>AbsCount</name><direction>out</direction><relatedStateVariable>AbsoluteCounterPosition</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetMediaInfo</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>NrTracks</name><direction>out</direction><relatedStateVariable>NumberOfTracks</relatedStateVariable></argument>
        <argument><name>MediaDuration</name><direction>out</direction><relatedStateVariable>CurrentMediaDuration</relatedStateVariable></argument>
        <argument><name>CurrentURI</name><direction>out</direction><relatedStateVariable>AVTransportURI</relatedStateVariable></argument>
        <argument><name>CurrentURIMetaData</name><direction>out</direction><relatedStateVariable>AVTransportURIMetaData</relatedStateVariable></argument>
        <argument><name>NextURI</name><direction>out</direction><relatedStateVariable>NextAVTransportURI</relatedStateVariable></argument>
        <argument><name>NextURIMetaData</name><direction>out</direction><relatedStateVariable>NextAVTransportURIMetaData</relatedStateVariable></argument>
        <argument><name>PlayMedium</name><direction>out</direction><relatedStateVariable>PlaybackStorageMedium</relatedStateVariable></argument>
        <argument><name>RecordMedium</name><direction>out</direction><relatedStateVariable>RecordStorageMedium</relatedStateVariable></argument>
        <argument><name>WriteStatus</name><direction>out</direction><relatedStateVariable>RecordMediumWriteStatus</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetDeviceCapabilities</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>PlayMedia</name><direction>out</direction><relatedStateVariable>PossiblePlaybackStorageMedia</relatedStateVariable></argument>
        <argument><name>RecMedia</name><direction>out</direction><relatedStateVariable>PossibleRecordStorageMedia</relatedStateVariable></argument>
        <argument><name>RecQualityModes</name><direction>out</direction><relatedStateVariable>PossibleRecordQualityModes</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentTransportActions</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Actions</name><direction>out</direction><relatedStateVariable>CurrentTransportActions</relatedStateVariable></argument>
      </argumentList>
    </action>
  </actionList>
  <serviceStateTable>
    <stateVariable sendEvents="no"><name>TransportState</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>TransportStatus</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>TransportPlaySpeed</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>AVTransportURI</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>AVTransportURIMetaData</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>NextAVTransportURI</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>NextAVTransportURIMetaData</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>NumberOfTracks</name><dataType>ui4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentTrack</name><dataType>ui4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentTrackDuration</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentMediaDuration</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentTrackMetaData</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentTrackURI</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>RelativeTimePosition</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>AbsoluteTimePosition</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>RelativeCounterPosition</name><dataType>i4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>AbsoluteCounterPosition</name><dataType>i4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>PlaybackStorageMedium</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>RecordStorageMedium</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>RecordMediumWriteStatus</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>PossiblePlaybackStorageMedia</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>PossibleRecordStorageMedia</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>PossibleRecordQualityModes</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentTransportActions</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_InstanceID</name><dataType>ui4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_SeekMode</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_SeekTarget</name><dataType>string</dataType></stateVariable>
  </serviceStateTable>
</scpd>"#;

const DLNA_RENDERING_SCPD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <actionList>
    <action>
      <name>GetVolume</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Channel</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable></argument>
        <argument><name>CurrentVolume</name><direction>out</direction><relatedStateVariable>Volume</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>SetVolume</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Channel</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable></argument>
        <argument><name>DesiredVolume</name><direction>in</direction><relatedStateVariable>Volume</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetMute</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Channel</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable></argument>
        <argument><name>CurrentMute</name><direction>out</direction><relatedStateVariable>Mute</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>SetMute</name>
      <argumentList>
        <argument><name>InstanceID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_InstanceID</relatedStateVariable></argument>
        <argument><name>Channel</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Channel</relatedStateVariable></argument>
        <argument><name>DesiredMute</name><direction>in</direction><relatedStateVariable>Mute</relatedStateVariable></argument>
      </argumentList>
    </action>
  </actionList>
  <serviceStateTable>
    <stateVariable sendEvents="no"><name>Volume</name><dataType>ui2</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>Mute</name><dataType>boolean</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_InstanceID</name><dataType>ui4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_Channel</name><dataType>string</dataType></stateVariable>
  </serviceStateTable>
</scpd>"#;

const DLNA_CONNECTION_SCPD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <actionList>
    <action>
      <name>GetProtocolInfo</name>
      <argumentList>
        <argument><name>Source</name><direction>out</direction><relatedStateVariable>SourceProtocolInfo</relatedStateVariable></argument>
        <argument><name>Sink</name><direction>out</direction><relatedStateVariable>SinkProtocolInfo</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentConnectionIDs</name>
      <argumentList>
        <argument><name>ConnectionIDs</name><direction>out</direction><relatedStateVariable>CurrentConnectionIDs</relatedStateVariable></argument>
      </argumentList>
    </action>
    <action>
      <name>GetCurrentConnectionInfo</name>
      <argumentList>
        <argument><name>ConnectionID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_ConnectionID</relatedStateVariable></argument>
        <argument><name>RcsID</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_RcsID</relatedStateVariable></argument>
        <argument><name>AVTransportID</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_AVTransportID</relatedStateVariable></argument>
        <argument><name>ProtocolInfo</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_ProtocolInfo</relatedStateVariable></argument>
        <argument><name>PeerConnectionManager</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_ConnectionManager</relatedStateVariable></argument>
        <argument><name>PeerConnectionID</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_ConnectionID</relatedStateVariable></argument>
        <argument><name>Direction</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_Direction</relatedStateVariable></argument>
        <argument><name>Status</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_ConnectionStatus</relatedStateVariable></argument>
      </argumentList>
    </action>
  </actionList>
  <serviceStateTable>
    <stateVariable sendEvents="no"><name>SourceProtocolInfo</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>SinkProtocolInfo</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>CurrentConnectionIDs</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_ConnectionID</name><dataType>i4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_RcsID</name><dataType>i4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_AVTransportID</name><dataType>i4</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_ProtocolInfo</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_ConnectionManager</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_Direction</name><dataType>string</dataType></stateVariable>
    <stateVariable sendEvents="no"><name>A_ARG_TYPE_ConnectionStatus</name><dataType>string</dataType></stateVariable>
  </serviceStateTable>
</scpd>"#;

fn xml_response(xml: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=\"utf-8\"")],
        xml,
    )
        .into_response()
}

fn soap_ok_envelope(service_type: &str, action: &str, inner_xml: &str) -> Response {
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:{action}Response xmlns:u="{service_type}">
      {inner_xml}
    </u:{action}Response>
  </s:Body>
</s:Envelope>"#
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/xml; charset=\"utf-8\""),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

fn soap_fault_response(code: u16, description: &str) -> Response {
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <s:Fault>
      <faultcode>s:Client</faultcode>
      <faultstring>UPnPError</faultstring>
      <detail>
        <UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
          <errorCode>{code}</errorCode>
          <errorDescription>{}</errorDescription>
        </UPnPError>
      </detail>
    </s:Fault>
  </s:Body>
</s:Envelope>"#,
        html_escape(description)
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CONTENT_TYPE, "text/xml; charset=\"utf-8\"")],
        body,
    )
        .into_response()
}

async fn dlna_device_xml_handler(
    headers: HeaderMap,
    State(state): State<Arc<CastRuntimeState>>,
) -> Response {
    // 校验 HTTP Host 头后注入 <URLBase>，让部分老旧 Android UPnP 客户端也能直接拼接服务控制 URL。
    let url_base = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|host| {
            !host.is_empty()
                && host.len() <= 80
                && !host.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '<' | '>' | '"' | '\''))
        })
        .map(|host| format!("http://{host}/"));
    xml_response(dlna_device_xml_with_base(
        &state.receiver_name,
        &state.dlna_udn,
        url_base.as_deref(),
    ))
}

async fn dlna_avtransport_scpd_handler() -> Response {
    xml_response(DLNA_AVTRANSPORT_SCPD.to_owned())
}

async fn dlna_rendering_scpd_handler() -> Response {
    xml_response(DLNA_RENDERING_SCPD.to_owned())
}

async fn dlna_connection_scpd_handler() -> Response {
    xml_response(DLNA_CONNECTION_SCPD.to_owned())
}

fn parse_soap_action(headers: &HeaderMap, body: &str) -> String {
    if let Some(raw) = headers.get("soapaction").and_then(|v| v.to_str().ok()) {
        if let Some((_, action)) = raw.trim().trim_matches('"').rsplit_once('#') {
            if !action.is_empty() {
                return action.to_owned();
            }
        }
    }
    for action in [
        "SetAVTransportURI",
        "Play",
        "Stop",
        "Pause",
        "Seek",
        "GetTransportInfo",
        "GetPositionInfo",
        "GetMediaInfo",
        "GetDeviceCapabilities",
        "GetCurrentTransportActions",
        "GetProtocolInfo",
        "GetCurrentConnectionIDs",
        "GetCurrentConnectionInfo",
        "GetVolume",
        "SetVolume",
        "GetMute",
        "SetMute",
    ] {
        if body.contains(action) {
            return action.to_owned();
        }
    }
    String::new()
}

/// 从 SOAP 请求 XML 中提取指定标签内容并还原 XML 转义实体，用于解析 `CurrentURI` 等字段。
pub fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let lower_xml = xml.to_ascii_lowercase();
    let lower_tag = tag.to_ascii_lowercase();
    let open_plain = format!("<{lower_tag}>");
    let open_space = format!("<{lower_tag} ");
    let close_tag = format!("</{lower_tag}>");
    let start_idx = lower_xml
        .find(&open_plain)
        .or_else(|| lower_xml.find(&open_space))?;
    let gt_rel = lower_xml[start_idx..].find('>')?;
    let content_start = start_idx + gt_rel + 1;
    let end_rel = lower_xml[content_start..].find(&close_tag)?;
    Some(xml_unescape(
        xml[content_start..content_start + end_rel].trim(),
    ))
}

/// 校验 DLNA 推送媒体地址：允许手机局域网 IP 及公网 HTTP(S) 资源，阻断本机回环、未指定与云元数据链路地址（防 SSRF）。
pub fn validate_dlna_media_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| "Invalid DLNA media URL".to_owned())?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Only http/https DLNA media URLs are permitted".into());
    }
    let Some(host) = url.host_str() else {
        return Err("DLNA media URL missing host".into());
    };
    let lower_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
    {
        return Err("Localhost DLNA media URLs are blocked".into());
    }
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if blocked {
            return Err("Restricted IP address in DLNA media URL".into());
        }
    }
    Ok(url)
}

async fn dlna_avtransport_control_handler(
    State(state): State<Arc<CastRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > 64 * 1024 {
        return soap_fault_response(402, "SOAP body too large");
    }
    let body_text = String::from_utf8_lossy(&body);
    let action = parse_soap_action(&headers, &body_text);
    const SVC: &str = "urn:schemas-upnp-org:service:AVTransport:1";

    match action.as_str() {
        "SetAVTransportURI" => {
            let uri = extract_xml_tag_text(&body_text, "CurrentURI").unwrap_or_default();
            if uri.is_empty() {
                state.dlna_task_generation.fetch_add(1, Ordering::AcqRel);
                if let Ok(mut guard) = state.dlna_current_uri.lock() {
                    *guard = None;
                }
                if let Ok(mut guard) = state.dlna_transport_state.lock() {
                    *guard = "STOPPED".to_owned();
                }
                state.clear_dlna_state();
                return soap_ok_envelope(SVC, "SetAVTransportURI", "");
            }
            if let Err(reason) = validate_dlna_media_url(&uri) {
                return soap_fault_response(716, &reason);
            }
            // 新设置媒体 URI 时清空上一条缺失 FFmpeg 状态，准备迎接新一轮媒体探测。
            state.clear_dlna_state();
            // 从 DIDL-Lite 元数据解析片名（dc:title），在接收端与控制端界面直观显示当前播放视频名称。
            let title = extract_xml_tag_text(&body_text, "CurrentURIMetaData")
                .and_then(|meta| extract_xml_tag_text(&meta, "dc:title"))
                .map(|raw| sanitize_label(&raw, "DLNA 视频"))
                .unwrap_or_else(|| "DLNA 视频".to_owned());
            if let Ok(mut guard) = state.dlna_title.lock() {
                *guard = title;
            }
            if let Ok(mut guard) = state.dlna_current_uri.lock() {
                *guard = Some(uri);
            }
            soap_ok_envelope(SVC, "SetAVTransportURI", "")
        }
        "Play" => {
            let current_uri = state
                .dlna_current_uri
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            let Some(uri) = current_uri else {
                return soap_fault_response(716, "No CurrentURI set");
            };
            if validate_dlna_media_url(&uri).is_err() {
                return soap_fault_response(716, "Invalid CurrentURI");
            }
            if let Ok(mut guard) = state.dlna_transport_state.lock() {
                *guard = "PLAYING".to_owned();
            }
            if let Ok(mut guard) = state.dlna_play_started_at.lock() {
                *guard = Some(Instant::now());
            }
            let gen = state
                .dlna_task_generation
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let state_play = Arc::clone(&state);
            tokio::spawn(async move {
                project_dlna_uri_task(state_play, uri, gen).await;
            });
            soap_ok_envelope(SVC, "Play", "")
        }
        "Stop" => {
            state.dlna_task_generation.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut guard) = state.dlna_transport_state.lock() {
                *guard = "STOPPED".to_owned();
            }
            state.clear_dlna_state();
            let dlna_token = state.active_dlna_token.swap(0, Ordering::AcqRel);
            state.clear_frame_if_owner(dlna_token);
            soap_ok_envelope(SVC, "Stop", "")
        }
        "Pause" => {
            state.dlna_task_generation.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut guard) = state.dlna_transport_state.lock() {
                *guard = "PAUSED_PLAYBACK".to_owned();
            }
            state.clear_dlna_state();
            soap_ok_envelope(SVC, "Pause", "")
        }
        "Seek" => soap_ok_envelope(SVC, "Seek", ""),
        "GetTransportInfo" => {
            let transport_state = state
                .dlna_transport_state
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_else(|_| "STOPPED".to_owned());
            soap_ok_envelope(
                SVC,
                "GetTransportInfo",
                &format!(
                    "<CurrentTransportState>{}</CurrentTransportState><CurrentTransportStatus>OK</CurrentTransportStatus><CurrentSpeed>1</CurrentSpeed>",
                    html_escape(&transport_state)
                ),
            )
        }
        "GetPositionInfo" => {
            let uri = state
                .dlna_current_uri
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
                .unwrap_or_default();
            let is_playing = state
                .dlna_transport_state
                .lock()
                .map(|g| g.as_str() == "PLAYING")
                .unwrap_or(false);
            let elapsed_secs = if is_playing {
                state
                    .dlna_play_started_at
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(0)
            } else {
                0
            };
            let rel_time = format!(
                "{:02}:{:02}:{:02}",
                elapsed_secs / 3600,
                (elapsed_secs % 3600) / 60,
                elapsed_secs % 60
            );
            // 播放期间返回推进中的 RelTime 与非零虚拟时长，避免部分手机视频 App 因进度停留在 00:00:00 而判定播放失败并自动退回。
            let duration = if is_playing { "01:00:00" } else { "00:00:00" };
            soap_ok_envelope(
                SVC,
                "GetPositionInfo",
                &format!(
                    "<Track>1</Track><TrackDuration>{duration}</TrackDuration><TrackMetaData></TrackMetaData><TrackURI>{}</TrackURI><RelTime>{rel_time}</RelTime><AbsTime>{rel_time}</AbsTime><RelCount>{elapsed_secs}</RelCount><AbsCount>{elapsed_secs}</AbsCount>",
                    html_escape(&uri)
                ),
            )
        }
        "GetMediaInfo" => {
            let uri = state
                .dlna_current_uri
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
                .unwrap_or_default();
            let escaped = html_escape(&uri);
            soap_ok_envelope(
                SVC,
                "GetMediaInfo",
                &format!(
                    "<NrTracks>1</NrTracks><MediaDuration>00:00:00</MediaDuration><CurrentURI>{escaped}</CurrentURI><CurrentURIMetaData></CurrentURIMetaData><NextURI></NextURI><NextURIMetaData></NextURIMetaData><PlayMedium>NETWORK</PlayMedium><RecordMedium>NOT_IMPLEMENTED</RecordMedium><WriteStatus>NOT_IMPLEMENTED</WriteStatus>"
                ),
            )
        }
        "GetDeviceCapabilities" => soap_ok_envelope(
            SVC,
            "GetDeviceCapabilities",
            "<PlayMedia>NETWORK</PlayMedia><RecMedia>NOT_IMPLEMENTED</RecMedia><RecQualityModes>NOT_IMPLEMENTED</RecQualityModes>",
        ),
        "GetCurrentTransportActions" => {
            soap_ok_envelope(SVC, "GetCurrentTransportActions", "<Actions>Play,Stop,Pause</Actions>")
        }
        _ => soap_fault_response(401, "Invalid Action"),
    }
}

async fn dlna_rendering_control_handler(
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > 64 * 1024 {
        return soap_fault_response(402, "SOAP body too large");
    }
    let body_text = String::from_utf8_lossy(&body);
    let action = parse_soap_action(&headers, &body_text);
    const SVC: &str = "urn:schemas-upnp-org:service:RenderingControl:1";
    match action.as_str() {
        "GetVolume" => soap_ok_envelope(SVC, "GetVolume", "<CurrentVolume>100</CurrentVolume>"),
        "GetMute" => soap_ok_envelope(SVC, "GetMute", "<CurrentMute>0</CurrentMute>"),
        "SetVolume" | "SetMute" => soap_ok_envelope(SVC, &action, ""),
        _ => soap_fault_response(401, "Invalid Action"),
    }
}

async fn dlna_connection_control_handler(
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > 64 * 1024 {
        return soap_fault_response(402, "SOAP body too large");
    }
    let body_text = String::from_utf8_lossy(&body);
    let action = parse_soap_action(&headers, &body_text);
    const SVC: &str = "urn:schemas-upnp-org:service:ConnectionManager:1";
    match action.as_str() {
        "GetProtocolInfo" => soap_ok_envelope(
            SVC,
            "GetProtocolInfo",
            "<Source></Source><Sink>http-get:*:image/jpeg:*,http-get:*:image/png:*,http-get:*:video/mp4:*,http-get:*:video/webm:*,http-get:*:video/x-flv:*,http-get:*:video/MP2T:*,http-get:*:video/*:*,http-get:*:audio/*:*,http-get:*:application/vnd.apple.mpegurl:*,http-get:*:application/x-mpegURL:*,http-get:*:*:*</Sink>",
        ),
        "GetCurrentConnectionIDs" => soap_ok_envelope(
            SVC,
            "GetCurrentConnectionIDs",
            "<ConnectionIDs>0</ConnectionIDs>",
        ),
        "GetCurrentConnectionInfo" => soap_ok_envelope(
            SVC,
            "GetCurrentConnectionInfo",
            "<RcsID>0</RcsID><AVTransportID>0</AVTransportID><ProtocolInfo></ProtocolInfo><PeerConnectionManager></PeerConnectionManager><PeerConnectionID>-1</PeerConnectionID><Direction>Input</Direction><Status>OK</Status>",
        ),
        _ => soap_fault_response(401, "Invalid Action"),
    }
}

/// 处理 UPnP GENA SUBSCRIBE / UNSUBSCRIBE 事件订阅请求，避免部分手机投屏 App 因 404 中断建连。
async fn dlna_event_handler(headers: HeaderMap) -> Response {
    let raw_sid = headers
        .get("sid")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 96 && !s.contains(['\r', '\n']));
    let sid = raw_sid.unwrap_or_else(|| {
        generate_dlna_udn().unwrap_or_else(|_| "uuid:00000000-0000-4000-8000-000000000001".to_owned())
    });
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::OK;
    if let Ok(val) = HeaderValue::from_str(&sid) {
        resp.headers_mut().insert("sid", val);
    }
    resp.headers_mut()
        .insert("timeout", HeaderValue::from_static("Second-1800"));
    resp.headers_mut().insert(
        header::SERVER,
        HeaderValue::from_static("Aixnn/1.0 UPnP/1.0 DLNA-MediaRenderer/1.0"),
    );
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

const DLNA_PROXY_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

async fn follow_validated_get(
    client: &reqwest::Client,
    initial_url: &str,
    range_header: Option<&str>,
) -> Result<(reqwest::Url, reqwest::Response), (StatusCode, &'static str)> {
    let mut current_url = validate_dlna_media_url(initial_url)
        .map_err(|_| (StatusCode::FORBIDDEN, "Blocked DLNA media target"))?;
    for _hop in 0..=3 {
        let mut req = client
            .get(current_url.clone())
            .header(header::USER_AGENT, DLNA_PROXY_USER_AGENT);
        if let Some(range) = range_header {
            req = req.header(header::RANGE, range);
        }
        let resp = req
            .send()
            .await
            .map_err(|_| (StatusCode::BAD_GATEWAY, "Failed to reach DLNA media origin"))?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or((StatusCode::BAD_GATEWAY, "Missing redirect location"))?;
            let next = current_url
                .join(loc)
                .map_err(|_| (StatusCode::BAD_GATEWAY, "Invalid redirect URL"))?;
            current_url = validate_dlna_media_url(next.as_str())
                .map_err(|_| (StatusCode::FORBIDDEN, "Redirect to blocked host denied"))?;
            continue;
        }
        return Ok((current_url, resp));
    }
    Err((StatusCode::BAD_GATEWAY, "Too many DLNA redirects"))
}

async fn project_dlna_uri_task(state: Arc<CastRuntimeState>, raw_uri: String, generation: u64) {
    let mut shutdown = state.shutdown_rx.clone();
    let dlna_token = state.allocate_sender_token();
    state.active_dlna_token.store(dlna_token, Ordering::Release);

    // 新一轮 DLNA 播放开始前清理缺失 FFmpeg 状态，准备按本次媒体类型重新判定。
    if let Ok(mut guard) = state.dlna_missing_ffmpeg.lock() {
        *guard = None;
    }

    let Ok(client) = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return;
    };

    let Ok(initial_url) = validate_dlna_media_url(&raw_uri) else {
        return;
    };

    // 发送轻量级 1 KiB Range 探测判断内容类型（图片 vs 视频），绝不在视频场景把整部影片吞进内存。
    let mut probe_url = initial_url.clone();
    let mut probe_content_type = String::new();
    if let Ok((resolved_url, resp)) =
        follow_validated_get(&client, &raw_uri, Some("bytes=0-1023")).await
    {
        probe_url = resolved_url;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            probe_content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
        }
    }

    if *shutdown.borrow_and_update()
        || state.dlna_task_generation.load(Ordering::Acquire) != generation
    {
        return;
    }

    let sender_label = state
        .dlna_title
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "DLNA 设备".to_owned());

    let looks_image = probe_content_type.starts_with("image/")
        || matches!(
            probe_url.path().to_ascii_lowercase().rsplit('.').next(),
            Some("jpg" | "jpeg" | "png")
        );
    if looks_image {
        if let Ok((_, mut resp)) = follow_validated_get(&client, probe_url.as_str(), None).await {
            if resp.status().is_success()
                && !resp
                    .content_length()
                    .is_some_and(|n| n as usize > DLNA_MAX_IMAGE_BYTES)
            {
                let mut buf = Vec::new();
                let mut exceeded = false;
                while let Ok(Some(chunk)) = resp.chunk().await {
                    if *shutdown.borrow_and_update()
                        || state.dlna_task_generation.load(Ordering::Acquire) != generation
                    {
                        return;
                    }
                    if buf.len() + chunk.len() > DLNA_MAX_IMAGE_BYTES {
                        exceeded = true;
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                }
                if !exceeded && !buf.is_empty() {
                    if let Ok(reader) = ImageReader::new(Cursor::new(&buf)).with_guessed_format() {
                        if let Ok(img) = reader.decode() {
                            if let Ok((_, _, jpeg)) = encode_dynamic_image_bounded(img) {
                                let _ = state.publish_raw_jpeg(
                                    &jpeg,
                                    &sender_label,
                                    "mobile",
                                    "dlna",
                                    Some(dlna_token),
                                );
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    // 视频流需要宿主机安装外部 FFmpeg 解码推流；为控制安装包体积，不随安装包内嵌 FFmpeg，缺失时写入状态提示用户下载安装。
    let Some(ffmpeg_bin) = find_ffmpeg_binary() else {
        if state.dlna_task_generation.load(Ordering::Acquire) == generation {
            if let Ok(mut engines) = state.engines.lock() {
                engines.ffmpeg_available = false;
            }
            if let Ok(mut guard) = state.dlna_missing_ffmpeg.lock() {
                *guard = Some(sender_label);
            }
            if let Ok(mut guard) = state.dlna_transport_state.lock() {
                *guard = "STOPPED".to_owned();
            }
        }
        return;
    };
    if let Ok(mut engines) = state.engines.lock() {
        engines.ffmpeg_available = true;
    }
    if let Ok(mut guard) = state.dlna_missing_ffmpeg.lock() {
        *guard = None;
    }
    let media_url = probe_url.to_string();
    let state_reader = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(ffmpeg_bin);
        crate::configure_background_command(&mut cmd);
        cmd.args([
            "-loglevel",
            "error",
            "-re",
            "-i",
            &media_url,
            "-an",
            "-vf",
            "scale=min(1280\\,iw):-2",
            "-r",
            "8",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "-q:v",
            "6",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let Ok(mut child) = cmd.spawn() else {
            return;
        };
        if crate::child_process_guard::bind_child_to_app_lifecycle(&mut child).is_err() {
            return;
        }
        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return;
        };
        let mut buffer = Vec::<u8>::with_capacity(64 * 1024);
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            if *state_reader.shutdown_rx.borrow()
                || state_reader.dlna_task_generation.load(Ordering::Acquire) != generation
            {
                break;
            }
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    if buffer.len() > 2 * 1024 * 1024 {
                        buffer.clear();
                        continue;
                    }
                    while let Some((jpeg, consumed)) = extract_next_jpeg(&buffer) {
                        let _ = state_reader.publish_raw_jpeg(
                            &jpeg,
                            &sender_label,
                            "mobile",
                            "dlna",
                            Some(dlna_token),
                        );
                        buffer.drain(..consumed);
                    }
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        state_reader.clear_frame_if_owner(dlna_token);
    })
    .await
    .ok();
}

fn ssdp_rfc1123_date() -> String {
    chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// 构造标准 SSDP `NOTIFY`（`ssdp:alive` / `ssdp:byebye`）报文（含 UPnP 1.1 BOOTID/DATE/CONTENT-LENGTH 头部）。
pub fn build_ssdp_notify(
    local_ip: Ipv4Addr,
    port: u16,
    udn: &str,
    nt: &str,
    nts: &str,
) -> String {
    let usn = if nt == udn {
        udn.to_owned()
    } else {
        format!("{udn}::{nt}")
    };
    let date = ssdp_rfc1123_date();
    format!(
        "NOTIFY * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         CACHE-CONTROL: max-age=1800\r\n\
         DATE: {date}\r\n\
         LOCATION: http://{local_ip}:{port}/dlna/device.xml\r\n\
         NT: {nt}\r\n\
         NTS: {nts}\r\n\
         SERVER: Aixnn/1.0 UPnP/1.0 DLNA-MediaRenderer/1.0\r\n\
         USN: {usn}\r\n\
         BOOTID.UPNP.ORG: 1\r\n\
         CONFIGID.UPNP.ORG: 1\r\n\
         CONTENT-LENGTH: 0\r\n\r\n"
    )
}

/// 从收到的 UDP SSDP 报文中解析 `M-SEARCH` 请求的 `ST:` 搜索目标（忽略大小写）。
pub fn parse_ssdp_msearch_st(packet: &str) -> Option<String> {
    let mut lines = packet.lines();
    let first = lines.next()?.trim();
    if !first.to_ascii_uppercase().starts_with("M-SEARCH ") {
        return None;
    }
    for line in lines {
        let trimmed = line.trim();
        if let Some((key, value)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("st") {
                let st = value.trim();
                if !st.is_empty() {
                    return Some(st.to_owned());
                }
            }
        }
    }
    None
}

/// 根据 `M-SEARCH` 的 `ST` 返回需要响应的 `(ST, USN)` 目标清单。
pub fn ssdp_response_targets(udn: &str, st: &str) -> Vec<(String, String)> {
    let all_targets = [
        ("upnp:rootdevice".to_owned(), format!("{udn}::upnp:rootdevice")),
        (udn.to_owned(), udn.to_owned()),
        (
            "urn:schemas-upnp-org:device:MediaRenderer:1".to_owned(),
            format!("{udn}::urn:schemas-upnp-org:device:MediaRenderer:1"),
        ),
        (
            "urn:schemas-upnp-org:device:MediaRenderer:2".to_owned(),
            format!("{udn}::urn:schemas-upnp-org:device:MediaRenderer:2"),
        ),
        (
            "urn:schemas-upnp-org:service:AVTransport:1".to_owned(),
            format!("{udn}::urn:schemas-upnp-org:service:AVTransport:1"),
        ),
        (
            "urn:schemas-upnp-org:service:RenderingControl:1".to_owned(),
            format!("{udn}::urn:schemas-upnp-org:service:RenderingControl:1"),
        ),
        (
            "urn:schemas-upnp-org:service:ConnectionManager:1".to_owned(),
            format!("{udn}::urn:schemas-upnp-org:service:ConnectionManager:1"),
        ),
    ];
    if st.eq_ignore_ascii_case("ssdp:all") {
        return all_targets.into_iter().collect();
    }
    all_targets
        .into_iter()
        .filter(|(target_st, _)| target_st.eq_ignore_ascii_case(st))
        .collect()
}

fn build_ssdp_ok_response(local_ip: Ipv4Addr, port: u16, st: &str, usn: &str) -> String {
    let date = ssdp_rfc1123_date();
    format!(
        "HTTP/1.1 200 OK\r\n\
         CACHE-CONTROL: max-age=1800\r\n\
         DATE: {date}\r\n\
         EXT:\r\n\
         LOCATION: http://{local_ip}:{port}/dlna/device.xml\r\n\
         SERVER: Aixnn/1.0 UPnP/1.0 DLNA-MediaRenderer/1.0\r\n\
         ST: {st}\r\n\
         USN: {usn}\r\n\
         BOOTID.UPNP.ORG: 1\r\n\
         CONFIGID.UPNP.ORG: 1\r\n\
         CONTENT-LENGTH: 0\r\n\r\n"
    )
}

/// 分离创建 SSDP 收包 Socket（1900 端口）与发包 Socket（固定物理网卡临时端口）：
/// Windows 下 SSDPSRV (`svchost`) 已以 `SO_REUSEADDR` 占用 `local_ip:1900` 导致通配 `0.0.0.0:1900` 无法收到单播/组播流量，
/// 且部分手机/路由器对来自临时端口的 `M-SEARCH` 单播回包更友好。
fn create_ssdp_sockets(
    local_ip: Ipv4Addr,
) -> Option<(Option<tokio::net::UdpSocket>, tokio::net::UdpSocket)> {
    let sender_sock = Socket2::new(Domain::IPV4, SocketType::DGRAM, Some(Protocol::UDP)).ok()?;
    let _ = sender_sock.set_nonblocking(true);
    sender_sock
        .bind(&SocketAddrV4::new(local_ip, 0).into())
        .ok()?;
    let _ = sender_sock.set_multicast_if_v4(&local_ip);
    let _ = sender_sock.set_multicast_ttl_v4(4);
    let sender_std: StdUdpSocket = sender_sock.into();
    let sender = tokio::net::UdpSocket::from_std(sender_std).ok()?;

    let mut listener = None;
    let bind_candidates: &[SocketAddrV4] = if cfg!(windows) {
        &[
            SocketAddrV4::new(local_ip, SSDP_PORT),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SSDP_PORT),
        ]
    } else {
        &[SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SSDP_PORT)]
    };

    for &bind_addr in bind_candidates {
        if let Ok(sock) = Socket2::new(Domain::IPV4, SocketType::DGRAM, Some(Protocol::UDP)) {
            let _ = sock.set_reuse_address(true);
            let _ = sock.set_nonblocking(true);
            if sock.bind(&bind_addr.into()).is_ok() {
                let _ = sock.set_multicast_if_v4(&local_ip);
                let _ = sock.set_multicast_ttl_v4(4);
                let _ = sock.join_multicast_v4(&SSDP_MULTICAST_ADDR, &local_ip);
                let std_sock: StdUdpSocket = sock.into();
                if let Ok(tokio_sock) = tokio::net::UdpSocket::from_std(std_sock) {
                    listener = Some(tokio_sock);
                    break;
                }
            }
        }
    }

    Some((listener, sender))
}

fn spawn_dlna_ssdp_responder(
    state: Arc<CastRuntimeState>,
    local_ip: Ipv4Addr,
    port: u16,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let Some((listener_opt, sender)) = create_ssdp_sockets(local_ip) else {
            return;
        };
        if let Ok(mut engines) = state.engines.lock() {
            engines.dlna_active = true;
        }
        let multicast_dest = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT));
        let udn = state.dlna_udn.clone();
        let notify_targets = [
            "upnp:rootdevice".to_owned(),
            udn.clone(),
            "urn:schemas-upnp-org:device:MediaRenderer:1".to_owned(),
            "urn:schemas-upnp-org:device:MediaRenderer:2".to_owned(),
            "urn:schemas-upnp-org:service:AVTransport:1".to_owned(),
            "urn:schemas-upnp-org:service:RenderingControl:1".to_owned(),
            "urn:schemas-upnp-org:service:ConnectionManager:1".to_owned(),
        ];

        let build_notifies = |nts: &str| {
            notify_targets
                .iter()
                .map(|nt| build_ssdp_notify(local_ip, port, &udn, nt, nts))
                .collect::<Vec<_>>()
        };

        // 启动时连发 3 轮快速 ssdp:alive，抵御 Wi-Fi UDP 组播偶发丢包。
        for delay_ms in [0_u64, 300, 700] {
            if delay_ms > 0 {
                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        for pkt in build_notifies("ssdp:byebye") {
                            let _ = sender.send_to(pkt.as_bytes(), multicast_dest).await;
                        }
                        if let Ok(mut engines) = state.engines.lock() {
                            engines.dlna_active = false;
                        }
                        return;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }
            for pkt in build_notifies("ssdp:alive") {
                let _ = sender.send_to(pkt.as_bytes(), multicast_dest).await;
            }
        }

        let mut buf = [0_u8; 2048];
        let mut announce_interval = tokio::time::interval(Duration::from_secs(15));
        announce_interval.tick().await;

        loop {
            if let Some(udp_rx) = listener_opt.as_ref() {
                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    _ = announce_interval.tick() => {
                        for pkt in build_notifies("ssdp:alive") {
                            let _ = sender.send_to(pkt.as_bytes(), multicast_dest).await;
                        }
                    }
                    recv = udp_rx.recv_from(&mut buf) => {
                        if let Ok((len, peer)) = recv {
                            let packet = String::from_utf8_lossy(&buf[..len]);
                            if let Some(st) = parse_ssdp_msearch_st(&packet) {
                                for (resp_st, usn) in ssdp_response_targets(&udn, &st) {
                                    let reply = build_ssdp_ok_response(local_ip, port, &resp_st, &usn);
                                    let _ = sender.send_to(reply.as_bytes(), peer).await;
                                }
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    _ = announce_interval.tick() => {
                        for pkt in build_notifies("ssdp:alive") {
                            let _ = sender.send_to(pkt.as_bytes(), multicast_dest).await;
                        }
                    }
                }
            }
        }

        // 关闭接收时连发两轮 ssdp:byebye，使局域网手机端列表立即移除已停止的接收端。
        for _ in 0..2 {
            for pkt in build_notifies("ssdp:byebye") {
                let _ = sender.send_to(pkt.as_bytes(), multicast_dest).await;
            }
        }
        if let Ok(mut engines) = state.engines.lock() {
            engines.dlna_active = false;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_jpeg(width: u32, height: u32) -> Vec<u8> {
        let mut jpeg = Vec::new();
        let pixels = vec![128_u8; (width * height * 3) as usize];
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 70)
            .encode(&pixels, width, height, image::ExtendedColorType::Rgb8)
            .unwrap();
        jpeg
    }

    #[test]
    fn constant_time_pin_validation_rejects_empty_and_mismatched_values() {
        assert!(constant_time_eq(b"123456", b"123456"));
        assert!(!constant_time_eq(b"123456", b"123457"));
        assert!(!constant_time_eq(b"123456", b"12345"));
        assert!(!constant_time_eq(b"", b""));
    }

    #[test]
    fn portrait_and_landscape_jpeg_bounds_accepted_and_invalid_rejected() {
        // 竖屏 720×1280 与横屏 1280×720 均应无损通过边界校验。
        let portrait = tiny_jpeg(720, 1280);
        assert_eq!(
            validate_and_normalize_jpeg(&portrait)
                .map(|(w, h, _)| (w, h))
                .unwrap(),
            (720, 1280)
        );
        let landscape = tiny_jpeg(1280, 720);
        assert_eq!(
            validate_and_normalize_jpeg(&landscape)
                .map(|(w, h, _)| (w, h))
                .unwrap(),
            (1280, 720)
        );
        // 超出 1280 边长的图像会自动按宽高比压缩至上限内。
        let big = tiny_jpeg(1440, 2560);
        let (w, h, out) = validate_and_normalize_jpeg(&big).unwrap();
        assert!(w <= 720 && h <= 1280 && out.len() <= MAX_JPEG_BYTES);
        // 非法头部必须被拒绝。
        assert!(validate_and_normalize_jpeg(b"not-a-jpeg").is_err());
    }

    #[test]
    fn extract_next_jpeg_slices_concatenated_frames() {
        let f1 = tiny_jpeg(16, 16);
        let f2 = tiny_jpeg(24, 24);
        let mut stream = vec![0x00, 0x01];
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);
        let (extracted, consumed) = extract_next_jpeg(&stream).unwrap();
        assert_eq!(extracted, f1);
        let (extracted2, _) = extract_next_jpeg(&stream[consumed..]).unwrap();
        assert_eq!(extracted2, f2);
    }

    #[tokio::test]
    async fn lan_cast_host_accepts_authenticated_http_and_https_frame_and_rejects_bad_pin() {
        let host = WirelessCastHost::start("test-pc".into()).expect("start cast host");
        let http_port = host.http_port();
        let https_port = host.https_port().expect("HTTPS cast listener active");
        assert_eq!(host.port(), Some(https_port));
        let pin = host.pin().to_owned();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let jpeg = tiny_jpeg(360, 640);

        // 验证 HTTPS 安全上下文端点：移动端 /cast、/api/cast/info 与拒绝错误 PIN。
        let page_resp = client
            .get(format!("https://127.0.0.1:{https_port}/cast?pin={pin}"))
            .send()
            .await
            .unwrap();
        assert_eq!(page_resp.status(), StatusCode::OK);
        let page_html = page_resp.text().await.unwrap();
        assert!(!page_html.contains("浏览器不支持屏幕捕获"));
        assert!(page_html.contains("Aixnn - test-pc"));

        let info_resp = client
            .get(format!("https://127.0.0.1:{https_port}/api/cast/info"))
            .send()
            .await
            .unwrap();
        assert_eq!(info_resp.status(), StatusCode::OK);

        let bad_resp = client
            .post(format!("https://127.0.0.1:{https_port}/api/cast/frame"))
            .header("X-Cast-Pin", "000000")
            .body(jpeg.clone())
            .send()
            .await
            .unwrap();
        if pin != "000000" {
            assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
        }

        let good_resp = client
            .post(format!("https://127.0.0.1:{https_port}/api/cast/frame"))
            .header("X-Cast-Pin", &pin)
            .header("X-Cast-Sender", "iPhone 16 Pro")
            .header("X-Cast-Platform", "ios")
            .header("X-Cast-Protocol", "lan_http")
            .body(jpeg.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(good_resp.status(), StatusCode::OK);

        let snap = host.snapshot(None);
        assert!(snap.lan_urls[0].starts_with("https://"));
        let frame = snap.frame.expect("projected frame present");
        assert_eq!((frame.width, frame.height), (360, 640));
        assert_eq!(frame.sender_name, "iPhone 16 Pro");
        assert_eq!(frame.platform, "ios");
        assert_eq!(frame.protocol, "lan_http");
        assert!(host.snapshot(Some(frame.sequence)).frame.is_none());
        assert_eq!(host.snapshot(Some(frame.sequence)).latest_sequence, frame.sequence);

        // 同时保留 HTTP 兼容性供本地诊断/非 TLS 客户端使用。
        let http_info = client
            .get(format!("http://127.0.0.1:{http_port}/api/cast/info"))
            .send()
            .await
            .unwrap();
        assert_eq!(http_info.status(), StatusCode::OK);

        host.disconnect_sender();
        let after_disconnect = host.snapshot(None);
        assert_eq!(after_disconnect.latest_sequence, 0);
        assert!(after_disconnect.frame.is_none());
    }

    #[test]
    fn percent_decode_utf8_handles_chinese_sender_names() {
        assert_eq!(
            percent_decode_utf8("iPhone%20%E6%89%8B%E6%9C%BA"),
            "iPhone 手机"
        );
        assert_eq!(percent_decode_utf8("100%ZZ"), "100%ZZ");
    }

    #[test]
    fn extract_next_jpeg_ignores_embedded_exif_eoi_marker() {
        let mut real = tiny_jpeg(16, 16);
        // 在 real 的 SOI 后插入一个含伪造 FF D9 的 APP1 (EXIF) 段，验证不会被提前截断。
        let app1 = [0xff_u8, 0xe1, 0x00, 0x06, 0xff, 0xd8, 0xff, 0xd9];
        let mut with_exif = Vec::with_capacity(real.len() + app1.len());
        with_exif.extend_from_slice(&real[..2]);
        with_exif.extend_from_slice(&app1);
        with_exif.extend_from_slice(&real[2..]);
        let (parsed, consumed) = extract_next_jpeg(&with_exif).unwrap();
        assert_eq!(parsed, with_exif);
        assert_eq!(consumed, with_exif.len());
        real.clear();
    }

    #[test]
    fn rank_lan_ipv4_prefers_default_route_and_filters_wsl_and_tailscale() {
        // Prefer physical Wi-Fi over WSL and link-local interfaces.
        let wsl_ifaces = vec![
            ("vEthernet (WSL)".to_owned(), Ipv4Addr::new(172, 16, 0, 1)),
            ("以太网".to_owned(), Ipv4Addr::new(169, 254, 1, 1)),
            ("WLAN".to_owned(), Ipv4Addr::new(192, 168, 1, 21)),
            ("Loopback Pseudo-Interface 1".to_owned(), Ipv4Addr::new(127, 0, 0, 1)),
        ];
        assert_eq!(
            rank_lan_ipv4_candidates(&wsl_ifaces, Some(Ipv4Addr::new(192, 168, 1, 21))),
            vec![Ipv4Addr::new(192, 168, 1, 21)]
        );

        // Prefer physical Wi-Fi over the overlay interface.
        let overlay_ifaces = vec![
            ("Tailscale".to_owned(), Ipv4Addr::new(100, 64, 0, 10)),
            ("WLAN".to_owned(), Ipv4Addr::new(192, 168, 1, 20)),
        ];
        assert_eq!(
            rank_lan_ipv4_candidates(&overlay_ifaces, Some(Ipv4Addr::new(192, 168, 1, 20))),
            vec![Ipv4Addr::new(192, 168, 1, 20)]
        );

        // 多物理网卡时将默认路由置首，仍过滤虚拟交换机。
        let multi_ifaces = vec![
            ("vEthernet (Default Switch)".to_owned(), Ipv4Addr::new(172, 20, 0, 1)),
            ("Ethernet".to_owned(), Ipv4Addr::new(10, 0, 0, 50)),
            ("Wi-Fi".to_owned(), Ipv4Addr::new(192, 168, 1, 20)),
        ];
        assert_eq!(
            rank_lan_ipv4_candidates(&multi_ifaces, Some(Ipv4Addr::new(10, 0, 0, 50))),
            vec![Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(192, 168, 1, 20)]
        );

        // 无任何物理 LAN 时保留虚拟/CGNAT 回退。
        let fallback_only = vec![("vEthernet (WSL)".to_owned(), Ipv4Addr::new(172, 16, 0, 1))];
        assert_eq!(
            rank_lan_ipv4_candidates(&fallback_only, None),
            vec![Ipv4Addr::new(172, 16, 0, 1)]
        );
    }

    #[test]
    fn dlna_device_xml_and_ssdp_responses_follow_mediarenderer_spec() {
        let udn = "uuid:11111111-2222-4333-8444-555555555555";
        let xml = dlna_device_xml("DESKTOP-EXAMPLE", udn);
        assert!(xml.contains("urn:schemas-upnp-org:device:MediaRenderer:1"));
        assert!(xml.contains("DMR-1.50"));
        assert!(xml.contains("<friendlyName>Aixnn - DESKTOP-EXAMPLE</friendlyName>"));
        assert!(xml.contains("<controlURL>/dlna/control/avtransport</controlURL>"));

        let notify = build_ssdp_notify(
            Ipv4Addr::new(192, 168, 1, 21),
            50000,
            udn,
            "urn:schemas-upnp-org:device:MediaRenderer:1",
            "ssdp:alive",
        );
        assert!(notify.contains("DATE: "));
        assert!(notify.contains("BOOTID.UPNP.ORG: 1"));
        assert!(notify.contains("CONTENT-LENGTH: 0"));

        let packet = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
        let st = parse_ssdp_msearch_st(packet).unwrap();
        assert_eq!(st, "urn:schemas-upnp-org:device:MediaRenderer:1");
        let targets = ssdp_response_targets(udn, &st);
        assert_eq!(targets.len(), 1);
        assert_eq!(ssdp_response_targets(udn, "ssdp:all").len(), 7);
    }

    #[test]
    fn dlna_soap_set_uri_validation_blocks_loopback_and_parses_escaped_url() {
        let soap = r#"<s:Envelope><s:Body><u:SetAVTransportURI><CurrentURI>http://192.168.0.105:8080/video.mp4?a=1&amp;b=2</CurrentURI></u:SetAVTransportURI></s:Body></s:Envelope>"#;
        let uri = extract_xml_tag_text(soap, "CurrentURI").unwrap();
        assert_eq!(uri, "http://192.168.0.105:8080/video.mp4?a=1&b=2");
        assert!(validate_dlna_media_url(&uri).is_ok());

        for bad in [
            "http://127.0.0.1:8080/secret",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ] {
            assert!(validate_dlna_media_url(bad).is_err(), "{bad} should be blocked");
        }
    }

    #[tokio::test]
    async fn dlna_http_endpoints_serve_description_and_handle_soap_transport() {
        let host = WirelessCastHost::start("test-workstation".into()).expect("start cast host");
        let port = host.http_port();
        let client = reqwest::Client::new();

        let dev_xml = client
            .get(format!("http://127.0.0.1:{port}/dlna/device.xml"))
            .send()
            .await
            .unwrap();
        assert_eq!(dev_xml.status(), StatusCode::OK);
        let body = dev_xml.text().await.unwrap();
        assert!(body.contains("urn:schemas-upnp-org:device:MediaRenderer:1"));
        assert!(body.contains("DMR-1.50"));
        assert!(body.contains("Aixnn - test-workstation"));

        let scpd = client
            .get(format!("http://127.0.0.1:{port}/dlna/avtransport.xml"))
            .send()
            .await
            .unwrap();
        assert_eq!(scpd.status(), StatusCode::OK);
        let scpd_xml = scpd.text().await.unwrap();
        assert!(scpd_xml.contains("SetAVTransportURI"));
        assert!(scpd_xml.contains("<argumentList>"));
        assert!(scpd_xml.contains("CurrentURI"));

        let sub_method = reqwest::Method::from_bytes(b"SUBSCRIBE").unwrap();
        let sub_resp = client
            .request(sub_method, format!("http://127.0.0.1:{port}/dlna/event/avtransport"))
            .send()
            .await
            .unwrap();
        assert_eq!(sub_resp.status(), StatusCode::OK);
        assert!(sub_resp.headers().contains_key("sid"));

        let seek_resp = client
            .post(format!("http://127.0.0.1:{port}/dlna/control/avtransport"))
            .header(
                "SOAPACTION",
                "\"urn:schemas-upnp-org:service:AVTransport:1#Seek\"",
            )
            .body("<s:Envelope><s:Body><u:Seek></u:Seek></s:Body></s:Envelope>")
            .send()
            .await
            .unwrap();
        assert_eq!(seek_resp.status(), StatusCode::OK);

        let info_resp = client
            .post(format!("http://127.0.0.1:{port}/dlna/control/avtransport"))
            .header(
                "SOAPACTION",
                "\"urn:schemas-upnp-org:service:AVTransport:1#GetTransportInfo\"",
            )
            .body("<s:Envelope><s:Body><u:GetTransportInfo></u:GetTransportInfo></s:Body></s:Envelope>")
            .send()
            .await
            .unwrap();
        assert_eq!(info_resp.status(), StatusCode::OK);
        assert!(info_resp.text().await.unwrap().contains("<CurrentTransportState>STOPPED</CurrentTransportState>"));

        let blocked_uri = client
            .post(format!("http://127.0.0.1:{port}/dlna/control/avtransport"))
            .header(
                "SOAPACTION",
                "\"urn:schemas-upnp-org:service:AVTransport:1#SetAVTransportURI\"",
            )
            .body("<s:Envelope><s:Body><u:SetAVTransportURI><CurrentURI>http://127.0.0.1:9000/x.mp4</CurrentURI></u:SetAVTransportURI></s:Body></s:Envelope>")
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_uri.status(), StatusCode::INTERNAL_SERVER_ERROR);

        // 验证 GetProtocolInfo 返回广泛视频/HLS 接收声明。
        let proto_resp = client
            .post(format!("http://127.0.0.1:{port}/dlna/control/connection"))
            .header(
                "SOAPACTION",
                "\"urn:schemas-upnp-org:service:ConnectionManager:1#GetProtocolInfo\"",
            )
            .body("<s:Envelope><s:Body><u:GetProtocolInfo></u:GetProtocolInfo></s:Body></s:Envelope>")
            .send()
            .await
            .unwrap();
        assert_eq!(proto_resp.status(), StatusCode::OK);
        let proto_xml = proto_resp.text().await.unwrap();
        assert!(proto_xml.contains("video/mp4") && proto_xml.contains("mpegurl"));

        // 验证 /cast 手机页面 UI 优化：切换镜头悬浮在 .video-stage 上，且每个功能按钮均带 SVG 图标。
        let cast_html = client
            .get(format!("http://127.0.0.1:{port}/cast?pin={}", host.pin()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let stage_idx = cast_html.find("id=\"videoStage\"").expect("video stage container present");
        let flip_idx = cast_html.find("id=\"btnFlipCam\"").expect("floating camera flip button present");
        assert!(flip_idx > stage_idx, "flip button must sit inside video stage overlay");
        assert!(cast_html.contains("class=\"cam-flip-overlay\""));
        assert!(cast_html.contains("<svg viewBox=\"0 0 24 24\""));

        // 验证 /api/dlna/media 本地视频代理路由已移除，不增加体积与攻击面。
        let removed_proxy = client
            .get(format!("http://127.0.0.1:{port}/api/dlna/media?gen=1&pin={}", host.pin()))
            .send()
            .await
            .unwrap();
        assert_eq!(removed_proxy.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn cast_snapshot_exposes_ffmpeg_status_and_missing_prompt_lifecycle() {
        let host = WirelessCastHost::start("Test Cast".to_owned()).expect("start host");
        let initial = host.snapshot(None);
        assert_eq!(initial.dlna_missing_ffmpeg, None);
        assert_eq!(initial.engines.ffmpeg_available, find_ffmpeg_binary().is_some());

        // 模拟收到 DLNA 视频流但宿主机未安装外部 FFmpeg 时，快照能暴露待提示的视频片名并在断连后清除。
        if let Ok(mut guard) = host.state.dlna_missing_ffmpeg.lock() {
            *guard = Some("测试电影".to_owned());
        }
        let missing = host.snapshot(None);
        assert_eq!(missing.dlna_missing_ffmpeg.as_deref(), Some("测试电影"));

        host.disconnect_sender();
        let cleared = host.snapshot(None);
        assert_eq!(cleared.dlna_missing_ffmpeg, None);
    }
}
