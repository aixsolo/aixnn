//! Router integration tests intentionally avoid starting physical capture devices.
use super::tests::{device_router_fixture, router_roundtrip};
use super::*;
use serde::Serialize;
const SESSION: &str = "11111111-1111-1111-1111-111111111111";
fn wire(prefix: &[u8], request: &impl Serialize) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.extend(serde_json::to_vec(request).unwrap());
    bytes
}
fn camera(operation: crate::remote_camera::CameraOperation) -> Vec<u8> {
    wire(
        crate::remote_camera::PREFIX,
        &crate::remote_camera::CameraRequest {
            request_id: "camera-test".into(),
            operation,
        },
    )
}
fn audio(
    source: crate::remote_audio::AudioSource,
    operation: crate::remote_audio::AudioOperation,
) -> Vec<u8> {
    wire(
        crate::remote_audio::PREFIX,
        &crate::remote_audio::AudioRequest {
            request_id: "audio-test".into(),
            source,
            operation,
        },
    )
}
fn mirror(operation: crate::remote_mirror::MirrorOperation) -> Vec<u8> {
    wire(
        crate::remote_mirror::PREFIX,
        &crate::remote_mirror::MirrorRequest {
            request_id: "mirror-test".into(),
            operation,
        },
    )
}
#[test]
fn legacy_permissions_do_not_enable_new_media() {
    let permissions: ConnectionPermissions = serde_json::from_str(
        r#"{"desktop":true,"audio":true,"files":true,"ssh":false,"clipboard":false}"#,
    )
    .unwrap();
    assert!(permissions.desktop && permissions.audio && permissions.files);
    assert!(
        !permissions.camera && !permissions.microphone && !permissions.mirror && !permissions.voice
    );
}
#[tokio::test]
async fn media_permissions_are_independent_and_denials_preserve_control() {
    use crate::remote_audio::{AudioOperation, AudioSource};
    let (agent, service, client, connection, binding) = device_router_fixture().await;
    // Each separately granted feature must deny requests for the other three.
    for granted in 0..4 {
        let mut p = ConnectionPermissions {
            desktop: true,
            ..Default::default()
        };
        match granted {
            0 => p.audio = true,
            1 => p.microphone = true,
            2 => p.camera = true,
            _ => p.mirror = true,
        }
        agent.set_connection_permissions(SESSION, p).unwrap();
        let requests = [
            audio(
                AudioSource::System,
                AudioOperation::Read {
                    audio_id: "system".into(),
                },
            ),
            audio(
                AudioSource::Microphone,
                AudioOperation::Read {
                    audio_id: "mic".into(),
                },
            ),
            camera(crate::remote_camera::CameraOperation::Read {
                camera_id: "camera".into(),
            }),
            mirror(crate::remote_mirror::MirrorOperation::Start {
                mirror_id: "mirror".into(),
                receiver_name: None,
            }),
        ];
        for (requested, payload) in requests.into_iter().enumerate() {
            if requested == granted {
                continue;
            }
            let response =
                router_roundtrip(&connection, &binding, CtunStreamKind::Media, payload).await;
            assert!(
                crate::tool_response::check(&response.payload).is_err(),
                "grant {granted} must not authorize feature {requested}"
            );
            assert!(
                router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
                    .await
                    .payload
                    .is_empty()
            );
        }
    }
    connection.close();
    client.close(0_u32.into(), b"done");
    service.stop();
}
#[tokio::test]
async fn approved_camera_and_microphone_reads_and_stops_never_start_capture() {
    use crate::remote_audio::{AudioOperation, AudioResponse, AudioSource, AudioState};
    use crate::remote_camera::{CameraOperation, CameraResponse, CameraState};
    let (agent, service, client, connection, binding) = device_router_fixture().await;
    agent
        .set_connection_permissions(
            SESSION,
            ConnectionPermissions {
                camera: true,
                microphone: true,
                ..Default::default()
            },
        )
        .unwrap();
    let result = router_roundtrip(
        &connection,
        &binding,
        CtunStreamKind::Media,
        camera(CameraOperation::Read {
            camera_id: "absent-camera".into(),
        }),
    )
    .await;
    let result: CameraResponse = serde_json::from_slice(
        result
            .payload
            .strip_prefix(crate::remote_camera::PREFIX)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(result.state, CameraState::Error);
    assert!(result.jpeg_base64.is_empty());
    let result = router_roundtrip(
        &connection,
        &binding,
        CtunStreamKind::Media,
        audio(
            AudioSource::Microphone,
            AudioOperation::Read {
                audio_id: "absent-mic".into(),
            },
        ),
    )
    .await;
    let result: AudioResponse = serde_json::from_slice(
        result
            .payload
            .strip_prefix(crate::remote_audio::PREFIX)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(result.state, AudioState::Error);
    assert!(result.samples.is_empty());
    for _ in 0..2 {
        let result = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            camera(CameraOperation::Stop {
                camera_id: "absent-camera".into(),
            }),
        )
        .await;
        let result: CameraResponse = serde_json::from_slice(
            result
                .payload
                .strip_prefix(crate::remote_camera::PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(result.state, CameraState::Stopped);
        let result = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Media,
            audio(
                AudioSource::Microphone,
                AudioOperation::Stop {
                    audio_id: "absent-mic".into(),
                },
            ),
        )
        .await;
        let result: AudioResponse = serde_json::from_slice(
            result
                .payload
                .strip_prefix(crate::remote_audio::PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(result.state, AudioState::Stopped);
        assert_eq!(result.source, AudioSource::Microphone);
    }
    assert!(
        router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
            .await
            .payload
            .is_empty()
    );
    connection.close();
    client.close(0_u32.into(), b"done");
    service.stop();
}
#[tokio::test]
async fn mirror_frames_stop_and_permission_revocation_clear_receiver() {
    use crate::remote_mirror::{MirrorOperation, MirrorResponse, MirrorState};
    let (agent, service, client, connection, binding) = device_router_fixture().await;
    agent
        .set_connection_permissions(
            SESSION,
            ConnectionPermissions {
                mirror: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 70)
        .encode(&[3, 2, 1], 1, 1, image::ExtendedColorType::Rgb8)
        .unwrap();
    let jpeg_base64 = base64::engine::general_purpose::STANDARD.encode(&jpeg);
    // 生成真实手机摄像头尺寸与平滑渐变纹理（640x480、> 25 KiB 且 <= 256 KiB JPEG），验证跨 CTUN 大帧传输与响应上限。
    let mut camera_pixels = vec![0_u8; 640 * 480 * 3];
    for y in 0..480_usize {
        for x in 0..640_usize {
            let idx = (y * 640 + x) * 3;
            let block = ((x / 16 + y / 16) % 2) * 36;
            camera_pixels[idx] = ((x * 255 / 640 + block) % 256) as u8;
            camera_pixels[idx + 1] = ((y * 255 / 480 + ((x / 32) * 19)) % 256) as u8;
            camera_pixels[idx + 2] = ((((x + y) * 255 / 1120) + block) % 256) as u8;
        }
    }
    let mut camera_jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut camera_jpeg, 72)
        .encode(&camera_pixels, 640, 480, image::ExtendedColorType::Rgb8)
        .unwrap();
    assert!(
        camera_jpeg.len() > 16 * 1024 && camera_jpeg.len() <= crate::wireless_cast::MAX_JPEG_BYTES,
        "unexpected test jpeg size: {}",
        camera_jpeg.len()
    );
    let camera_jpeg_base64 = base64::engine::general_purpose::STANDARD.encode(&camera_jpeg);
    // 无线投屏默认签发带局域网 IP SAN 的自签名 HTTPS 证书，测试客户端显式跳过证书信任链校验。
    let http_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    for id in ["first", "second"] {
        let req_id = format!("start-{id}");
        let result = crate::remote_mirror::request(
            &connection,
            binding.clone(),
            crate::remote_mirror::MirrorRequest {
                request_id: req_id.clone(),
                operation: MirrorOperation::Start {
                    mirror_id: id.into(),
                    receiver_name: Some("test-pc".into()),
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(result.request_id, req_id);
        assert_eq!(result.state, MirrorState::Running);
        assert_eq!(result.receiver_name, "test-pc");
        assert!(!result.lan_urls.is_empty());

        // 通过被控端启动的局域网 HTTPS 接收端口模拟移动端推送一帧，验证被控端与控制端双屏均能收到同一画面。
        let cast_url = result.lan_urls[0].split("/cast").next().unwrap().to_owned();
        let active_payload = if id == "second" {
            camera_jpeg.clone()
        } else {
            jpeg.clone()
        };
        let expected_b64 = if id == "second" {
            &camera_jpeg_base64
        } else {
            &jpeg_base64
        };
        let post_resp = http_client
            .post(format!("{cast_url}/api/cast/frame"))
            .header("X-Cast-Pin", &result.pin)
            .header("X-Cast-Sender", "Android Phone")
            .header("X-Cast-Platform", "android")
            .header("X-Cast-Protocol", "lan_http")
            .body(active_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(post_resp.status(), reqwest::StatusCode::OK);

        // 在连续投屏轮询之间穿插 Control 通道 device-info-v1 请求，验证双通道不会串流或阻塞大帧投屏。
        let info_reply = router_roundtrip(
            &connection,
            &binding,
            CtunStreamKind::Control,
            b"device-info-v1".to_vec(),
        )
        .await;
        assert_eq!(info_reply.kind, CtunStreamKind::Control);

        let poll_result = crate::remote_mirror::request(
            &connection,
            binding.clone(),
            crate::remote_mirror::MirrorRequest {
                request_id: format!("poll-{id}"),
                operation: MirrorOperation::Poll {
                    mirror_id: id.into(),
                    last_sequence: 0,
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(poll_result.state, MirrorState::Running);
        let remote_frame = poll_result.frame.expect("controller receives projected phone frame");
        assert_eq!(&remote_frame.jpeg_base64, expected_b64);
        assert_eq!(remote_frame.sender_name, "Android Phone");

        let incoming = agent
            .incoming_mirror()
            .expect("target receiver also gets projected frame");
        assert_eq!(incoming.mirror_id, id);
        let local_frame = incoming.frame.expect("target frame present");
        assert_eq!(&local_frame.jpeg_base64, expected_b64);

        if id == "first" {
            let result = router_roundtrip(
                &connection,
                &binding,
                CtunStreamKind::Media,
                mirror(MirrorOperation::Stop {
                    mirror_id: id.into(),
                }),
            )
            .await;
            let result: MirrorResponse = serde_json::from_slice(
                result
                    .payload
                    .strip_prefix(crate::remote_mirror::PREFIX)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(result.state, MirrorState::Stopped);
        } else {
            agent
                .set_connection_permissions(SESSION, ConnectionPermissions::default())
                .unwrap();
        }
        assert!(agent.incoming_mirror().is_none());
    }
    assert!(
        router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
            .await
            .payload
            .is_empty()
    );
    connection.close();
    client.close(0_u32.into(), b"done");
    service.stop();
}
#[tokio::test]
async fn media_authorization_epochs_cannot_revive_after_off_on() {
    let (agent, service, client, connection, binding) = device_router_fixture().await;
    let all = ConnectionPermissions {
        audio: true,
        microphone: true,
        camera: true,
        mirror: true,
        ..Default::default()
    };
    agent.set_connection_permissions(SESSION, all).unwrap();
    for changed in 0..4 {
        let tokens: Vec<_> = (0..4)
            .map(|index| agent.media_authorization(&binding, index).unwrap().0)
            .collect();
        let mut restricted = all;
        match changed {
            0 => restricted.audio = false,
            1 => restricted.microphone = false,
            2 => restricted.camera = false,
            _ => restricted.mirror = false,
        }
        agent
            .set_connection_permissions(SESSION, restricted)
            .unwrap();
        assert!(agent.media_authorization(&binding, changed).is_none());
        agent.set_connection_permissions(SESSION, all).unwrap();
        assert!(
            !tokens[changed].load(Ordering::Acquire),
            "old token stays revoked after reapproval"
        );
        let fresh = agent.media_authorization(&binding, changed).unwrap().0;
        assert!(fresh.load(Ordering::Acquire));
        assert!(!Arc::ptr_eq(&fresh, &tokens[changed]));
        for (untouched, token) in tokens.iter().enumerate() {
            if untouched != changed {
                assert!(token.load(Ordering::Acquire));
                assert!(Arc::ptr_eq(
                    token,
                    &agent.media_authorization(&binding, untouched).unwrap().0
                ));
            }
        }
    }
    connection.close();
    client.close(0_u32.into(), b"done");
    service.stop();
}

#[tokio::test]
async fn voice_requires_its_own_epoch_and_revocation_removes_pending_calls() {
    use crate::remote_voice::{VoiceOperation, VoiceRequest, VoiceResponse, VoiceState, PREFIX};
    let (agent, service, client, connection, binding) = device_router_fixture().await;
    let start = |id: &str| {
        wire(
            PREFIX,
            &VoiceRequest {
                request_id: "voice-router".into(),
                operation: VoiceOperation::Start {
                    voice_id: id.into(),
                },
            },
        )
    };
    agent
        .set_connection_permissions(
            SESSION,
            ConnectionPermissions {
                microphone: true,
                audio: true,
                desktop: true,
                ..Default::default()
            },
        )
        .unwrap();
    let denied = router_roundtrip(
        &connection,
        &binding,
        CtunStreamKind::Media,
        start("denied"),
    )
    .await;
    assert!(crate::tool_response::check(&denied.payload).is_err());
    agent
        .set_connection_permissions(
            SESSION,
            ConnectionPermissions {
                voice: true,
                ..Default::default()
            },
        )
        .unwrap();
    let (token, _) = agent.media_authorization(&binding, 4).unwrap();
    let frame = router_roundtrip(
        &connection,
        &binding,
        CtunStreamKind::Media,
        start("pending"),
    )
    .await;
    let response: VoiceResponse =
        serde_json::from_slice(frame.payload.strip_prefix(PREFIX).unwrap()).unwrap();
    assert_eq!(response.state, VoiceState::Pending);
    assert_eq!(agent.voice_manager().incoming().len(), 1);
    agent
        .set_connection_permissions(SESSION, ConnectionPermissions::default())
        .unwrap();
    assert!(!token.load(Ordering::Acquire));
    assert!(agent.voice_manager().incoming().is_empty());
    agent
        .set_connection_permissions(
            SESSION,
            ConnectionPermissions {
                voice: true,
                ..Default::default()
            },
        )
        .unwrap();
    let frame =
        router_roundtrip(&connection, &binding, CtunStreamKind::Media, start("fresh")).await;
    let response: VoiceResponse =
        serde_json::from_slice(frame.payload.strip_prefix(PREFIX).unwrap()).unwrap();
    assert_eq!(response.state, VoiceState::Pending);
    assert!(
        router_roundtrip(&connection, &binding, CtunStreamKind::Control, vec![])
            .await
            .payload
            .is_empty()
    );
    connection.close();
    client.close(0_u32.into(), b"done");
    service.stop();
}
