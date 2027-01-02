#[test]
fn axct_v1_control_wire_vector() {
    const WIRE: &[u8] =
        b"AXCT\x01\x01\x00\x01s\x00\x01g\x00\x100123456789abcdef\x00\x00\x00\x03\x00\xff\x01";
    let frame = CtunFrame {
        kind: CtunStreamKind::Control,
        binding: GrantBinding {
            session_grant_id: "s".into(),
            access_grant_id: "g".into(),
            nonce: "0123456789abcdef".into(),
        },
        payload: vec![0, 255, 1],
    };
    assert_eq!(frame.encode().unwrap(), WIRE);
    assert_eq!(CtunFrame::decode(WIRE).unwrap(), frame);
    assert!(CtunFrame::decode(&WIRE[..WIRE.len() - 1]).is_err());
}
