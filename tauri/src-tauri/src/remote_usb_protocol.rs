//! Bounded USB/IP URB wire codec for native USB adapters.
//!
//! This is the device protocol, not an inventory or a generic TCP proxy. The
//! platform adapter must still own the physical/virtual device, execute URBs,
//! and implement cancellation. CTUN authentication and grants remain outside
//! this module. Layout: https://www.kernel.org/doc/html/latest/usb/usbip_protocol.html

pub const HEADER_BYTES: usize = 48;
pub const ISO_DESCRIPTOR_BYTES: usize = 16;
pub const MAX_TRANSFER_BYTES: usize = 1024 * 1024;
pub const MAX_ISO_PACKETS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Out,
    In,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitHeader {
    pub seqnum: u32,
    pub devid: u32,
    pub direction: Direction,
    pub endpoint: u8,
    pub transfer_flags: u32,
    pub transfer_buffer_length: usize,
    pub start_frame: i32,
    pub number_of_packets: usize,
    pub interval: i32,
    pub setup: [u8; 8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestHeader {
    Submit(SubmitHeader),
    Unlink { seqnum: u32, unlink_seqnum: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsoPacket {
    pub offset: u32,
    pub length: u32,
    pub actual_length: u32,
    pub status: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submit {
    pub header: SubmitHeader,
    /// OUT bytes only. IN requests reserve buffer space but send no bytes.
    pub data: Vec<u8>,
    pub iso_packets: Vec<IsoPacket>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Submit(Submit),
    Unlink { seqnum: u32, unlink_seqnum: u32 },
}

/// Incremental framing across arbitrary CTUN/TCP boundaries. Only the current
/// bounded URB is buffered. A malformed packet permanently poisons the decoder
/// so callers cannot resume on an attacker-chosen boundary after an error.
pub struct RequestDecoder {
    devid: u32,
    bytes: Vec<u8>,
    header: Option<RequestHeader>,
    failed: bool,
}

impl RequestDecoder {
    pub fn new(devid: u32) -> Self {
        Self {
            devid,
            bytes: Vec::with_capacity(HEADER_BYTES),
            header: None,
            failed: false,
        }
    }

    pub fn push(&mut self, mut input: &[u8]) -> Result<Vec<Request>, String> {
        if self.failed {
            return Err("USB/IP decoder was closed after an invalid request".into());
        }
        let result = (|| {
            let mut requests = vec![];
            while !input.is_empty() {
                let wanted = self
                    .header
                    .as_ref()
                    .map_or(HEADER_BYTES, RequestHeader::body_length);
                let count = (wanted - self.bytes.len()).min(input.len());
                self.bytes.extend_from_slice(&input[..count]);
                input = &input[count..];
                if self.bytes.len() != wanted {
                    break;
                }
                if let Some(header) = self.header.take() {
                    requests.push(header.decode_body(&self.bytes)?);
                    self.bytes.clear();
                } else {
                    let raw: &[u8; HEADER_BYTES] = self
                        .bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| "Invalid USB/IP header size")?;
                    let header = RequestHeader::decode(raw, self.devid)?;
                    self.bytes.clear();
                    if header.body_length() == 0 {
                        requests.push(header.decode_body(&[])?);
                    } else {
                        self.header = Some(header);
                    }
                }
            }
            Ok(requests)
        })();
        if result.is_err() {
            self.failed = true;
            self.bytes.clear();
            self.header = None;
        }
        result
    }

    pub fn finish(self) -> Result<(), String> {
        if self.failed || self.header.is_some() || !self.bytes.is_empty() {
            Err("USB/IP stream ended in an incomplete or invalid request".into())
        } else {
            Ok(())
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn put_word(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

impl RequestHeader {
    /// Validate before allocating a body. `expected_devid` comes from the
    /// already-authorized import reply, never from an untrusted SUBMIT.
    pub fn decode(bytes: &[u8; HEADER_BYTES], expected_devid: u32) -> Result<Self, String> {
        if expected_devid == 0 || word(bytes, 8) != expected_devid {
            return Err("USB/IP request addresses another device".into());
        }
        let seqnum = word(bytes, 4);
        let direction = match word(bytes, 12) {
            0 => Direction::Out,
            1 => Direction::In,
            _ => return Err("Invalid USB/IP transfer direction".into()),
        };
        let endpoint = word(bytes, 16);
        if endpoint > 15 {
            return Err("Invalid USB/IP endpoint".into());
        }
        match word(bytes, 0) {
            1 => {
                let transfer_buffer_length = word(bytes, 24) as usize;
                if transfer_buffer_length > MAX_TRANSFER_BYTES {
                    return Err("USB/IP transfer exceeds buffer limit".into());
                }
                // Linux sends zero for non-ISO URBs; the protocol also permits
                // the signed -1 sentinel. Neither means 2^32-1 descriptors.
                let number_of_packets = match word(bytes, 32) {
                    u32::MAX => 0,
                    value if value as usize <= MAX_ISO_PACKETS => value as usize,
                    _ => return Err("USB/IP ISO packet count exceeds limit".into()),
                };
                if endpoint == 0 && number_of_packets != 0 {
                    return Err("Control endpoints cannot carry ISO packets".into());
                }
                let mut setup = [0; 8];
                setup.copy_from_slice(&bytes[40..48]);
                if endpoint == 0 {
                    let setup_length = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
                    // Linux treats a control request with no data stage as
                    // OUT even when bmRequestType has USB_DIR_IN set.
                    let setup_direction = if setup[0] & 0x80 == 0 || setup_length == 0 {
                        Direction::Out
                    } else {
                        Direction::In
                    };
                    if direction != setup_direction || setup_length != transfer_buffer_length {
                        return Err("USB/IP control request and buffer disagree".into());
                    }
                }
                Ok(Self::Submit(SubmitHeader {
                    seqnum,
                    devid: expected_devid,
                    direction,
                    endpoint: endpoint as u8,
                    transfer_flags: word(bytes, 20),
                    transfer_buffer_length,
                    start_frame: word(bytes, 28) as i32,
                    number_of_packets,
                    interval: word(bytes, 36) as i32,
                    setup,
                }))
            }
            2 => {
                if endpoint != 0 || bytes[24..].iter().any(|byte| *byte != 0) {
                    return Err("Invalid USB/IP unlink header".into());
                }
                Ok(Self::Unlink {
                    seqnum,
                    unlink_seqnum: word(bytes, 20),
                })
            }
            _ => Err("Unsupported USB/IP request command".into()),
        }
    }

    pub fn body_length(&self) -> usize {
        match self {
            Self::Submit(header) => {
                let data = match header.direction {
                    Direction::Out => header.transfer_buffer_length,
                    Direction::In => 0,
                };
                data + header.number_of_packets * ISO_DESCRIPTOR_BYTES
            }
            Self::Unlink { .. } => 0,
        }
    }

    /// Decode exactly one body; trailing bytes belong to the next URB and
    /// cannot be silently accepted as part of this request.
    pub fn decode_body(self, bytes: &[u8]) -> Result<Request, String> {
        if bytes.len() != self.body_length() {
            return Err("USB/IP request body has an invalid length".into());
        }
        match self {
            Self::Unlink {
                seqnum,
                unlink_seqnum,
            } => Ok(Request::Unlink {
                seqnum,
                unlink_seqnum,
            }),
            Self::Submit(header) => {
                let payload_length = match header.direction {
                    Direction::Out => header.transfer_buffer_length,
                    Direction::In => 0,
                };
                let mut iso_packets = Vec::with_capacity(header.number_of_packets);
                let mut previous_end = 0;
                for packet in bytes[payload_length..]
                    .as_chunks::<ISO_DESCRIPTOR_BYTES>()
                    .0
                {
                    let descriptor = IsoPacket {
                        offset: word(packet, 0),
                        length: word(packet, 4),
                        actual_length: word(packet, 8),
                        status: word(packet, 12) as i32,
                    };
                    let end = descriptor
                        .offset
                        .checked_add(descriptor.length)
                        .ok_or("USB/IP ISO packet range overflow")?;
                    if end as usize > header.transfer_buffer_length
                        || descriptor.offset < previous_end
                        || descriptor.actual_length != 0
                    {
                        return Err("Invalid USB/IP ISO request descriptor".into());
                    }
                    previous_end = end;
                    iso_packets.push(descriptor);
                }
                Ok(Request::Submit(Submit {
                    header,
                    data: bytes[..payload_length].to_vec(),
                    iso_packets,
                }))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitCompletion {
    /// Linux USB/IP errno convention: zero or a negative errno.
    pub status: i32,
    pub actual_length: usize,
    pub start_frame: i32,
    pub error_count: u32,
    /// IN data is packed contiguously, including for ISO completions.
    pub data: Vec<u8>,
    pub iso_packets: Vec<IsoPacket>,
}

/// Build a completion against its original SUBMIT. Direction must be taken
/// from that request: reply basic headers deliberately have a zero direction.
pub fn encode_submit_completion(
    request: &Submit,
    result: &SubmitCompletion,
) -> Result<Vec<u8>, String> {
    let header = &request.header;
    if result.status > 0
        || result.actual_length > header.transfer_buffer_length
        || result.iso_packets.len() != request.iso_packets.len()
        || result.error_count as usize > result.iso_packets.len()
    {
        return Err("USB/IP completion exceeds its request".into());
    }
    let expected_data = match header.direction {
        Direction::In => result.actual_length,
        Direction::Out => 0,
    };
    if result.data.len() != expected_data {
        return Err("USB/IP completion payload has an invalid length".into());
    }
    let mut iso_actual = 0usize;
    for (submitted, completed) in request.iso_packets.iter().zip(&result.iso_packets) {
        if completed.offset != submitted.offset
            || completed.length != submitted.length
            || completed.actual_length > submitted.length
            || completed.status > 0
        {
            return Err("USB/IP ISO completion differs from its request".into());
        }
        iso_actual += completed.actual_length as usize;
    }
    if !result.iso_packets.is_empty() && iso_actual != result.actual_length {
        return Err("USB/IP ISO completion byte count is inconsistent".into());
    }
    let mut bytes =
        vec![0; HEADER_BYTES + result.data.len() + result.iso_packets.len() * ISO_DESCRIPTOR_BYTES];
    put_word(&mut bytes, 0, 3);
    put_word(&mut bytes, 4, header.seqnum);
    put_word(&mut bytes, 20, result.status as u32);
    put_word(&mut bytes, 24, result.actual_length as u32);
    put_word(&mut bytes, 28, result.start_frame as u32);
    put_word(&mut bytes, 32, result.iso_packets.len() as u32);
    put_word(&mut bytes, 36, result.error_count);
    bytes[HEADER_BYTES..HEADER_BYTES + result.data.len()].copy_from_slice(&result.data);
    for (raw, packet) in bytes[HEADER_BYTES + result.data.len()..]
        .as_chunks_mut::<ISO_DESCRIPTOR_BYTES>()
        .0
        .iter_mut()
        .zip(&result.iso_packets)
    {
        put_word(raw, 0, packet.offset);
        put_word(raw, 4, packet.length);
        put_word(raw, 8, packet.actual_length);
        put_word(raw, 12, packet.status as u32);
    }
    Ok(bytes)
}

/// Successful cancellation returns -ECONNRESET (-104). The adapter must wait
/// for cancellation to finish and suppress that URB's RET_SUBMIT before using
/// this result. A request already completed returns status 0 instead.
pub fn encode_unlink_completion(seqnum: u32, cancelled: bool) -> [u8; HEADER_BYTES] {
    let mut bytes = [0; HEADER_BYTES];
    put_word(&mut bytes, 0, 4);
    put_word(&mut bytes, 4, seqnum);
    put_word(&mut bytes, 20, if cancelled { (-104i32) as u32 } else { 0 });
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEVID: u32 = 0x0001_000f;

    fn submit(direction: Direction, length: u32, packets: u32) -> [u8; HEADER_BYTES] {
        let mut bytes = [0; HEADER_BYTES];
        for (offset, value) in [
            (0, 1),
            (4, 42),
            (8, DEVID),
            (12, if direction == Direction::In { 1 } else { 0 }),
            (16, 1),
            (24, length),
            (28, u32::MAX),
            (32, packets),
            (36, 4),
        ] {
            put_word(&mut bytes, offset, value);
        }
        bytes
    }

    fn request(bytes: [u8; HEADER_BYTES], body: &[u8]) -> Submit {
        let Request::Submit(request) = RequestHeader::decode(&bytes, DEVID)
            .unwrap()
            .decode_body(body)
            .unwrap()
        else {
            panic!("not a submission")
        };
        request
    }

    #[test]
    fn direction_controls_payload_and_non_iso_sentinels_are_bounded() {
        for packets in [0, u32::MAX] {
            let incoming =
                RequestHeader::decode(&submit(Direction::In, 64, packets), DEVID).unwrap();
            assert_eq!(incoming.body_length(), 0);
            let outgoing =
                RequestHeader::decode(&submit(Direction::Out, 64, packets), DEVID).unwrap();
            assert_eq!(outgoing.body_length(), 64);
            assert!(outgoing.clone().decode_body(&[0; 63]).is_err());
            assert!(outgoing.clone().decode_body(&[0; 65]).is_err());
            assert!(outgoing.decode_body(&[0; 64]).is_ok());
        }
    }

    #[test]
    fn stream_framing_survives_fragmentation_and_coalescing() {
        let mut stream = submit(Direction::Out, 64, 0).to_vec();
        stream.extend([0xa5; 64]);
        stream.extend(submit(Direction::In, 64, u32::MAX));
        for chunk in [1, 7, 47, 48, 63, 1024] {
            let mut decoder = RequestDecoder::new(DEVID);
            let mut requests = vec![];
            for part in stream.chunks(chunk) {
                requests.extend(decoder.push(part).unwrap());
            }
            assert_eq!(requests.len(), 2);
            assert!(
                matches!(&requests[0], Request::Submit(Submit { data, .. }) if data == &[0xa5; 64])
            );
            assert!(
                matches!(&requests[1], Request::Submit(Submit { data, .. }) if data.is_empty())
            );
            decoder.finish().unwrap();
        }
        let mut decoder = RequestDecoder::new(DEVID);
        decoder.push(&stream[..HEADER_BYTES + 63]).unwrap();
        assert!(decoder.finish().is_err());
        let mut decoder = RequestDecoder::new(DEVID);
        assert!(decoder.push(&submit(Direction::In, u32::MAX, 0)).is_err());
        assert!(decoder.push(&submit(Direction::In, 0, 0)).is_err());
    }

    #[test]
    fn attacker_controlled_lengths_identity_and_command_fail_before_allocation() {
        for bytes in [
            submit(Direction::In, u32::MAX, 0),
            submit(Direction::Out, MAX_TRANSFER_BYTES as u32 + 1, 0),
            submit(Direction::In, 0, MAX_ISO_PACKETS as u32 + 1),
            submit(Direction::In, 0, u32::MAX - 1),
        ] {
            assert!(RequestHeader::decode(&bytes, DEVID).is_err());
        }
        let good = submit(Direction::In, 64, 0);
        assert!(RequestHeader::decode(&good, DEVID + 1).is_err());
        for (offset, value) in [(0, 3), (12, 2), (16, 16)] {
            let mut bytes = good;
            put_word(&mut bytes, offset, value);
            assert!(RequestHeader::decode(&bytes, DEVID).is_err());
        }
    }

    #[test]
    fn control_setup_is_little_endian_and_matches_direction_and_length() {
        let mut bytes = submit(Direction::In, 18, 0);
        put_word(&mut bytes, 16, 0);
        bytes[40..].copy_from_slice(&[0x80, 6, 0, 1, 0, 0, 18, 0]);
        assert!(RequestHeader::decode(&bytes, DEVID).is_ok());
        bytes[46] = 19;
        assert!(RequestHeader::decode(&bytes, DEVID).is_err());
        bytes[46] = 18;
        bytes[40] = 0;
        assert!(RequestHeader::decode(&bytes, DEVID).is_err());
        bytes[40] = 0x80;
        bytes[46] = 0;
        put_word(&mut bytes, 12, 0);
        put_word(&mut bytes, 24, 0);
        assert!(RequestHeader::decode(&bytes, DEVID).is_ok());
    }

    #[test]
    fn in_completion_uses_request_direction_and_zeroed_reply_identity() {
        let req = request(submit(Direction::In, 64, 0), &[]);
        let mut result = SubmitCompletion {
            status: 0,
            actual_length: 3,
            start_frame: -1,
            error_count: 0,
            data: vec![1, 2, 3],
            iso_packets: vec![],
        };
        let bytes = encode_submit_completion(&req, &result).unwrap();
        assert_eq!(bytes.len(), 51);
        assert_eq!(word(&bytes, 0), 3);
        assert_eq!(word(&bytes, 4), 42);
        assert_eq!(&bytes[8..20], &[0; 12]);
        assert_eq!(&bytes[48..], &[1, 2, 3]);
        result.actual_length = 65;
        assert!(encode_submit_completion(&req, &result).is_err());
        result.actual_length = 2;
        assert!(encode_submit_completion(&req, &result).is_err());
    }

    #[test]
    fn out_completion_reports_bytes_without_echoing_payload() {
        let req = request(submit(Direction::Out, 3, 0), &[1, 2, 3]);
        let mut result = SubmitCompletion {
            status: 0,
            actual_length: 3,
            start_frame: 0,
            error_count: 0,
            data: vec![],
            iso_packets: vec![],
        };
        assert_eq!(
            encode_submit_completion(&req, &result).unwrap().len(),
            HEADER_BYTES
        );
        result.data = vec![1, 2, 3];
        assert!(encode_submit_completion(&req, &result).is_err());
    }

    #[test]
    fn iso_ranges_and_packed_completion_lengths_are_validated() {
        let mut body = [0; 32];
        put_word(&mut body, 4, 4);
        put_word(&mut body, 16, 8);
        put_word(&mut body, 20, 4);
        let req = request(submit(Direction::In, 12, 2), &body);
        let mut result = SubmitCompletion {
            status: 0,
            actual_length: 3,
            start_frame: 8,
            error_count: 0,
            data: vec![1, 2, 3],
            iso_packets: req.iso_packets.clone(),
        };
        result.iso_packets[0].actual_length = 2;
        result.iso_packets[1].actual_length = 1;
        assert_eq!(encode_submit_completion(&req, &result).unwrap().len(), 83);
        result.iso_packets[1].offset = 9;
        assert!(encode_submit_completion(&req, &result).is_err());
        for (offset, value) in [(16, 3), (20, 5), (16, u32::MAX), (8, 1)] {
            let mut malformed = body;
            put_word(&mut malformed, offset, value);
            assert!(RequestHeader::decode(&submit(Direction::In, 12, 2), DEVID)
                .unwrap()
                .decode_body(&malformed)
                .is_err());
        }
    }

    #[test]
    fn unlink_has_its_own_sequence_and_cancellation_status() {
        let mut bytes = [0; HEADER_BYTES];
        put_word(&mut bytes, 0, 2);
        put_word(&mut bytes, 4, 43);
        put_word(&mut bytes, 8, DEVID);
        put_word(&mut bytes, 20, 42);
        assert_eq!(
            RequestHeader::decode(&bytes, DEVID)
                .unwrap()
                .decode_body(&[])
                .unwrap(),
            Request::Unlink {
                seqnum: 43,
                unlink_seqnum: 42
            }
        );
        let reply = encode_unlink_completion(43, true);
        assert_eq!(word(&reply, 4), 43);
        assert_eq!(word(&reply, 20) as i32, -104);
        assert_eq!(word(&encode_unlink_completion(43, false), 20), 0);
        bytes[24] = 1;
        assert!(RequestHeader::decode(&bytes, DEVID).is_err());
    }
}
