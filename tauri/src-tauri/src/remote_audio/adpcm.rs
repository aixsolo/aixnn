//! Independent IMA ADPCM stereo blocks. One 20 ms block fits in a single
//! QUIC packet. Prediction state never crosses a packet or a permission change.
const STEPS: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

struct Predictor {
    value: i32,
    index: usize,
}
impl Predictor {
    fn advance(&mut self, code: u8) -> i16 {
        let step = STEPS[self.index];
        let mut delta = step >> 3;
        for bit in 0..3 {
            if code & (4 >> bit) != 0 {
                delta += step >> bit;
            }
        }
        self.value = (self.value + if code & 8 == 0 { delta } else { -delta }).clamp(-32768, 32767);
        let change = [-1, -1, -1, -1, 2, 4, 6, 8][(code & 7) as usize];
        self.index = (self.index as i32 + change).clamp(0, 88) as usize;
        self.value as i16
    }
    fn encode(&mut self, sample: i16) -> u8 {
        let delta = sample as i32 - self.value;
        let mut code = if delta < 0 { 8 } else { 0 };
        let mut remaining = delta.abs();
        for bit in 0..3 {
            let weight = STEPS[self.index] >> bit;
            if remaining >= weight {
                remaining -= weight;
                code |= 4 >> bit;
            }
        }
        self.advance(code);
        code
    }
}

pub(super) fn wire_len(samples: usize) -> usize {
    if samples <= 4 {
        samples * 2
    } else {
        6 + samples / 2 - 1
    }
}

pub(super) fn encode(samples: &[i16], output: &mut Vec<u8>) {
    if samples.len() <= 4 {
        for x in samples {
            output.extend_from_slice(&x.to_le_bytes());
        }
        return;
    }
    let mut predictors = [0, 1].map(|ch| {
        let value = samples[ch] as i32;
        let delta = (samples[ch + 2] as i32 - value).abs();
        let index = STEPS.partition_point(|&s| s < delta).min(88);
        output.extend_from_slice(&samples[ch].to_le_bytes());
        output.push(index as u8);
        Predictor { value, index }
    });
    for pair in samples[2..].chunks_exact(2) {
        output.push(predictors[0].encode(pair[0]) | predictors[1].encode(pair[1]) << 4);
    }
}

pub(super) fn decode(data: &[u8], samples: &mut [i16]) -> Result<(), String> {
    if samples.len() % 2 != 0 || data.len() != wire_len(samples.len()) {
        return Err("Invalid stereo block".into());
    }
    if samples.len() <= 4 {
        for (sample, pair) in samples.iter_mut().zip(data.chunks_exact(2)) {
            *sample = i16::from_le_bytes([pair[0], pair[1]]);
        }
        return Ok(());
    }
    if data[2] > 88 || data[5] > 88 {
        return Err("Invalid ADPCM step".into());
    }
    let mut predictors = [0, 1].map(|ch| {
        let pos = ch * 3;
        samples[ch] = i16::from_le_bytes([data[pos], data[pos + 1]]);
        Predictor {
            value: samples[ch] as i32,
            index: data[pos + 2] as usize,
        }
    });
    for (pair, &byte) in samples[2..].chunks_exact_mut(2).zip(&data[6..]) {
        pair[0] = predictors[0].advance(byte & 15);
        pair[1] = predictors[1].advance(byte >> 4);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stereo_roundtrip_resets_each_block_and_rejects_bad_indices() {
        for len in [0, 2, 4, 6, 960, 1920] {
            let input: Vec<i16> = (0..len)
                .map(|i| {
                    ((i as f64 * 0.02).sin() * if i % 2 == 0 { 20000.0 } else { -6000.0 }) as i16
                })
                .collect();
            let mut packet = Vec::new();
            encode(&input, &mut packet);
            assert_eq!(wire_len(len), packet.len());
            assert!(packet.len() <= 965);
            let mut output = vec![0; len];
            decode(&packet, &mut output).unwrap();
            assert!(input
                .iter()
                .zip(output.iter())
                .all(|(&a, &b)| a.abs_diff(b) < 400));
            if len > 4 {
                packet[5] = 89;
                assert!(decode(&packet, &mut output).is_err());
            }
        }
    }
}
