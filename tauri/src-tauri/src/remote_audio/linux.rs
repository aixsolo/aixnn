//! PulseAudio/PipeWire-Pulse capture through fixed server-owned default source
//! aliases. Remote input cannot choose an executable or arbitrary device.
//! No shell, temporary file or recording is used.
use super::{Arc, AudioSource, Capture};
use std::{
    io::Read,
    os::fd::AsRawFd,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) fn capture(capture: Arc<Capture>) -> Result<(), String> {
    if capture.should_stop() {
        return Ok(());
    }
    let mut child = Command::new("parec")
        .args(["--raw", "--record", if capture.source == AudioSource::Microphone { "--device=@DEFAULT_SOURCE@" } else { "--device=@DEFAULT_MONITOR@" }, "--format=s16le", "--rate=48000", "--channels=2", "--latency-msec=20", "--client-name=aixnn-audio", "--stream-name=Remote audio"])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
        .map_err(|_| "Audio capture requires parec (PulseAudio utilities) and a running PulseAudio or PipeWire-Pulse service")?;
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            // Do not block an audio owner indefinitely during shutdown.
            for _ in 0..100 {
                if !matches!(self.0.try_wait(), Ok(None)) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let mut output = child
        .stdout
        .take()
        .ok_or("Unable to read PulseAudio audio source")?;
    let mut child = Child(child);
    unsafe {
        let flags = libc::fcntl(output.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
        {
            return Err("Unable to configure nonblocking audio capture".into());
        }
    }
    let start = Instant::now();
    let mut bytes = [0; 8192];
    let mut pending = Vec::with_capacity(8196);
    let mut running = false;
    while !capture.should_stop() {
        if child
            .0
            .try_wait()
            .map_err(|_| "Unable to monitor audio capture")?
            .is_some()
        {
            return Err("PulseAudio audio source is unavailable; check the default audio device and audio service".into());
        }
        match output.read(&mut bytes) {
            Ok(0) => return Err("PulseAudio audio source closed".into()),
            Ok(count) => {
                if !running {
                    capture.running();
                    running = true;
                }
                pending.extend_from_slice(&bytes[..count]);
                let complete = pending.len() / 4 * 4;
                let samples: Vec<_> = pending[..complete]
                    .chunks_exact(2)
                    .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                capture.push(&samples);
                pending.drain(..complete);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Unable to read PulseAudio audio source".into()),
        }
        if !running && start.elapsed() >= Duration::from_secs(5) {
            return Err("PulseAudio audio source produced no audio data during startup".into());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
