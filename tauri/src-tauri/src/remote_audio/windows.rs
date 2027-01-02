//! WASAPI shared-mode render loopback or default microphone capture.
use super::{Arc, AudioSource, Capture, CHANNELS, SAMPLE_RATE};
use std::{thread, time::Duration};
use windows::Win32::{
    Media::Audio::{
        eCapture, eConsole, eRender, IAudioCaptureClient, IAudioClient, IMMDeviceEnumerator,
        MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, AUDCLNT_STREAMFLAGS_LOOPBACK,
        AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, WAVEFORMATEX,
    },
    System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    },
};

pub(super) fn capture(capture: Arc<Capture>) -> Result<(), String> {
    if capture.should_stop() {
        return Ok(());
    }
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok() }
        .map_err(|_| "Unable to initialize Windows system audio")?;
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    let _com = Com;
    // All COM objects remain on this dedicated owner thread and are dropped
    // before CoUninitialize. No COM interface crosses the audio callback API.
    let result = unsafe { capture_initialized(&capture) };
    result.map_err(|_| "WASAPI audio capture is unavailable; check Windows microphone privacy, the selected default device and audio service".into())
}
unsafe fn capture_initialized(capture: &Capture) -> windows::core::Result<()> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
    let device = enumerator.GetDefaultAudioEndpoint(
        if capture.source == AudioSource::Microphone {
            eCapture
        } else {
            eRender
        },
        eConsole,
    )?;
    let audio: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
    let format = WAVEFORMATEX {
        wFormatTag: 1,
        nChannels: CHANNELS,
        nSamplesPerSec: SAMPLE_RATE,
        nAvgBytesPerSec: SAMPLE_RATE * CHANNELS as u32 * 2,
        nBlockAlign: CHANNELS * 2,
        wBitsPerSample: 16,
        cbSize: 0,
    };
    audio.Initialize(
        AUDCLNT_SHAREMODE_SHARED,
        (if capture.source == AudioSource::System {
            AUDCLNT_STREAMFLAGS_LOOPBACK
        } else {
            0
        }) | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
        1_000_000,
        0,
        &format,
        None,
    )?;
    let input: IAudioCaptureClient = audio.GetService()?;
    if capture.should_stop() {
        return Ok(());
    }
    audio.Start()?;
    struct Stop(IAudioClient);
    impl Drop for Stop {
        fn drop(&mut self) {
            unsafe {
                let _ = self.0.Stop();
            }
        }
    }
    let _stop = Stop(audio);
    capture.running();
    while !capture.should_stop() {
        while input.GetNextPacketSize()? > 0 && !capture.should_stop() {
            let mut pointer = std::ptr::null_mut();
            let mut frames = 0;
            let mut flags = 0;
            input.GetBuffer(&mut pointer, &mut frames, &mut flags, None, None)?;
            // ReleaseBuffer must run on every successful GetBuffer, including
            // silent/null packets and frames rejected by our memory cap.
            let result = (|| {
                if frames > SAMPLE_RATE {
                    return Err(windows::core::Error::from_hresult(windows::core::HRESULT(
                        0x80070057u32 as i32,
                    )));
                }
                let count = frames as usize * CHANNELS as usize;
                if flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32 != 0 {
                    // This is real driver-reported silence, not fabricated capture.
                    capture.push(&vec![0; count]);
                } else if count > 0 {
                    if pointer.is_null() {
                        return Err(windows::core::Error::from_hresult(windows::core::HRESULT(
                            0x80004003u32 as i32,
                        )));
                    }
                    let bytes = std::slice::from_raw_parts(pointer, count * 2);
                    let samples: Vec<_> = bytes
                        .chunks_exact(2)
                        .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
                        .collect();
                    capture.push(&samples);
                }
                Ok(())
            })();
            input.ReleaseBuffer(frames)?;
            result?;
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
