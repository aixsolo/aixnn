#define NOMINMAX
#include <windows.h>
#include <chrono>
#include <memory>
#include <mmsystem.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include "nvEncodeAPI.h"
#include "video.h"
#include "wgc.h"
#include "capture_cadence.h"
using Microsoft::WRL::ComPtr;

struct Nvidia {
    HMODULE dll = nullptr;
    NV_ENCODE_API_FUNCTION_LIST api = {};
    void *session = nullptr;
    NV_ENC_REGISTERED_PTR input = nullptr;
    NV_ENC_OUTPUT_PTR output = nullptr;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11Texture2D> texture;
    ComPtr<IDXGIOutputDuplication> desktop;
    std::unique_ptr<axwgc::Capture> wgc;
    bool wgcReady = false;
    std::chrono::steady_clock::time_point retryAt{}, firstFrameDeadline{};
    int captureError = 0;

    // Keep the same encoder and reference chain during cold-start retries.
    // Once a live output is lost, re-enumerate before showing any more pixels.
    int retryCapture(HRESULT reason) {
        captureError = static_cast<int>(reason);
        wgc.reset();
        if (wgcReady)
            return -2;
        retryAt = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        return -3;
    }
    HMONITOR monitor = nullptr;
    unsigned w, h, fps, seq = 0;
    int presented = -1;
    CaptureCadence cadence;

    // Scope high resolution pacing to a live encoder, including MFT fallback.
    bool preciseTimer = timeBeginPeriod(1) == TIMERR_NOERROR;
    ~Nvidia() {
        if (preciseTimer)
            timeEndPeriod(1);
        if (session) {
            if (output)
                api.nvEncDestroyBitstreamBuffer(session, output);
            if (input)
                api.nvEncUnregisterResource(session, input);
            api.nvEncDestroyEncoder(session);
        }
        if (dll)
            FreeLibrary(dll);
    }

    bool init(int width, int height, int rate, int bps, int display) {
        w = width;
        h = height;
        fps = rate;
#ifdef _WIN64
        dll = LoadLibraryExW(L"nvEncodeAPI64.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
#else
        dll = LoadLibraryExW(L"nvEncodeAPI.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
#endif
        if (!dll)
            return false;
        auto create = reinterpret_cast<decltype(&NvEncodeAPICreateInstance)>(
            GetProcAddress(dll, "NvEncodeAPICreateInstance"));
        api.version = NV_ENCODE_API_FUNCTION_LIST_VER;
        if (!create || create(&api))
            return false;
        ComPtr<IDXGIFactory1> factory;
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))))
            return false;
        for (UINT idx = 0; idx < 32; idx++) {
            ComPtr<IDXGIAdapter1> adapter;
            DXGI_ADAPTER_DESC1 desc = {};
            if (FAILED(factory->EnumAdapters1(idx, &adapter)))
                break;
            if (FAILED(adapter->GetDesc1(&desc)) || desc.VendorId != 0x10de)
                continue;
            if (FAILED(D3D11CreateDevice(adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr,
                                         D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0, D3D11_SDK_VERSION,
                                         &device, nullptr, &context)))
                continue;
            // Only adapter zero has a verified DXGI output index. Hybrid
            // graphics and indirect displays use the existing BGRA capturer.
            if (display >= 0 && !idx) {
                ComPtr<IDXGIOutput> base;
                ComPtr<IDXGIOutput1> screen;
                DXGI_OUTPUT_DESC outputDesc = {};
                if (SUCCEEDED(adapter->EnumOutputs(display, &base)) &&
                    SUCCEEDED(base->GetDesc(&outputDesc)) && outputDesc.AttachedToDesktop &&
                    SUCCEEDED(base.As(&screen))) {
                    monitor = outputDesc.Monitor;
                    screen->DuplicateOutput(device.Get(), &desktop);
                }
            }
            break;
        }
        if (!device)
            return false;
        NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS open = {};
        open.version = NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER;
        open.apiVersion = NVENCAPI_VERSION;
        open.deviceType = NV_ENC_DEVICE_TYPE_DIRECTX;
        open.device = device.Get();
        if (api.nvEncOpenEncodeSessionEx(&open, &session))
            return false;
        NV_ENC_PRESET_CONFIG preset = {};
        preset.version = NV_ENC_PRESET_CONFIG_VER;
        preset.presetCfg.version = NV_ENC_CONFIG_VER;
        auto tune = NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY;
        // P5 preserves fine text during scrolling. Keep P1 for the much
        // tighter 144 Hz deadline and fall back on older drivers.
        GUID profile;
        auto selectPreset = [&](GUID candidate) {
            profile = candidate;
            return api.nvEncGetEncodePresetConfigEx(session, NV_ENC_CODEC_H264_GUID, profile, tune, &preset)
                == NV_ENC_SUCCESS;
        };
        const bool qualityPreset = fps <= 60 &&
            (selectPreset(NV_ENC_PRESET_P5_GUID) || selectPreset(NV_ENC_PRESET_P3_GUID));
        if (!qualityPreset && !selectPreset(NV_ENC_PRESET_P1_GUID))
            return false;
        auto &cfg = preset.presetCfg;
        cfg.profileGUID = NV_ENC_H264_PROFILE_HIGH_GUID;
        // Each subscription starts with an explicit IDR. Avoid rebuilding the
        // entire reference image every second on a mostly static desktop.
        cfg.gopLength = fps * 5;
        cfg.frameIntervalP = 1;
        auto &rc = cfg.rcParams;
        // A static desktop needs no padding. Retain the peak and low-latency VBV.
        rc.rateControlMode = NV_ENC_PARAMS_RC_VBR;
        rc.averageBitRate = rc.maxBitRate = bps;
        // Allow detailed intra frames without introducing frame reordering.
        // The VBV is a bit budget, not a queue of decoded pictures.
        if (fps <= 60)
            rc.targetQuality = 18;
        rc.vbvBufferSize = rc.vbvInitialDelay = bps * (fps <= 60 ? 5 : 2) / fps;
        rc.enableLookahead = 0;
        rc.lookaheadDepth = 0;
        rc.zeroReorderDelay = 1;
        auto &avc = cfg.encodeCodecConfig.h264Config;
        avc.enableFillerDataInsertion = 0;
        avc.idrPeriod = cfg.gopLength;
        avc.repeatSPSPPS = 1;
        avc.maxNumRefFrames = 1;
        avc.h264VUIParameters.bitstreamRestrictionFlag = 1;
        avc.outputAUD = 1;
        avc.chromaFormatIDC = 1;
        avc.level = NV_ENC_LEVEL_H264_52;
        NV_ENC_INITIALIZE_PARAMS init = {};
        init.version = NV_ENC_INITIALIZE_PARAMS_VER;
        init.encodeGUID = NV_ENC_CODEC_H264_GUID;
        init.presetGUID = profile;
        init.tuningInfo = tune;
        init.encodeWidth = init.darWidth = w;
        init.encodeHeight = init.darHeight = h;
        init.frameRateNum = fps;
        init.frameRateDen = 1;
        init.enablePTD = 1;
        init.encodeConfig = &cfg;
        if (api.nvEncInitializeEncoder(session, &init))
            return false;
        D3D11_TEXTURE2D_DESC tex = {};
        tex.Width = w;
        tex.Height = h;
        tex.MipLevels = tex.ArraySize = tex.SampleDesc.Count = 1;
        tex.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        tex.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(device->CreateTexture2D(&tex, nullptr, &texture)))
            return false;
        NV_ENC_REGISTER_RESOURCE reg = {};
        reg.version = NV_ENC_REGISTER_RESOURCE_VER;
        reg.resourceType = NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX;
        reg.resourceToRegister = texture.Get();
        reg.width = w;
        reg.height = h;
        reg.bufferFormat = NV_ENC_BUFFER_FORMAT_ARGB;
        if (api.nvEncRegisterResource(session, &reg))
            return false;
        input = reg.registeredResource;
        NV_ENC_CREATE_BITSTREAM_BUFFER bs = {};
        bs.version = NV_ENC_CREATE_BITSTREAM_BUFFER_VER;
        if (api.nvEncCreateBitstreamBuffer(session, &bs))
            return false;
        output = bs.bitstreamBuffer;
        return true;
    }

    int encode(const uint8_t *pixels, uint8_t *out, int capacity) {
        presented = pixels ? -1 : 0;
        bool unchanged = false;
        if (pixels)
            context->UpdateSubresource(texture.Get(), 0, nullptr, pixels, w * 4, 0);
        else if (desktop) {
            DXGI_OUTDUPL_FRAME_INFO info = {};
            ComPtr<IDXGIResource> resource;
            HRESULT hr = desktop->AcquireNextFrame(seq ? 1 : 100, &info, &resource);
            if (SUCCEEDED(hr)) {
                presented = info.LastPresentTime.QuadPart != 0;
                ComPtr<ID3D11Texture2D> src;
                D3D11_TEXTURE2D_DESC d = {};
                if (SUCCEEDED(resource.As(&src)))
                    src->GetDesc(&d);
                bool ok = d.Width == w && d.Height == h && d.Format == DXGI_FORMAT_B8G8R8A8_UNORM;
                if (ok)
                    context->CopyResource(texture.Get(), src.Get());
                desktop->ReleaseFrame();
                if (!ok) {
                    desktop.Reset();
                    if (seq)
                        return -2;
                }
            } else if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
                if (!seq)
                    desktop.Reset(); // Some drivers open duplication but never deliver a first frame.
                else
                    unchanged = true;
            } else {
                desktop.Reset();
                if (seq)
                    return -2;
            }
        }
        // Preserve the selected output and NVENC session if duplication stalls at startup.
        if (!pixels && !desktop) {
            using namespace std::chrono;
            if (!monitor)
                return -2;
            if (!wgc) {
                if (steady_clock::now() < retryAt)
                    return -3;
                wgc = std::make_unique<axwgc::Capture>();
                const HRESULT hr = wgc->start(device.Get(), monitor, w, h);
                if (FAILED(hr))
                    return retryCapture(hr);
                firstFrameDeadline = steady_clock::now() + milliseconds(1500);
            }
            const auto deadline = steady_clock::now() + milliseconds(seq ? (fps > 60 ? 1 : 3) : 100);
            for (;;) {
                HRESULT hr = wgc->read(context.Get(), texture.Get(), w, h);
                if (FAILED(hr))
                    return retryCapture(hr);
                presented = hr == S_OK;
                if (presented) {
                    wgcReady = true;
                    captureError = 0;
                    break;
                }
                const auto now = steady_clock::now();
                if (!wgcReady && now >= firstFrameDeadline)
                    return retryCapture(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
                auto left = duration_cast<microseconds>(deadline - now).count();
                if (left <= 0) {
                    // seq also counts GDI uploads. Only a real frame from
                    // this capture pool permits reuse of its texture.
                    if (!wgcReady) {
                        captureError = static_cast<int>(E_PENDING);
                        return -3;
                    }
                    unchanged = true;
                    break;
                }
                const DWORD wait = wgc->subscribed ? static_cast<DWORD>((left + 999) / 1000) : 1;
                if (WaitForSingleObject(wgc->signal->event, wait) == WAIT_FAILED)
                    return retryCapture(HRESULT_FROM_WIN32(GetLastError()));
            }
        }
        // Poll on every capture tick, including while idle. Never discard an
        // encoded delta or skip a successful acquisition (even cursor-only).
        if (!cadence.shouldEncode(fps, unchanged))
            return 0;
        NV_ENC_MAP_INPUT_RESOURCE map = {};
        map.version = NV_ENC_MAP_INPUT_RESOURCE_VER;
        map.registeredResource = input;
        if (api.nvEncMapInputResource(session, &map))
            return -1;
        NV_ENC_PIC_PARAMS pic = {};
        pic.version = NV_ENC_PIC_PARAMS_VER;
        pic.inputWidth = w;
        pic.inputHeight = h;
        pic.inputBuffer = map.mappedResource;
        pic.bufferFmt = map.mappedBufferFmt;
        pic.outputBitstream = output;
        pic.pictureStruct = NV_ENC_PIC_STRUCT_FRAME;
        pic.inputTimeStamp = seq++;
        if (!pic.inputTimeStamp)
            pic.encodePicFlags = NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS;
        int result = -1;
        if (!api.nvEncEncodePicture(session, &pic)) {
            NV_ENC_LOCK_BITSTREAM lock = {};
            lock.version = NV_ENC_LOCK_BITSTREAM_VER;
            lock.outputBitstream = output;
            if (!api.nvEncLockBitstream(session, &lock)) {
                if (lock.bitstreamSizeInBytes && lock.bitstreamSizeInBytes <= (unsigned)capacity) {
                    result = lock.bitstreamSizeInBytes;
                    memcpy(out, lock.bitstreamBufferPtr, result);
                }
                api.nvEncUnlockBitstream(session, output);
            }
        }
        api.nvEncUnmapInputResource(session, map.mappedResource);
        return result;
    }
};

#include "mf_encoder.h"
struct WindowsVideo {
    Nvidia nv;
    HardwareMft mf;
    int backend;
};
extern "C" void *ax_open(int w, int h, int fps, int bitrate, int backend, const char *name) {
    WindowsVideo *v = new WindowsVideo();
    v->backend = backend;
    if (backend == 0 ? v->nv.init(w, h, fps, bitrate, name ? atoi(name) : -1)
                     : v->mf.init(w, h, fps, bitrate))
        return v;
    delete v;
    return nullptr;
}
extern "C" int ax_encode(void *ptr, const uint8_t *pixels, uint8_t *out, int capacity) {
    auto v = static_cast<WindowsVideo *>(ptr);
    return v->backend ? v->mf.encode(pixels, out, capacity) : v->nv.encode(pixels, out, capacity);
}
extern "C" void ax_close(void *ptr) { delete static_cast<WindowsVideo *>(ptr); }

extern "C" int ax_presented(void *ptr) {
    auto v = static_cast<WindowsVideo *>(ptr);
    return v->backend ? -1 : v->nv.presented;
}

extern "C" int ax_using_wgc(void *ptr) {
    return static_cast<WindowsVideo *>(ptr)->nv.wgcReady;
}

extern "C" int ax_capture_error(void *ptr) {
    return static_cast<WindowsVideo *>(ptr)->nv.captureError;
}
