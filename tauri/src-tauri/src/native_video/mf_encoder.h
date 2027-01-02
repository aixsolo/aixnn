#pragma once
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <strmif.h>
#include <codecapi.h>
#include <mferror.h>
#include "nv12.h"

// Hardware only. Async transforms require a NeedInput credit per submitted sample.
struct HardwareMft {
    ComPtr<IMFTransform> transform;
    ComPtr<IMFMediaEventGenerator> events;
    ComPtr<IMFActivate> activation;
    int w, h, fps;
    LONGLONG frame = 0;
    bool com = false, started = false;
    unsigned credits = 0;
    void clear() {
        if (transform) {
            transform->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            transform->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        }
        events.Reset();
        transform.Reset();
        if (activation)
            activation->ShutdownObject();
        activation.Reset();
    }
    ~HardwareMft() {
        clear();
        if (started)
            MFShutdown();
        if (com)
            CoUninitialize();
    }
    bool init(int width, int height, int rate, int bitrate) {
        w = width;
        h = height;
        fps = rate;
        com = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
        started = SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_LITE));
        if (!started)
            return false;
        MFT_REGISTER_TYPE_INFO in = {MFMediaType_Video, MFVideoFormat_NV12};
        MFT_REGISTER_TYPE_INFO out = {MFMediaType_Video, MFVideoFormat_H264};
        IMFActivate **list = nullptr;
        UINT32 count = 0;
        if (FAILED(MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER,
                             MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER, &in, &out, &list,
                             &count)))
            return false;
        for (UINT32 i = 0; i < count; i++) {
            if (!transform) {
                activation = list[i];
                if (!configure(bitrate))
                    clear();
            }
            list[i]->Release();
        }
        CoTaskMemFree(list);
        return !!transform;
    }
    bool configure(int bitrate) {
        ComPtr<IMFAttributes> attrs;
        if (FAILED(activation->ActivateObject(IID_PPV_ARGS(&transform))) ||
            FAILED(transform.As(&events)) || FAILED(transform->GetAttributes(&attrs)) ||
            FAILED(attrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE)))
            return false;
        attrs->SetUINT32(MF_LOW_LATENCY, TRUE);
        ComPtr<ICodecAPI> controls;
        if (SUCCEEDED(transform.As(&controls))) {
            VARIANT val = {};
            val.vt = VT_BOOL;
            val.boolVal = VARIANT_TRUE;
            controls->SetValue(&CODECAPI_AVLowLatencyMode, &val);
            val.vt = VT_UI4;
            val.ulVal = 0;
            controls->SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &val);
            val.ulVal = fps;
            controls->SetValue(&CODECAPI_AVEncMPVGOPSize, &val);
        }
        for (int input = 0; input < 2; input++) {
            ComPtr<IMFMediaType> mt;
            if (FAILED(MFCreateMediaType(&mt)))
                return false;
            mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            mt->SetGUID(MF_MT_SUBTYPE, input ? MFVideoFormat_NV12 : MFVideoFormat_H264);
            MFSetAttributeSize(mt.Get(), MF_MT_FRAME_SIZE, w, h);
            MFSetAttributeRatio(mt.Get(), MF_MT_FRAME_RATE, fps, 1);
            MFSetAttributeRatio(mt.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            mt->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            if (!input) {
                mt->SetUINT32(MF_MT_AVG_BITRATE, bitrate);
                mt->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_High);
                if (FAILED(transform->SetOutputType(0, mt.Get(), 0)))
                    return false;
            } else if (FAILED(transform->SetInputType(0, mt.Get(), 0)))
                return false;
        }
        return SUCCEEDED(transform->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)) &&
               SUCCEEDED(transform->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0));
    }
    int output(uint8_t *out, int capacity) {
        MFT_OUTPUT_STREAM_INFO info = {};
        if (FAILED(transform->GetOutputStreamInfo(0, &info)))
            return -1;
        ComPtr<IMFSample> sample;
        MFT_OUTPUT_DATA_BUFFER buf = {};
        if (!(info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES)) {
            ComPtr<IMFMediaBuffer> b;
            if (info.cbSize > (DWORD)capacity || FAILED(MFCreateSample(&sample)) ||
                FAILED(MFCreateMemoryBuffer(info.cbSize ? info.cbSize : capacity, &b)) ||
                FAILED(sample->AddBuffer(b.Get())))
                return -1;
            buf.pSample = sample.Get();
        }
        DWORD status = 0;
        HRESULT hr = transform->ProcessOutput(0, 1, &buf, &status);
        if (buf.pEvents)
            buf.pEvents->Release();
        if (!sample)
            sample.Attach(buf.pSample);
        if (FAILED(hr) || !sample)
            return -1;
        ComPtr<IMFMediaBuffer> data;
        BYTE *src = nullptr;
        DWORD len = 0;
        if (FAILED(sample->ConvertToContiguousBuffer(&data)) || FAILED(data->Lock(&src, nullptr, &len)))
            return -1;
        int size = len <= (DWORD)capacity ? (int)len : -1;
        if (size > 0)
            memcpy(out, src, size);
        data->Unlock();
        return size;
    }
    int encode(const uint8_t *pixels, uint8_t *out, int capacity) {
        if (!pixels)
            return -2;
        bool submitted = false;
        auto deadline = GetTickCount64() + 500;
        while (GetTickCount64() < deadline) {
            if (credits && !submitted) {
                ComPtr<IMFSample> sample;
                ComPtr<IMFMediaBuffer> buf;
                BYTE *dest = nullptr;
                int len = w * h * 3 / 2;
                if (FAILED(MFCreateSample(&sample)) || FAILED(MFCreateMemoryBuffer(len, &buf)) ||
                    FAILED(buf->Lock(&dest, nullptr, nullptr)))
                    return -1;
                to_nv12(pixels, dest, w, h);
                buf->Unlock();
                buf->SetCurrentLength(len);
                sample->AddBuffer(buf.Get());
                sample->SetSampleTime(frame++ * 10000000 / fps);
                sample->SetSampleDuration(10000000 / fps);
                if (FAILED(transform->ProcessInput(0, sample.Get(), 0)))
                    return -1;
                --credits;
                submitted = true;
            }
            ComPtr<IMFMediaEvent> event;
            HRESULT hr = events->GetEvent(MF_EVENT_FLAG_NO_WAIT, &event);
            if (hr == MF_E_NO_EVENTS_AVAILABLE) {
                if (submitted && credits)
                    return 0;
                Sleep(1);
                continue;
            }
            MediaEventType type;
            HRESULT result;
            if (FAILED(hr) || FAILED(event->GetStatus(&result)) || FAILED(result) ||
                FAILED(event->GetType(&type)))
                return -1;
            if (type == METransformNeedInput)
                credits++;
            if (type == METransformHaveOutput)
                return output(out, capacity);
            if (type == MEError)
                return -1;
        }
        return -1;
    }
};
