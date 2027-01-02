#pragma once
#include <atomic>
#include <memory>
#include <wrl/implements.h>
#include <roapi.h>
#include <wrl/wrappers/corewrappers.h>
#include <windows.graphics.capture.h>
#include <Windows.Graphics.Capture.Interop.h>
#include <windows.graphics.directx.direct3d11.interop.h>

namespace axwgc {
namespace cap = ABI::Windows::Graphics::Capture;
namespace dx = ABI::Windows::Graphics::DirectX;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Wrappers::HStringReference;
template <class T> void close(T &p) {
    ComPtr<ABI::Windows::Foundation::IClosable> closer;
    if (p && SUCCEEDED(p.As(&closer)))
        closer->Close();
    p.Reset();
}
struct Capture {
    // Callbacks can finish after unregistering. Keep only the wakeup state alive,
    // never the capture session, texture, or encoder thread.
    struct Signal {
        HANDLE event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        std::atomic<bool> closed{false};
        ~Signal() {
            if (event)
                CloseHandle(event);
        }
    };
    // Free-threaded capture requires agile event handlers.
    template <class Sender, class Interface, bool Closed>
    struct Handler final
        : Microsoft::WRL::RuntimeClass<Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>,
                                       ABI::Windows::Foundation::ITypedEventHandler<Sender *, IInspectable *>,
                                       Microsoft::WRL::FtmBase> {
        std::shared_ptr<Signal> wake;
        explicit Handler(std::shared_ptr<Signal> state) : wake(state) {}
        HRESULT STDMETHODCALLTYPE Invoke(Interface *, IInspectable *) override {
            if (Closed)
                wake->closed.store(true);
            SetEvent(wake->event);
            return S_OK;
        }
    };
    std::shared_ptr<Signal> signal;
    ComPtr<cap::IGraphicsCaptureItem> item;
    EventRegistrationToken arrivedToken = {}, closedToken = {};
    bool subscribed = false, watching = false;
    bool initialized = false;
    ComPtr<cap::IDirect3D11CaptureFramePool> pool;
    ComPtr<cap::IGraphicsCaptureSession> session;
    ~Capture() {
        if (subscribed)
            pool->remove_FrameArrived(arrivedToken);
        if (watching)
            item->remove_Closed(closedToken);
        close(session);
        close(pool);
        item.Reset();
        if (initialized)
            RoUninitialize();
    }
    HRESULT start(ID3D11Device *dev, HMONITOR monitor, int w, int h) {
        if (!monitor)
            return E_INVALIDARG;
        HRESULT hr = RoInitialize(RO_INIT_MULTITHREADED);
        if (FAILED(hr))
            return hr;
        initialized = true;
        ComPtr<IGraphicsCaptureItemInterop> interop;

        ComPtr<cap::IDirect3D11CaptureFramePoolStatics2> factory;
        ComPtr<IDXGIDevice> device;
        ComPtr<IInspectable> unknown;
        ComPtr<dx::Direct3D11::IDirect3DDevice> graphics;
        ABI::Windows::Graphics::SizeInt32 size = {};
        if (FAILED(hr = RoGetActivationFactory(
                       HStringReference(L"Windows.Graphics.Capture.GraphicsCaptureItem").Get(),
                       IID_PPV_ARGS(&interop))) ||
            FAILED(hr = interop->CreateForMonitor(monitor, IID_PPV_ARGS(&item))) ||
            FAILED(hr = item->get_Size(&size)))
            return hr;
        if (size.Width != w || size.Height != h)
            return E_INVALIDARG;
        if (FAILED(hr = dev->QueryInterface(IID_PPV_ARGS(&device))) ||
            FAILED(hr = CreateDirect3D11DeviceFromDXGIDevice(device.Get(), &unknown)) ||
            FAILED(hr = unknown.As(&graphics)) ||
            FAILED(hr = RoGetActivationFactory(
                       HStringReference(L"Windows.Graphics.Capture.Direct3D11CaptureFramePool").Get(),
                       IID_PPV_ARGS(&factory))) ||
            FAILED(hr = factory->CreateFreeThreaded(
                       graphics.Get(), dx::DirectXPixelFormat_B8G8R8A8UIntNormalized, 2, size, &pool)) ||
            FAILED(hr = pool->CreateCaptureSession(item.Get(), &session)))
            return hr;
        ComPtr<cap::IGraphicsCaptureSession2> options;
        if (SUCCEEDED(session.As(&options)))
            options->put_IsCursorCaptureEnabled(false);
        signal = std::make_shared<Signal>();
        if (!signal->event)
            return E_FAIL;
        auto arrived = Microsoft::WRL::Make<
            Handler<cap::Direct3D11CaptureFramePool, cap::IDirect3D11CaptureFramePool, false>>(signal);
        auto closed =
            Microsoft::WRL::Make<Handler<cap::GraphicsCaptureItem, cap::IGraphicsCaptureItem, true>>(signal);
        watching = closed && SUCCEEDED(item->add_Closed(closed.Get(), &closedToken));
        subscribed = arrived && SUCCEEDED(pool->add_FrameArrived(arrived.Get(), &arrivedToken));
        return session->StartCapture();
    }
    HRESULT read(ID3D11DeviceContext *ctx, ID3D11Texture2D *target, int w, int h) {
        if (signal->closed.load())
            return RO_E_CLOSED;
        ComPtr<cap::IDirect3D11CaptureFrame> frame;
        for (int i = 0; i < 2; ++i) {
            ComPtr<cap::IDirect3D11CaptureFrame> next;
            auto hr = pool->TryGetNextFrame(&next);
            if (FAILED(hr))
                return hr;
            if (!next)
                break;
            frame = next;
        }
        if (!frame)
            return S_FALSE;
        ABI::Windows::Graphics::SizeInt32 size = {};
        ComPtr<dx::Direct3D11::IDirect3DSurface> surface;
        ComPtr<Windows::Graphics::DirectX::Direct3D11::IDirect3DDxgiInterfaceAccess> access;
        ComPtr<ID3D11Texture2D> src;
        if (FAILED(frame->get_ContentSize(&size)) || size.Width != w || size.Height != h ||
            FAILED(frame->get_Surface(&surface)) || FAILED(surface.As(&access)) ||
            FAILED(access->GetInterface(IID_PPV_ARGS(&src))))
            return E_FAIL;
        D3D11_TEXTURE2D_DESC desc = {};
        src->GetDesc(&desc);
        if (desc.Width != (UINT)w || desc.Height != (UINT)h || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM)
            return E_FAIL;
        ctx->CopyResource(target, src.Get());
        return S_OK;
    }
};
} // namespace axwgc
