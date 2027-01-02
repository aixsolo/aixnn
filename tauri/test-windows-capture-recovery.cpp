// Windows integration test. Build on its own with the native NVENC include
// path and libraries. Run on an interactive desktop with an NVIDIA output.
// Discard every encoded frame. Only counts and error codes go to the log.
#include "nvenc.cpp"
#include <cstdio>
#include <thread>
#include <vector>

static bool hasIdr(const uint8_t *data, int n) {
    for (int i = 0; i + 3 < n; i++)
        if (!data[i] && !data[i + 1] && data[i + 2] == 1 && (data[i + 3] & 31) == 5)
            return true;
    return false;
}

static int verifyRestart(FILE *log) {
    using namespace std::chrono;
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    std::unique_ptr<WindowsVideo> video(
        static_cast<WindowsVideo *>(ax_open(w, h, 60, 18000000, 0, "0")));
    if (!video || !video->nv.monitor)
        return 2;
    Nvidia &nv = video->nv;
    nv.desktop.Reset();
    if (nv.retryCapture(E_PENDING) != -3)
        return 3;
    std::vector<uint8_t> blank(w * h * 4), out(blank.size());
    int uploads = 0, gpu = 0, frames = 0, idrs = 0;
    auto start = steady_clock::now();
    for (int tick = 0; tick < 240 && gpu < 10; tick++) {
        std::this_thread::sleep_until(start + microseconds(tick * 1000000 / 60));
        int n = ax_encode(video.get(), nullptr, out.data(), (int)out.size());
        if (n == -3) {
            if (gpu || ax_using_wgc(video.get()))
                return 4;
            n = ax_encode(video.get(), blank.data(), out.data(), (int)out.size());
            uploads++;
        } else if (n == 0 && gpu) {
            continue;
        } else if (n > 0 && ax_using_wgc(video.get())) {
            gpu++;
        } else {
            fprintf(log, "unexpected capture=%d hr=%08x\n", n, nv.captureError);
            return 5;
        }
        if (n <= 0 || nv.seq != unsigned(++frames))
            return 6;
        if (hasIdr(out.data(), n))
            idrs++;
        if (idrs != 1)
            return 7;
    }
    fprintf(log, "%dx%d uploads=%d wgc=%d idrs=%d hr=%08x\n",
            w, h, uploads, gpu, idrs, ax_capture_error(video.get()));
    if (!uploads || gpu < 10 || ax_capture_error(video.get()))
        return 8;
    // A *live* output disappearing must force fresh display enumeration.
    return nv.retryCapture(DXGI_ERROR_ACCESS_LOST) == -2 ? 0 : 9;
}

int main() {
    SetProcessDPIAware();
    FILE *log = fopen("capture-recovery.log", "w");
    if (!log)
        return 1;
    int result = 0;
    for (int cycle = 0; cycle < 3 && !result; cycle++) {
        result = verifyRestart(log);
        fflush(log);
    }
    fprintf(log, "result=%d\n", result);
    fclose(log);
    return result;
}
