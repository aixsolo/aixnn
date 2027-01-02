// Run with c++ -std=c++17 tauri/test-capture-cadence.cpp -o /tmp/aixnn-cadence && /tmp/aixnn-cadence
#include "src-tauri/src/native_video/capture_cadence.h"
#include <cassert>
#include <initializer_list>

int main() {
    for (unsigned fps : {30u, 60u, 144u}) {
        CaptureCadence cadence;
        for (unsigned i = 0; i < fps; ++i)
            assert(cadence.shouldEncode(fps, false));
        // Refine the last image before throttling duplicates.
        for (unsigned i = 0; i < fps / 5; ++i)
            assert(cadence.shouldEncode(fps, true));

        unsigned frames = 0, skipped = 0;
        for (unsigned i = 0; i < fps * 60; ++i) {
            if (cadence.shouldEncode(fps, true)) {
                ++frames;
                skipped = 0;
            } else {
                ++skipped;
                assert(skipped <= 8);
            }
            if ((i + 1) % fps == 0) {
                assert(frames >= 15 && frames <= 16);
                frames = 0;
            }
        }
        // Resume at every possible point in the idle cycle.
        for (unsigned gap = 0; gap < fps / 15; ++gap) {
            CaptureCadence wake = cadence;
            for (unsigned i = 0; i < gap; ++i)
                wake.shouldEncode(fps, true);
            assert(wake.shouldEncode(fps, false));
            assert(wake.shouldEncode(fps, true));
        }
    }
}
