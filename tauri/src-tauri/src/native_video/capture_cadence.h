#pragma once

// Only a capture timeout proves the previous texture can be reused. Keep
// normal pacing for 200 ms after motion so the encoder can refine details.
// Then maintain at least 15 fps for the viewer watchdog. At 144 Hz this
// skips at most eight polls, below the native encoder's 16-poll limit.
struct CaptureCadence {
    unsigned quiet = 0;
    unsigned skipped = 0;

    bool shouldEncode(unsigned fps, bool unchanged) {
        if (!unchanged) {
            quiet = skipped = 0;
            return true;
        }
        if (quiet < fps / 5) {
            ++quiet;
            return true;
        }
        if (++skipped < fps / 15)
            return false;
        skipped = 0;
        return true;
    }
};
