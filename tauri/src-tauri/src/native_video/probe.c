// Standalone smoke test. Generates synthetic pixels only, never opens a display.
#include "video.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static uint8_t pixels[1920 * 1080 * 4], bits[4194304];
int main(int argc, char **argv) {
    int backend = argc > 1 ? atoi(argv[1]) : 0;
    void *enc = ax_open(1920, 1080, 144, 36000000, backend, argc > 3 ? argv[3] : NULL);
    if (!enc) {
        fprintf(stderr, "backend %d unavailable\n", backend);
        return 2;
    }
    FILE *f = argc > 2 ? fopen(argv[2], "wb") : NULL;
    int frames = 0, bytes = 0;
    clock_t start = clock();
    for (int i = 0; i < 288; i++) {
        for (int y = 0; y < 1080; y++) {
            int pos = (y * 1920 + (i * 7) % 1920) * 4;
            pixels[pos] = 255;
            pixels[pos + 1] = i;
            pixels[pos + 2] = y;
        }
        int n = ax_encode(enc, pixels, bits, sizeof(bits));
        if (n < 0) {
            fprintf(stderr, "encode failed %d at %d\n", n, i);
            break;
        }
        if (!n)
            continue;
        if (f)
            fwrite(bits, 1, n, f);
        frames++;
        bytes += n;
    }
    printf("backend=%d frames=%d bytes=%d clock_ms=%.1f\n", backend, frames, bytes,
           (clock() - start) * 1000.0 / CLOCKS_PER_SEC);
    if (f)
        fclose(f);
    ax_close(enc);
    return frames >= 280 ? 0 : 1;
}
