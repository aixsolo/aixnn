#pragma once
// BT.601 limited range, 2x2 chroma averaging. Output is contiguous NV12.
static inline void to_nv12(const uint8_t *bgra, uint8_t *y, int w, int h) {
    uint8_t *uv = y + w * h;
    for (int j = 0; j < h; j += 2)
        for (int i = 0; i < w; i += 2) {
            int r = 0, g = 0, b = 0;
            for (int row = 0; row < 2; row++)
                for (int col = 0; col < 2; col++) {
                    int n = (j + row) * w + i + col;
                    const uint8_t *p = bgra + n * 4;
                    y[n] = 16 + ((66 * p[2] + 129 * p[1] + 25 * p[0] + 128) >> 8);
                    b += p[0];
                    g += p[1];
                    r += p[2];
                }
            *uv++ = 128 + ((-38 * r - 74 * g + 112 * b + 512) >> 10);
            *uv++ = 128 + ((112 * r - 94 * g - 18 * b + 512) >> 10);
        }
}
