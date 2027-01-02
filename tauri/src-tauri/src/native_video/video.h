#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// One thread owns a session. Packed BGRA input, one Annex B access unit
// per positive result. Zero means delayed output, negative requests fallback.
void *ax_open(int width, int height, int fps, int bitrate, int backend, const char *device);
int ax_encode(void *session, const uint8_t *pixels, uint8_t *out, int capacity);
void ax_close(void *session);
#ifdef __cplusplus
}
#endif
