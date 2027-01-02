#include "video.h"
#include "nv12.h"
#include <media/NdkMediaCodec.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    AMediaCodec *codec;
    int w, h, fps, planar;
    int64_t index;
    uint8_t config[8192];
    int config_len;
    uint8_t *tmp;
} AndroidVideo;

void ax_close(void *ptr) {
    AndroidVideo *v = ptr;
    if (v->codec) {
        AMediaCodec_stop(v->codec);
        AMediaCodec_delete(v->codec);
    }
    free(v->tmp);
    free(v);
}

void *ax_open(int w, int h, int fps, int bitrate, int backend, const char *name) {
    if (!name || !*name)
        return NULL;
    AndroidVideo *v = calloc(1, sizeof(*v));
    if (!v)
        return NULL;
    v->w = w;
    v->h = h;
    v->fps = fps;
    v->planar = backend == 19;
    v->codec = AMediaCodec_createCodecByName(name);
    if (!v->codec) {
        ax_close(v);
        return NULL;
    }
    if (v->planar && !(v->tmp = malloc(w * h * 3 / 2))) {
        ax_close(v);
        return NULL;
    }
    AMediaFormat *fmt = AMediaFormat_new();
    if (!fmt) {
        ax_close(v);
        return NULL;
    }
    AMediaFormat_setString(fmt, "mime", "video/avc");
    AMediaFormat_setInt32(fmt, "width", w);
    AMediaFormat_setInt32(fmt, "height", h);
    AMediaFormat_setInt32(fmt, "frame-rate", fps);
    AMediaFormat_setInt32(fmt, "bitrate", bitrate);
    AMediaFormat_setInt32(fmt, "color-format", backend);
    AMediaFormat_setInt32(fmt, "i-frame-interval", 1);
    AMediaFormat_setInt32(fmt, "max-bframes", 0);
    media_status_t status =
        AMediaCodec_configure(v->codec, fmt, NULL, NULL, AMEDIACODEC_CONFIGURE_FLAG_ENCODE);
    AMediaFormat_delete(fmt);
    if (status != AMEDIA_OK || AMediaCodec_start(v->codec) != AMEDIA_OK) {
        ax_close(v);
        return NULL;
    }
    return v;
}

int ax_encode(void *ptr, const uint8_t *pixels, uint8_t *out, int capacity) {
    AndroidVideo *v = ptr;
    int size = v->w * v->h;
    ssize_t i = AMediaCodec_dequeueInputBuffer(v->codec, 5000);
    if (i >= 0) {
        size_t len = 0;
        uint8_t *dst = AMediaCodec_getInputBuffer(v->codec, i, &len);
        if (!dst || len < (size_t)size * 3 / 2)
            return -1;
        to_nv12(pixels, v->planar ? v->tmp : dst, v->w, v->h);
        if (v->planar) {
            memcpy(dst, v->tmp, size);
            for (int k = 0; k < size / 4; k++) {
                dst[size + k] = v->tmp[size + 2 * k];
                dst[size + size / 4 + k] = v->tmp[size + 2 * k + 1];
            }
        }
        if (AMediaCodec_queueInputBuffer(v->codec, i, 0, size * 3 / 2, v->index++ * 1000000 / v->fps,
                                         0) != AMEDIA_OK)
            return -1;
    }
    for (int tries = 0; tries < 5; tries++) {
        AMediaCodecBufferInfo info = {0};
        ssize_t index = AMediaCodec_dequeueOutputBuffer(v->codec, &info, 2000);
        if (index == AMEDIACODEC_INFO_TRY_AGAIN_LATER)
            return 0;
        if (index == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED ||
            index == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED)
            continue;
        if (index < 0)
            return -1;
        size_t len = 0;
        uint8_t *p = AMediaCodec_getOutputBuffer(v->codec, index, &len);
        int result = -1;
        if (p && info.size > 0 && info.offset >= 0 && (size_t)info.offset + info.size <= len) {
            p += info.offset;
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG) {
                if ((size_t)info.size <= sizeof(v->config)) {
                    memcpy(v->config, p, info.size);
                    v->config_len = info.size;
                    result = 0;
                }
            } else {
                int extra = (info.flags & 1) ? v->config_len : 0;
                if (info.size <= capacity - extra) {
                    memcpy(out, v->config, extra);
                    memcpy(out + extra, p, info.size);
                    result = info.size + extra;
                }
            }
        }
        AMediaCodec_releaseOutputBuffer(v->codec, index, false);
        if (result)
            return result;
    }
    return 0;
}
