// GStreamer is optional. Resolve the public C API at runtime so a minimal
// Linux installation can still start and use the JPEG compatibility path.
#include "video.h"
#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    void *lib, *pipeline, *src, *sink;
    size_t size;
    int (*gst_init_check)(int *, char ***, void **);
    void *(*gst_parse_launch)(const char *, void **);
    void *(*gst_bin_get_by_name)(void *, const char *);
    int (*gst_element_set_state)(void *, int);
    void (*gst_object_unref)(void *);
    void *(*gst_buffer_new_allocate)(void *, size_t, void *);
    size_t (*gst_buffer_fill)(void *, size_t, const void *, size_t);
    int (*gst_app_src_push_buffer)(void *, void *);
    uint64_t (*gst_app_src_get_current_level_bytes)(void *);
    void *(*gst_app_sink_try_pull_sample)(void *, uint64_t);
    void *(*gst_sample_get_buffer)(void *);
    size_t (*gst_buffer_get_size)(void *);
    size_t (*gst_buffer_extract)(void *, size_t, void *, size_t);
    void (*gst_mini_object_unref)(void *);
    void (*g_error_free)(void *);
} GstVideo;

void ax_close(void *ptr) {
    GstVideo *v = ptr;
    if (v->pipeline)
        v->gst_element_set_state(v->pipeline, 1); // GST_STATE_NULL
    if (v->src)
        v->gst_object_unref(v->src);
    if (v->sink)
        v->gst_object_unref(v->sink);
    if (v->pipeline)
        v->gst_object_unref(v->pipeline);
    if (v->lib)
        dlclose(v->lib);
    free(v);
}
#define LOAD(fn)                                                                                        \
    if (!(v->fn = dlsym(v->lib, #fn)))                                                                  \
    goto fail
static GstVideo *load_runtime(int *status) {
    *status = -2;
    GstVideo *v = calloc(1, sizeof(*v));
    if (!v)
        return NULL;
    v->lib = dlopen("libgstapp-1.0.so.0", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!v->lib) {
        *status = -1;
        goto fail;
    }
    LOAD(gst_init_check);
    LOAD(gst_parse_launch);
    LOAD(gst_bin_get_by_name);
    LOAD(gst_element_set_state);
    LOAD(gst_object_unref);
    LOAD(gst_buffer_new_allocate);
    LOAD(gst_buffer_fill);
    LOAD(gst_app_src_push_buffer);
    LOAD(gst_app_sink_try_pull_sample);
    LOAD(gst_sample_get_buffer);
    LOAD(gst_buffer_get_size);
    LOAD(gst_buffer_extract);
    LOAD(gst_mini_object_unref);
    LOAD(gst_app_src_get_current_level_bytes);
    LOAD(g_error_free);
    if (!v->gst_init_check(NULL, NULL, NULL))
        goto fail;
    return v;
fail:
    ax_close(v);
    return NULL;
}

// Registry presence alone does not guarantee that a driver can create an
// encoder. Check loadable factories without opening a display or GPU session.
// Bits 0..3: required elements. Bits 4..8: alternative encoder factories.
int ax_gst_probe(int refresh) {
    int status;
    GstVideo *v = load_runtime(&status);
    if (!v)
        return status;
    void *(*find)(const char *) = dlsym(v->lib, "gst_element_factory_find");
    void *(*load)(void *) = dlsym(v->lib, "gst_plugin_feature_load");
    int (*update)(void) = dlsym(v->lib, "gst_update_registry");
    if (find && load) {
        if (refresh && update)
            update();
        const char *names[] = {"appsrc",    "appsink",      "videoconvert", "h264parse",  "nvh264enc",
                               "vah264enc", "vaapih264enc", "qsvh264enc",   "v4l2h264enc"};
        status = 0;
        for (unsigned i = 0; i < sizeof(names) / sizeof(*names); ++i) {
            void *factory = find(names[i]);
            if (!factory)
                continue;
            void *loaded = load(factory);
            if (loaded) {
                status |= 1 << i;
                v->gst_object_unref(loaded);
            }
            v->gst_object_unref(factory);
        }
    }
    ax_close(v);
    return status;
}

void *ax_open(int w, int h, int fps, int bitrate, int backend, const char *device) {
    static const char *encoders[] = {"nvh264enc zerolatency=true bframes=0 gop-size=%d bitrate=%d",
                                     "vah264enc b-frames=0 key-int-max=%d bitrate=%d",
                                     "vaapih264enc max-bframes=0 keyframe-period=%d bitrate=%d",
                                     "qsvh264enc b-frames=0 gop-size=%d bitrate=%d", "v4l2h264enc"};
    if ((unsigned)backend >= sizeof(encoders) / sizeof(*encoders))
        return NULL;
    int status;
    GstVideo *v = load_runtime(&status);
    if (!v)
        return NULL;
    char enc[192], pipeline[1024];
    v->size = (size_t)w * h * 4;
    snprintf(enc, sizeof(enc), encoders[backend], fps, bitrate / 1000);
    snprintf(pipeline, sizeof(pipeline),
             "appsrc name=source is-live=true format=time do-timestamp=true "
             "caps=video/x-raw,format=BGRA,width=%d,height=%d,framerate=%d/1 ! "
             "videoconvert ! video/x-raw,format=NV12 ! %s ! h264parse config-interval=-1 ! "
             "video/x-h264,stream-format=byte-stream,alignment=au ! "
             "appsink name=output sync=false max-buffers=3",
             w, h, fps, enc);
    void *err = NULL;
    v->pipeline = v->gst_parse_launch(pipeline, &err);
    if (err) {
        v->g_error_free(err);
        goto fail;
    }
    if (!v->pipeline)
        goto fail;
    v->src = v->gst_bin_get_by_name(v->pipeline, "source");
    v->sink = v->gst_bin_get_by_name(v->pipeline, "output");
    if (!v->src || !v->sink || !v->gst_element_set_state(v->pipeline, 4))
        goto fail;
    return v;
fail:
    ax_close(v);
    return NULL;
}

int ax_encode(void *ptr, const uint8_t *pixels, uint8_t *out, int capacity) {
    GstVideo *v = ptr;
    if (v->gst_app_src_get_current_level_bytes(v->src) < v->size * 2) {
        void *buf = v->gst_buffer_new_allocate(NULL, v->size, NULL);
        if (!buf)
            return -1;
        if (v->gst_buffer_fill(buf, 0, pixels, v->size) != v->size) {
            v->gst_mini_object_unref(buf);
            return -1;
        }
        if (v->gst_app_src_push_buffer(v->src, buf) != 0)
            return -1;
    }
    void *sample = v->gst_app_sink_try_pull_sample(v->sink, 2000000);
    if (!sample)
        return 0;
    void *buffer = v->gst_sample_get_buffer(sample);
    size_t len = buffer ? v->gst_buffer_get_size(buffer) : 0;
    int result = -1;
    if (len && len <= (size_t)capacity && v->gst_buffer_extract(buffer, 0, out, len) == len)
        result = (int)len;
    v->gst_mini_object_unref(sample);
    return result;
}
