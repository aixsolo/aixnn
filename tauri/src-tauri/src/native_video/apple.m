#import <Foundation/Foundation.h>
#include "video.h"
#import <VideoToolbox/VideoToolbox.h>
#import <TargetConditionals.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>

typedef struct {
    VTCompressionSessionRef session;
    pthread_mutex_t lock;
    CMSampleBufferRef samples[6];
    int count, head, pending;
    bool failed;
    int64_t frame;
    int fps;
    int height;
    int width;
    uint8_t *dest;
    int used, capacity;
} AppleEncoder;

static bool append(AppleEncoder *enc, const uint8_t *data, size_t len) {
    if (enc->used < 0 || len > (size_t)enc->capacity || len + 4 > (size_t)(enc->capacity - enc->used))
        return false;
    memcpy(enc->dest + enc->used, "\0\0\0\1", 4);
    memcpy(enc->dest + enc->used + 4, data, len);
    enc->used += (int)len + 4;
    return true;
}

static void compressed(void *ref, void *opaque, OSStatus status, VTEncodeInfoFlags flags,
                       CMSampleBufferRef sample) {
    AppleEncoder *enc = ref;
    (void)opaque;
    pthread_mutex_lock(&enc->lock);
    if (status || !sample || flags & kVTEncodeInfo_FrameDropped || enc->count == 6)
        enc->failed = true;
    else {
        enc->samples[(enc->head + enc->count) % 6] = (CMSampleBufferRef)CFRetain(sample);
        enc->count++;
    }
    pthread_mutex_unlock(&enc->lock);
}

static void unpack(AppleEncoder *enc, CMSampleBufferRef sample) {
    CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sample);
    int prefix = 0;
    size_t count = 0;
    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, NULL, NULL, &count, &prefix) ||
        prefix < 1 || prefix > 4)
        goto bad;
    CFArrayRef attrs = CMSampleBufferGetSampleAttachmentsArray(sample, false);
    if (!attrs || !CFArrayGetCount(attrs) ||
        !CFDictionaryContainsKey(CFArrayGetValueAtIndex(attrs, 0), kCMSampleAttachmentKey_NotSync)) {
        for (size_t i = 0; i < count; i++) {
            const uint8_t *set = NULL;
            size_t len = 0;
            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &set, &len, NULL, NULL) ||
                !append(enc, set, len))
                goto bad;
        }
    }
    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    size_t total = CMBlockBufferGetDataLength(block), pos = 0;
    while (pos < total) {
        uint8_t size[4] = {0};
        if (total - pos < (size_t)prefix || CMBlockBufferCopyDataBytes(block, pos, prefix, size))
            goto bad;
        pos += prefix;
        uint32_t n = 0;
        for (int j = 0; j < prefix; j++)
            n = (n << 8) | size[j];
        if (!n || n > total - pos || (size_t)n + 4 > (size_t)(enc->capacity - enc->used))
            goto bad;
        memcpy(enc->dest + enc->used, "\0\0\0\1", 4);
        if (CMBlockBufferCopyDataBytes(block, pos, n, enc->dest + enc->used + 4))
            goto bad;
        enc->used += n + 4;
        pos += n;
    }
    return;
bad:
    enc->used = -1;
}

void ax_close(void *ptr) {
    AppleEncoder *enc = ptr;
    if (enc->session) {
        VTCompressionSessionInvalidate(enc->session);
        CFRelease(enc->session);
    }
    for (int i = 0; i < enc->count; i++)
        CFRelease(enc->samples[(enc->head + i) % 6]);
    pthread_mutex_destroy(&enc->lock);
    free(enc);
}
void *ax_open(int w, int h, int fps, int bitrate, int backend, const char *device) {
    @autoreleasepool {
        AppleEncoder *e = calloc(1, sizeof(*e));
        if (!e)
            return NULL;
        (void)device;
        (void)backend;
        pthread_mutex_init(&e->lock, NULL);
        e->fps = fps;
        e->width = w;
        e->height = h;
        NSDictionary *params = @{
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_32BGRA),
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{}
        };
        NSMutableDictionary *spec = [NSMutableDictionary dictionary];
        if (@available(iOS 17.4, macOS 10.9, *))
            spec[(__bridge NSString *)
                     kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder] = @YES;
        if (VTCompressionSessionCreate(NULL, w, h, kCMVideoCodecType_H264,
                                       (__bridge CFDictionaryRef)spec, (__bridge CFDictionaryRef)params,
                                       NULL, compressed, e, &e->session)) {
            ax_close(e);
            return NULL;
        }
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
        if (@available(macOS 11.0, iOS 14.0, *))
            VTSessionSetProperty(e->session,
                                 kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                                 kCFBooleanTrue);
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_MaxFrameDelayCount,
                             (__bridge CFNumberRef) @(2));
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_ProfileLevel,
                             kVTProfileLevel_H264_High_AutoLevel);
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_MaxKeyFrameInterval,
                             (__bridge CFNumberRef) @(fps));
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_ExpectedFrameRate,
                             (__bridge CFNumberRef) @(fps));
        VTSessionSetProperty(e->session, kVTCompressionPropertyKey_AverageBitRate,
                             (__bridge CFNumberRef) @(bitrate));
        if (VTSessionSetProperty(e->session, kVTCompressionPropertyKey_AllowFrameReordering,
                                 kCFBooleanFalse) ||
            VTCompressionSessionPrepareToEncodeFrames(e->session)) {
            ax_close(e);
            return NULL;
        }
        return e;
    }
}
int ax_encode(void *ptr, const uint8_t *pixels, uint8_t *out, int capacity) {
    @autoreleasepool {
        AppleEncoder *e = ptr;
        CVPixelBufferPoolRef pool = VTCompressionSessionGetPixelBufferPool(e->session);
        CVPixelBufferRef image = NULL;
        if (!pool || CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &image))
            return -1;
        if (CVPixelBufferLockBaseAddress(image, 0)) {
            CVPixelBufferRelease(image);
            return -1;
        }
        uint8_t *base = CVPixelBufferGetBaseAddress(image);
        size_t stride = CVPixelBufferGetBytesPerRow(image);
        for (int i = 0; i < e->height; i++)
            memcpy(base + i * stride, pixels + i * e->width * 4, e->width * 4);
        CVPixelBufferUnlockBaseAddress(image, 0);

        OSStatus status = VTCompressionSessionEncodeFrame(
            e->session, image, CMTimeMake(e->frame++, e->fps), CMTimeMake(1, e->fps), NULL, NULL, NULL);
        CVPixelBufferRelease(image);
        if (status)
            return -1;
        // Keep at most four submissions in flight. The callback retains only
        // CoreMedia objects and never touches a Rust-owned output buffer.
        e->pending++;
        pthread_mutex_lock(&e->lock);
        bool wait = e->pending >= 4 && !e->count;
        pthread_mutex_unlock(&e->lock);
        if (wait && VTCompressionSessionCompleteFrames(e->session, CMTimeMake(e->frame - 4, e->fps)))
            return -1;
        pthread_mutex_lock(&e->lock);
        bool failed = e->failed;
        CMSampleBufferRef sample = NULL;
        if (e->count) {
            sample = e->samples[e->head];
            e->head = (e->head + 1) % 6;
            e->count--;
            e->pending--;
        }
        pthread_mutex_unlock(&e->lock);
        if (!sample)
            return failed || e->pending > 4 ? -1 : 0;
        e->dest = out;
        e->capacity = capacity;
        e->used = 0;
        unpack(e, sample);
        CFRelease(sample);
        return failed ? -1 : e->used;
    }
}
