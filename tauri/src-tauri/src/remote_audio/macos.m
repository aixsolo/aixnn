#import <Foundation/Foundation.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <CoreMedia/CoreMedia.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CoreGraphics/CoreGraphics.h>
#include <math.h>
#include <stdint.h>

typedef void (*AixAudioSamples)(void *, const int16_t *, size_t);

API_AVAILABLE(macos(13.0))
@interface AixSystemAudio : NSObject <SCStreamOutput, SCStreamDelegate>
@property(nonatomic, strong) SCStream *stream;
@property(nonatomic, strong) dispatch_queue_t audioQueue;
@property(nonatomic) AixAudioSamples callback;
@property(nonatomic) void *context;
@property(nonatomic) BOOL stopped;
@property(nonatomic) int state;
- (void)begin;
- (void)stop;
@end

@implementation AixSystemAudio
- (instancetype)init {
    if ((self = [super init])) {
        _audioQueue = dispatch_queue_create("aixnn.system-audio", DISPATCH_QUEUE_SERIAL);
        _state = 0;
    }
    return self;
}
- (void)begin {
    // Preflight only: a remote request must not trigger an OS permission dialog.
    if (!CGPreflightScreenCaptureAccess()) { @synchronized(self) { self.state = -2; } return; }
    [SCShareableContent getShareableContentExcludingDesktopWindows:YES onScreenWindowsOnly:NO completionHandler:^(SCShareableContent *content, NSError *error) {
        @synchronized(self) {
            if (self.stopped) return;
            if (error || content.displays.count == 0) { self.state = -3; return; }
            SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:content.displays.firstObject excludingWindows:@[]];
            SCStreamConfiguration *config = [SCStreamConfiguration new];
            config.capturesAudio = YES;
            config.excludesCurrentProcessAudio = YES;
            config.sampleRate = 48000;
            config.channelCount = 2;
            // No screen output is attached; never acquire or retain video in Rust.
            config.width = 2;
            config.height = 2;
            config.minimumFrameInterval = CMTimeMake(1, 1);
            self.stream = [[SCStream alloc] initWithFilter:filter configuration:config delegate:self];
            NSError *attachError = nil;
            if (![self.stream addStreamOutput:self type:SCStreamOutputTypeAudio sampleHandlerQueue:self.audioQueue error:&attachError]) {
                self.state = -3; self.stream = nil; return;
            }
            SCStream *startingStream = self.stream;
            [startingStream startCaptureWithCompletionHandler:^(NSError *startError) {
                @synchronized(self) {
                    if (self.stopped) {
                        [startingStream stopCaptureWithCompletionHandler:^(NSError *ignored) {}];
                        return;
                    }
                    self.state = startError ? -3 : 1;
                }
            }];
        }
    }];
}
- (void)stop {
    SCStream *stream;
    @synchronized(self) {
        self.stopped = YES;
        self.state = 2;
        stream = self.stream;
        self.stream = nil;
    }
    if (stream) {
        NSError *ignored = nil;
        [stream removeStreamOutput:self type:SCStreamOutputTypeAudio error:&ignored];
        [stream stopCaptureWithCompletionHandler:^(NSError *error) {}];
    }
    // All callbacks already using the Rust context finish before we return.
    // Later callbacks see stopped and never touch the released Rust context.
    dispatch_sync(self.audioQueue, ^{});
}
- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error {
    @synchronized(self) { if (!self.stopped) self.state = -3; }
}
- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sample ofType:(SCStreamOutputType)type {
    @synchronized(self) { if (self.stopped) return; }
    if (type != SCStreamOutputTypeAudio || !CMSampleBufferIsValid(sample)) return;
    const AudioStreamBasicDescription *format = CMAudioFormatDescriptionGetStreamBasicDescription(CMSampleBufferGetFormatDescription(sample));
    if (!format || format->mFormatID != kAudioFormatLinearPCM || format->mSampleRate != 48000 || format->mChannelsPerFrame != 2 || !(format->mFormatFlags & kAudioFormatFlagIsFloat) || format->mBitsPerChannel != 32) {
        @synchronized(self) { if (!self.stopped) self.state = -4; }
        return;
    }
    CMItemCount frames = CMSampleBufferGetNumSamples(sample);
    if (frames <= 0 || frames > 4800) return;
    // Space for two noninterleaved channel buffers (SCK's usual format).
    struct { AudioBufferList list; AudioBuffer extra; } storage;
    CMBlockBufferRef retained = NULL;
    OSStatus result = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(sample, NULL, &storage.list, sizeof(storage), NULL, NULL, kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment, &retained);
    if (result != noErr) return;
    BOOL planar = (format->mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0;
    UInt32 required = planar ? 2 : 1;
    if (storage.list.mNumberBuffers < required) { if (retained) CFRelease(retained); return; }
    for (UInt32 channel = 0; channel < required; channel++) {
        if (!storage.list.mBuffers[channel].mData || storage.list.mBuffers[channel].mDataByteSize < (size_t)frames * sizeof(float) * (planar ? 1 : 2)) {
            if (retained) CFRelease(retained); return;
        }
    }
    int16_t output[9600];
    for (CMItemCount frame = 0; frame < frames; frame++) for (int channel = 0; channel < 2; channel++) {
        const float *data = storage.list.mBuffers[planar ? channel : 0].mData;
        float value = data[planar ? frame : frame * 2 + channel];
        value = isfinite(value) ? fmaxf(-1.0f, fminf(1.0f, value)) : 0;
        output[frame * 2 + channel] = (int16_t)lrintf(value * (value < 0 ? 32768.0f : 32767.0f));
    }
    self.callback(self.context, output, (size_t)frames * 2);
    if (retained) CFRelease(retained);
}
@end

void *aix_audio_create(AixAudioSamples callback, void *context) {
    if (@available(macOS 13.0, *)) {
        AixSystemAudio *capture = [AixSystemAudio new];
        capture.callback = callback;
        capture.context = context;
        [capture begin];
        return (__bridge_retained void *)capture;
    }
    return NULL;
}
int aix_audio_state(void *opaque) {
    if (@available(macOS 13.0, *)) {
        AixSystemAudio *capture = (__bridge AixSystemAudio *)opaque;
        @synchronized(capture) { return capture.state; }
    }
    return -1;
}
void aix_audio_destroy(void *opaque) {
    if (@available(macOS 13.0, *)) {
        AixSystemAudio *capture = (__bridge_transfer AixSystemAudio *)opaque;
        [capture stop];
    }
}

#import <AVFoundation/AVFoundation.h>

// Microphone uses its own engine; it never routes input to the speakers.
@interface AixMicrophone : NSObject
@property(nonatomic, strong) AVAudioEngine *engine;
@property(nonatomic) AixAudioSamples callback;
@property(nonatomic) void *context;
@property(nonatomic) BOOL stopped;
@property(nonatomic) BOOL tapped;
@property(nonatomic) int state;
- (void)begin;
- (void)stop;
@end
@implementation AixMicrophone
- (void)begin {
    if ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeAudio] != AVAuthorizationStatusAuthorized) {
        self.state = -2; return;
    }
    @try {
        self.engine = [AVAudioEngine new];
        AVAudioInputNode *input = self.engine.inputNode;
        AVAudioFormat *source = [input outputFormatForBus:0];
        if (source.sampleRate <= 0 || source.channelCount == 0) { self.state = -3; return; }
        AVAudioFormat *target = [[AVAudioFormat alloc] initWithCommonFormat:AVAudioPCMFormatFloat32 sampleRate:48000 channels:2 interleaved:NO];
        AVAudioConverter *converter = [[AVAudioConverter alloc] initFromFormat:source toFormat:target];
        if (!converter) { self.state = -4; return; }
        __weak AixMicrophone *weakSelf = self;
        [input installTapOnBus:0 bufferSize:1024 format:source block:^(AVAudioPCMBuffer *buffer, AVAudioTime *when) {
            @autoreleasepool {
            AixMicrophone *owner = weakSelf;
            if (!owner) return;
            @synchronized(owner) {
                if (owner.stopped) return;
                // A bounded output buffer; AVAudioConverter handles device rate
                // and mono/stereo differences without retaining microphone PCM.
                double needed = ceil(buffer.frameLength * 48000.0 / source.sampleRate) + 64;
                if (needed <= 0 || needed > 4800) { owner.state = -4; return; }
                AVAudioPCMBuffer *output = [[AVAudioPCMBuffer alloc] initWithPCMFormat:target frameCapacity:(AVAudioFrameCount)needed];
                __block BOOL supplied = NO;
                NSError *error = nil;
                AVAudioConverterOutputStatus status = [converter convertToBuffer:output error:&error withInputFromBlock:^AVAudioBuffer *(AVAudioPacketCount count, AVAudioConverterInputStatus *inputStatus) {
                    if (supplied) { *inputStatus = AVAudioConverterInputStatus_NoDataNow; return nil; }
                    supplied = YES; *inputStatus = AVAudioConverterInputStatus_HaveData; return buffer;
                }];
                if (status == AVAudioConverterOutputStatus_Error || error) { owner.state = -4; return; }
                if (!output.floatChannelData || output.frameLength > 4800) { owner.state = -4; return; }
                int16_t pcm[9600];
                for (AVAudioFrameCount frame = 0; frame < output.frameLength; frame++) for (int channel = 0; channel < 2; channel++) {
                    float value = output.floatChannelData[channel][frame];
                    value = isfinite(value) ? fmaxf(-1, fminf(1, value)) : 0;
                    pcm[frame * 2 + channel] = (int16_t)lrintf(value * (value < 0 ? 32768.0f : 32767.0f));
                }
                owner.callback(owner.context, pcm, (size_t)output.frameLength * 2);
            }
            }
        }];
        self.tapped = YES;
        NSError *error = nil;
        if (![self.engine startAndReturnError:&error]) { self.state = -3; return; }
        self.state = 1;
    } @catch (NSException *exception) { self.state = -3; }
}
- (void)stop {
    // Serialize with callbacks before Rust frees its context. Do not hold this
    // lock while stopping the engine, which can wait for a tap to return.
    @synchronized(self) { self.stopped = YES; self.state = 2; }
    [self.engine stop];
    if (self.tapped) [self.engine.inputNode removeTapOnBus:0];
    self.engine = nil;
}
@end
void *aix_microphone_create(AixAudioSamples callback, void *context) {
    AixMicrophone *capture = [AixMicrophone new];
    capture.callback = callback; capture.context = context;
    [capture begin];
    return (__bridge_retained void *)capture;
}
int aix_microphone_state(void *opaque) {
    AixMicrophone *capture = (__bridge AixMicrophone *)opaque;
    @synchronized(capture) {
        if (capture.state == 1) {
            if ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeAudio] != AVAuthorizationStatusAuthorized) return -2;
            if (!capture.engine.running) return -3;
        }
        return capture.state;
    }
}
void aix_microphone_destroy(void *opaque) {
    AixMicrophone *capture = (__bridge_transfer AixMicrophone *)opaque;
    [capture stop];
}
int aix_microphone_request_permission(void) {
    AVAuthorizationStatus status = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeAudio];
    if (status != AVAuthorizationStatusNotDetermined) return status == AVAuthorizationStatusAuthorized;
    // Return immediately; the local UI can retry its explicit action once the
    // OS dialog resolves. No native capture session is created by this helper.
    [AVCaptureDevice requestAccessForMediaType:AVMediaTypeAudio completionHandler:^(BOOL granted) {}];
    return 0;
}
