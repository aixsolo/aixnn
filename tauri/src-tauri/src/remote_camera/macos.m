#import <AVFoundation/AVFoundation.h>
#import <CoreImage/CoreImage.h>
#import <ImageIO/ImageIO.h>
#import <stdatomic.h>

typedef void (*AixCameraCallback)(void *, const unsigned char *, size_t);
@interface AixCamera : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate> {
@public atomic_int state;
}
@property AVCaptureSession *session;
@property AVCaptureVideoDataOutput *output;
@property dispatch_queue_t queue;
@property CIContext *imageContext;
@property AixCameraCallback callback;
@property void *context;
@property double lastFrame;
@end
@implementation AixCamera
- (void)captureOutput:(AVCaptureOutput *)output didOutputSampleBuffer:(CMSampleBufferRef)sample fromConnection:(AVCaptureConnection *)connection {
    @autoreleasepool {
        if (atomic_load(&state) != 1) return;
        double now = CFAbsoluteTimeGetCurrent();
        if (now - self.lastFrame < 0.2) return;
        self.lastFrame = now;
        CVImageBufferRef pixel = CMSampleBufferGetImageBuffer(sample);
        if (!pixel) return;
        CIImage *image = [CIImage imageWithCVPixelBuffer:pixel];
        CGRect extent = image.extent;
        if (extent.size.width <= 0 || extent.size.height <= 0) return;
        image = [image imageByApplyingTransform:CGAffineTransformMakeScale(640.0 / extent.size.width, 480.0 / extent.size.height)];
        CGImageRef cg = [self.imageContext createCGImage:image fromRect:CGRectMake(0,0,640,480)];
        if (!cg) return;
        NSMutableData *data = [NSMutableData data];
        CGImageDestinationRef destination = CGImageDestinationCreateWithData((__bridge CFMutableDataRef)data, CFSTR("public.jpeg"), 1, NULL);
        if (destination) {
            CGImageDestinationAddImage(destination, cg, (__bridge CFDictionaryRef)@{(__bridge NSString *)kCGImageDestinationLossyCompressionQuality:@0.55});
            if (CGImageDestinationFinalize(destination) && data.length <= 256 * 1024 && atomic_load(&state) == 1) self.callback(self.context, data.bytes, data.length);
            CFRelease(destination);
        }
        CGImageRelease(cg);
    }
}
@end
// Enumerates descriptors only; no AVCaptureDeviceInput or session is opened.
size_t aix_camera_devices(unsigned char *buffer, size_t capacity) {
    @autoreleasepool {
        if ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo] != AVAuthorizationStatusAuthorized) return 0;
        NSArray<AVCaptureDevice *> *devices = [AVCaptureDevice devicesWithMediaType:AVMediaTypeVideo];
        NSMutableArray *result = [NSMutableArray array];
        for (NSUInteger i = 0; i < MIN(devices.count, 32); i++) {
            NSString *name = devices[i].localizedName ?: @"Camera";
            if (name.length > 128) name = [name substringToIndex:128];
            [result addObject:@{@"index":@(i), @"name":name}];
        }
        NSData *data = [NSJSONSerialization dataWithJSONObject:result options:0 error:nil];
        if (!data || data.length > capacity) return 0;
        memcpy(buffer, data.bytes, data.length); return data.length;
    }
}
void *aix_camera_create(AixCameraCallback callback, void *context, unsigned int deviceIndex) {
    @autoreleasepool {
        AixCamera *camera = [AixCamera new];
        atomic_init(&camera->state, 0);
        camera.callback = callback; camera.context = context;
        AVAuthorizationStatus permission = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
        if (permission != AVAuthorizationStatusAuthorized) { atomic_store(&camera->state, -2); return (__bridge_retained void *)camera; }
        NSArray<AVCaptureDevice *> *devices = [AVCaptureDevice devicesWithMediaType:AVMediaTypeVideo];
        AVCaptureDevice *device = deviceIndex < MIN(devices.count, 32) ? devices[deviceIndex] : nil;
        NSError *error = nil;
        AVCaptureDeviceInput *input = device ? [AVCaptureDeviceInput deviceInputWithDevice:device error:&error] : nil;
        if (!input) { atomic_store(&camera->state,-3); return (__bridge_retained void *)camera; }
        camera.session = [AVCaptureSession new];
        camera.session.sessionPreset = AVCaptureSessionPreset640x480;
        camera.output = [AVCaptureVideoDataOutput new];
        camera.output.alwaysDiscardsLateVideoFrames = YES;
        camera.output.videoSettings = @{(NSString *)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_32BGRA)};
        camera.queue = dispatch_queue_create("aixnn.camera.frames", DISPATCH_QUEUE_SERIAL);
        camera.imageContext = [CIContext contextWithOptions:nil];
        [camera.output setSampleBufferDelegate:camera queue:camera.queue];
        if (![camera.session canAddInput:input] || ![camera.session canAddOutput:camera.output]) { atomic_store(&camera->state,-3); return (__bridge_retained void *)camera; }
        [camera.session addInput:input]; [camera.session addOutput:camera.output];
        camera.lastFrame = CFAbsoluteTimeGetCurrent();
        atomic_store(&camera->state,1);
        [camera.session startRunning];
        if (!camera.session.running) atomic_store(&camera->state,-3);
        return (__bridge_retained void *)camera;
    }
}
int aix_camera_state(void *pointer) {
    AixCamera *camera = (__bridge AixCamera *)pointer;
    if (atomic_load(&camera->state) == 1 && (!camera.session.running || CFAbsoluteTimeGetCurrent() - camera.lastFrame > 8 || [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo] != AVAuthorizationStatusAuthorized)) return -3;
    return atomic_load(&camera->state);
}
void aix_camera_destroy(void *pointer) {
    @autoreleasepool {
        AixCamera *camera = (__bridge_transfer AixCamera *)pointer;
        atomic_store(&camera->state,2);
        [camera.output setSampleBufferDelegate:nil queue:NULL];
        [camera.session stopRunning];
        if (camera.queue) dispatch_sync(camera.queue, ^{});
        camera.context = NULL; camera.callback = NULL;
    }
}

// Called only by a local settings gesture, never by remote capture requests.
void aix_camera_request_permission(void) {
    if ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo] == AVAuthorizationStatusNotDetermined) {
        [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {}];
    }
}
