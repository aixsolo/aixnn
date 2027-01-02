// Foreground app sharing only. ReplayKit consent is initiated by a local
// button and never by a CTUN request. No microphone or application audio.
#import <ReplayKit/ReplayKit.h>
#import <UIKit/UIKit.h>
#import <CoreImage/CoreImage.h>

static NSObject *gate;
static CIImage *latest;
static CIContext *renderer;
static NSUInteger generation;
static BOOL enabled;
static id backgroundObserver;

static void initializeGate(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
      gate = [NSObject new];
      renderer = [CIContext contextWithOptions:nil];
    });
}

static void stopShare(void) {
    @synchronized(gate) {
        generation++;
        enabled = NO;
        latest = nil;
    }
    RPScreenRecorder *recorder = RPScreenRecorder.sharedRecorder;
    if (recorder.isRecording)
        [recorder stopCaptureWithHandler:^(NSError *error) {
          (void)error;
        }];
}

void ax_replay_set(int start) {
    initializeGate();
    dispatch_async(dispatch_get_main_queue(), ^{
      if (!start) {
          stopShare();
          return;
      }
      RPScreenRecorder *recorder = RPScreenRecorder.sharedRecorder;
      if (!recorder.isAvailable || recorder.isRecording)
          return;
      NSUInteger token;
      @synchronized(gate) {
          token = ++generation;
          latest = nil;
          enabled = NO;
      }
      if (!backgroundObserver) {
          backgroundObserver = [NSNotificationCenter.defaultCenter
              addObserverForName:UIApplicationDidEnterBackgroundNotification
                          object:nil
                           queue:NSOperationQueue.mainQueue
                      usingBlock:^(NSNotification *note) {
                        (void)note;
                        stopShare();
                      }];
      }
      recorder.microphoneEnabled = NO;
      recorder.cameraEnabled = NO;
      [recorder
          startCaptureWithHandler:^(CMSampleBufferRef sample, RPSampleBufferType type, NSError *error) {
            @autoreleasepool {
                if (error) {
                    @synchronized(gate) {
                        if (token == generation) {
                            enabled = NO;
                            latest = nil;
                        }
                    }
                    return;
                }
                if (type != RPSampleBufferTypeVideo || !sample)
                    return;
                CVPixelBufferRef buffer = CMSampleBufferGetImageBuffer(sample);
                if (!buffer)
                    return;
                CIImage *image = [CIImage imageWithCVPixelBuffer:buffer];
                NSNumber *orientation = (__bridge NSNumber *)CMGetAttachment(
                    sample, (__bridge CFStringRef)RPVideoSampleOrientationKey, NULL);
                if (orientation)
                    image = [image imageByApplyingOrientation:orientation.intValue];
                CGFloat scale =
                    MIN(1.0, MIN(1920.0 / MAX(image.extent.size.width, image.extent.size.height),
                                 1080.0 / MIN(image.extent.size.width, image.extent.size.height)));
                if (scale < 1)
                    image = [image imageByApplyingTransform:CGAffineTransformMakeScale(scale, scale)];
                @synchronized(gate) {
                    if (token == generation)
                        latest = image;
                }
            }
          }
          completionHandler:^(NSError *error) {
            @synchronized(gate) {
                if (token == generation) {
                    enabled = error == nil;
                    if (error)
                        latest = nil;
                } else if (!error)
                    dispatch_async(dispatch_get_main_queue(), ^{
                      stopShare();
                    });
            }
          }];
    });
}

int ax_replay_frame(uint8_t *dest, int capacity, int *w, int *h) {
    @autoreleasepool {
        initializeGate();
        CIImage *image;
        @synchronized(gate) {
            if (!enabled || !latest || !RPScreenRecorder.sharedRecorder.isRecording)
                return 0;
            image = latest;
        }
        *w = (int)image.extent.size.width & ~1;
        *h = (int)image.extent.size.height & ~1;
        if (*w <= 0 || *h <= 0 || *w > 1920 || *h > 1920 || *w * *h > 1920 * 1080)
            return 0;
        if (dest) {
            if (capacity < *w * *h * 4)
                return 0;
            CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB();
            [renderer render:image
                    toBitmap:dest
                    rowBytes:*w * 4
                      bounds:CGRectMake(image.extent.origin.x, image.extent.origin.y, *w, *h)
                      format:kCIFormatBGRA8
                  colorSpace:rgb];
            CGColorSpaceRelease(rgb);
            @synchronized(gate) {
                if (!enabled || !latest)
                    return 0;
            }
        }
        return 1;
    }
}
