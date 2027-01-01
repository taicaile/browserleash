//go:build darwin && cgo

#import <Cocoa/Cocoa.h>
#include <string.h>

// The webview gets only a 24pt @2x PNG. Draw into a private bitmap on the
// calling thread, without changing the shared workspace image or touching disk.
char *browserleash_tool_icon(const char *path) {
    @autoreleasepool {
        NSString *app = [NSString stringWithUTF8String:path];
        if (!app || ![NSBundle bundleWithPath:app].bundleIdentifier.length) return NULL;
        NSImage *icon = [NSWorkspace.sharedWorkspace iconForFile:app];
        NSSize size = icon.size;
        if (size.width <= 0 || size.height <= 0) return NULL;

        const NSInteger pixels = 48;
        NSBitmapImageRep *bitmap = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL pixelsWide:pixels pixelsHigh:pixels
            bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO
            colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
        if (!bitmap) return NULL;
        NSGraphicsContext *context = [NSGraphicsContext graphicsContextWithBitmapImageRep:bitmap];
        if (!context) return NULL;
        CGFloat scale = pixels / MAX(size.width, size.height);
        CGFloat w = size.width * scale, h = size.height * scale;
        [NSGraphicsContext saveGraphicsState];
        NSGraphicsContext.currentContext = context;
        context.imageInterpolation = NSImageInterpolationHigh;
        [icon drawInRect:NSMakeRect((pixels - w) / 2, (pixels - h) / 2, w, h)
                fromRect:NSZeroRect operation:NSCompositingOperationCopy fraction:1];
        [NSGraphicsContext restoreGraphicsState];

        NSData *png = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        return png.length ? strdup([png base64EncodedStringWithOptions:0].UTF8String) : NULL;
    }
}
