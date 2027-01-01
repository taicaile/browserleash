//go:build darwin

#import <Cocoa/Cocoa.h>
#include <dispatch/dispatch.h>

void cdpproxy_bring_to_front(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSApplication *app = [NSApplication sharedApplication];
        if (app == nil) {
            return;
        }
        [app unhide:nil];
        [app requestUserAttention:NSInformationalRequest];
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
        if (@available(macOS 14.0, *)) {
            [app activate];
        }
#endif
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        [app activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop

        for (NSWindow *win in [app windows]) {
            if (win == nil || ![win canBecomeMainWindow]) {
                continue;
            }
            if ([win isMiniaturized]) {
                [win deminiaturize:nil];
            }
            [win makeKeyAndOrderFront:nil];
            [win orderFrontRegardless];
        }
    });
}
