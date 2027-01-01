//go:build darwin

#import <Cocoa/Cocoa.h>
#include <dispatch/dispatch.h>

extern void cdpproxyTrayOnShow(void);
extern void cdpproxyTrayOnStartProxy(void);
extern void cdpproxyTrayOnStopProxy(void);
extern void cdpproxyTrayOnPauseAI(void);
extern void cdpproxyTrayOnResumeAI(void);
extern void cdpproxyTrayOnRestoreAndQuit(void);
extern void cdpproxyTrayOnQuit(void);

@interface CDPProxyTrayController : NSObject
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenuItem *statusMenuItem;
@property (nonatomic, strong) NSMenuItem *proxyMenuItem;
@property (nonatomic, strong) NSMenuItem *pauseMenuItem;
// Explicit menu item intents captured when the menu item label is rendered.
@property (nonatomic, assign) BOOL proxyIntentStop;
@property (nonatomic, assign) BOOL pauseIntentResume;
@end

@implementation CDPProxyTrayController

- (void)setup {
    if (self.statusItem != nil) {
        return;
    }
    NSStatusBar *bar = [NSStatusBar systemStatusBar];
    self.statusItem = [bar statusItemWithLength:NSVariableStatusItemLength];
    self.proxyIntentStop = NO;
    self.pauseIntentResume = NO;

    NSStatusBarButton *button = self.statusItem.button;
    if (button != nil) {
        [self applyIconForRunning:NO paused:NO tooltip:@"BrowserLeash — Permission Firewall for AI in Chrome"];
    }

    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"BrowserLeash"];
    [menu setAutoenablesItems:NO];

    self.statusMenuItem = [[NSMenuItem alloc] initWithTitle:@"BrowserLeash · Ready to Guard" action:nil keyEquivalent:@""];
    [self.statusMenuItem setEnabled:NO];
    [menu addItem:self.statusMenuItem];

    NSMenuItem *showItem = [[NSMenuItem alloc] initWithTitle:@"Show BrowserLeash" action:@selector(handleShow:) keyEquivalent:@""];
    [showItem setTarget:self];
    [menu addItem:showItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.proxyMenuItem = [[NSMenuItem alloc] initWithTitle:@"Connect Browser" action:@selector(handleProxyAction:) keyEquivalent:@""];
    [self.proxyMenuItem setTarget:self];
    [menu addItem:self.proxyMenuItem];

    self.pauseMenuItem = [[NSMenuItem alloc] initWithTitle:@"Pause All AI" action:@selector(handlePauseAction:) keyEquivalent:@""];
    [self.pauseMenuItem setTarget:self];
    [self.pauseMenuItem setEnabled:NO];
    [menu addItem:self.pauseMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *restoreQuitItem = [[NSMenuItem alloc] initWithTitle:@"Restore All Tools & Quit" action:@selector(handleRestoreAndQuit:) keyEquivalent:@""];
    [restoreQuitItem setTarget:self];
    [menu addItem:restoreQuitItem];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit BrowserLeash" action:@selector(handleQuit:) keyEquivalent:@"q"];
    [quitItem setTarget:self];
    [menu addItem:quitItem];

    [self.statusItem setMenu:menu];
}

// buildLeashHoundTemplateImage draws the minimalist geometric guard-dog + collar-ring
// monochrome silhouette matching the 16px in-app titlebar SVG (<= 3 clean strokes) at
// native Retina resolution as an Apple macOS template NSImage.
- (NSImage *)buildLeashHoundTemplateImage {
    NSSize size = NSMakeSize(18.0, 18.0);
    NSImage *img = [NSImage imageWithSize:size flipped:YES drawingHandler:^BOOL(NSRect dstRect) {
        (void)dstRect;
        CGFloat s = 18.0 / 24.0;
        [[NSColor blackColor] setStroke];
        [[NSColor blackColor] setFill];

        // 1. Minimalist geometric guard-dog head silhouette (1 closed stroke)
        NSBezierPath *head = [NSBezierPath bezierPath];
        [head moveToPoint:NSMakePoint(5.4 * s, 9.6 * s)];
        [head lineToPoint:NSMakePoint(6.3 * s, 3.2 * s)];
        [head lineToPoint:NSMakePoint(10.1 * s, 6.7 * s)];
        [head lineToPoint:NSMakePoint(13.9 * s, 6.7 * s)];
        [head lineToPoint:NSMakePoint(17.7 * s, 3.2 * s)];
        [head lineToPoint:NSMakePoint(18.6 * s, 9.6 * s)];
        [head lineToPoint:NSMakePoint(18.9 * s, 11.4 * s)];
        [head lineToPoint:NSMakePoint(15.8 * s, 15.8 * s)];
        [head lineToPoint:NSMakePoint(8.2 * s, 15.8 * s)];
        [head lineToPoint:NSMakePoint(5.1 * s, 11.4 * s)];
        [head closePath];
        [head setLineWidth:1.75 * s];
        [head setLineJoinStyle:NSLineJoinStyleRound];
        [head stroke];

        // 2. Collar bar (1 crisp horizontal stroke)
        NSBezierPath *collar = [NSBezierPath bezierPath];
        [collar moveToPoint:NSMakePoint(7.8 * s, 18.4 * s)];
        [collar lineToPoint:NSMakePoint(16.2 * s, 18.4 * s)];
        [collar setLineWidth:1.9 * s];
        [collar setLineCapStyle:NSLineCapStyleRound];
        [collar stroke];

        // 3. Leash ring dot (1 clean geometric accent)
        CGFloat r = 1.45 * s;
        NSRect ringRect = NSMakeRect(12.0 * s - r, 20.7 * s - r, r * 2.0, r * 2.0);
        [[NSBezierPath bezierPathWithOvalInRect:ringRect] fill];
        return YES;
    }];
    [img setTemplate:YES];
    [img setAccessibilityDescription:@"BrowserLeash"];
    return img;
}

- (void)applyIconForRunning:(BOOL)running paused:(BOOL)paused tooltip:(NSString *)tooltip {
    (void)running;
    NSStatusBarButton *button = self.statusItem.button;
    if (button == nil) {
        return;
    }
    NSImage *img = [self buildLeashHoundTemplateImage];
    if (img != nil) {
        [button setImage:img];
        [button setTitle:@""];
        [button setAppearsDisabled:paused];
    } else {
        [button setImage:nil];
        [button setTitle:@"BL"];
    }
    [button setToolTip:tooltip];
}

- (void)updateWithStatus:(NSString *)statusLine
              proxyLabel:(NSString *)proxyLabel
            proxyEnabled:(BOOL)proxyEnabled
              pauseLabel:(NSString *)pauseLabel
            pauseEnabled:(BOOL)pauseEnabled
                 tooltip:(NSString *)tooltip
                  paused:(BOOL)paused
                 running:(BOOL)running {
    if (self.statusItem == nil) {
        return;
    }
    self.proxyIntentStop = running;
    self.pauseIntentResume = paused;
    [self.statusMenuItem setTitle:statusLine];
    [self.proxyMenuItem setTitle:proxyLabel];
    [self.proxyMenuItem setEnabled:proxyEnabled];
    [self.pauseMenuItem setTitle:pauseLabel];
    [self.pauseMenuItem setEnabled:pauseEnabled];
    [self applyIconForRunning:running paused:paused tooltip:tooltip];
}

- (void)teardown {
    if (self.statusItem != nil) {
        [[NSStatusBar systemStatusBar] removeStatusItem:self.statusItem];
        self.statusItem = nil;
    }
    self.statusMenuItem = nil;
    self.proxyMenuItem = nil;
    self.pauseMenuItem = nil;
}

- (void)handleShow:(id)sender {
    (void)sender;
    cdpproxyTrayOnShow();
}

- (void)handleProxyAction:(id)sender {
    (void)sender;
    if (self.proxyIntentStop) {
        cdpproxyTrayOnStopProxy();
    } else {
        cdpproxyTrayOnStartProxy();
    }
}

- (void)handlePauseAction:(id)sender {
    (void)sender;
    if (self.pauseIntentResume) {
        cdpproxyTrayOnResumeAI();
    } else {
        cdpproxyTrayOnPauseAI();
    }
}

- (void)handleRestoreAndQuit:(id)sender {
    (void)sender;
    cdpproxyTrayOnRestoreAndQuit();
}

- (void)handleQuit:(id)sender {
    (void)sender;
    cdpproxyTrayOnQuit();
}

@end

static CDPProxyTrayController *gTrayController = nil;

void cdpproxy_tray_start(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayController == nil) {
            gTrayController = [[CDPProxyTrayController alloc] init];
        }
        [gTrayController setup];
    });
}

// Update existing items on the main queue without replacing Wails callbacks
// or disturbing the system Cmd+Q item. Default Quit already restores tools.
static void updateQuitItems(NSMenu *menu, BOOL keepProtected) {
    [menu itemWithTitle:@"Restore All Tools & Quit"].hidden = !keepProtected;
    for (NSMenuItem *item in menu.itemArray) {
        if ([item.title hasPrefix:@"Quit BrowserLeash"]) {
            item.title = keepProtected ? @"Quit BrowserLeash (Keep AI Blocked)" : @"Quit BrowserLeash & Restore Tools";
        }
    }
}

void cdpproxy_tray_update(
    const char *statusLine,
    const char *proxyLabel,
    int proxyEnabled,
    const char *pauseLabel,
    int pauseEnabled,
    const char *tooltip,
    int paused,
    int running,
    int keepProtected
) {
    NSString *nsStatus = statusLine ? [NSString stringWithUTF8String:statusLine] : @"BrowserLeash";
    NSString *nsProxy = proxyLabel ? [NSString stringWithUTF8String:proxyLabel] : @"Connect Browser";
    NSString *nsPause = pauseLabel ? [NSString stringWithUTF8String:pauseLabel] : @"Pause All AI";
    NSString *nsTip = tooltip ? [NSString stringWithUTF8String:tooltip] : @"BrowserLeash";
    BOOL bProxyEnabled = proxyEnabled != 0;
    BOOL bPauseEnabled = pauseEnabled != 0;
    BOOL bPaused = paused != 0;
    BOOL bRunning = running != 0;

    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayController != nil) {
            updateQuitItems(gTrayController.statusItem.menu, keepProtected);
            updateQuitItems([NSApp.mainMenu itemWithTitle:@"File"].submenu, keepProtected);
            [gTrayController updateWithStatus:nsStatus
                                   proxyLabel:nsProxy
                                 proxyEnabled:bProxyEnabled
                                   pauseLabel:nsPause
                                 pauseEnabled:bPauseEnabled
                                      tooltip:nsTip
                                       paused:bPaused
                                      running:bRunning];
        }
    });
}

void cdpproxy_tray_stop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayController != nil) {
            [gTrayController teardown];
            gTrayController = nil;
        }
    });
}
