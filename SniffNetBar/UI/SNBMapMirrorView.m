//
//  SNBMapMirrorView.m
//  SniffNetBar
//

#import "SNBMapMirrorView.h"
#import "MapMenuView.h"
#import "Logger.h"

static const NSTimeInterval kSNBMapMirrorRefreshInterval = 0.4;
static const CGFloat kSNBMapMirrorDragThreshold = 3.0;

@interface SNBMapMirrorView ()
@property (nonatomic, strong, readwrite) MapMenuView *mapView;
@property (nonatomic, strong) NSWindow *hostWindow;
@property (nonatomic, strong) NSImageView *imageView;
@property (nonatomic, strong) NSTextField *placeholderLabel;
@property (nonatomic, strong) NSTimer *refreshTimer;
@property (nonatomic, assign) BOOL snapshotInFlight;
@property (nonatomic, assign) NSPoint dragOrigin;
@property (nonatomic, assign) NSPoint lastDragPoint;
@property (nonatomic, assign) BOOL dragging;
@property (nonatomic, assign) CGFloat scrollAccumulator;
@property (nonatomic, assign) NSTimeInterval lastHoverTime;
@end

@implementation SNBMapMirrorView

- (instancetype)initWithMapView:(MapMenuView *)mapView size:(NSSize)size {
    self = [super initWithFrame:NSMakeRect(0, 0, size.width, size.height)];
    if (self) {
        _mapView = mapView;
        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor colorWithSRGBRed:0.973 green:0.98 blue:0.988 alpha:1.0].CGColor;

        // Host the live web view in a borderless, fully transparent window that
        // ignores the mouse. It has to sit on a screen and stay unoccluded: an
        // off-screen or covered window makes WebKit mark the page hidden, which
        // stops requestAnimationFrame, so Leaflet tiles stay at opacity 0 and
        // the canvas with the connections is never redrawn.
        _hostWindow = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, size.width, size.height)
                                                  styleMask:NSWindowStyleMaskBorderless
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        _hostWindow.releasedWhenClosed = NO;
        _hostWindow.alphaValue = 0.0;
        _hostWindow.hasShadow = NO;
        _hostWindow.ignoresMouseEvents = YES;
        _hostWindow.excludedFromWindowsMenu = YES;
        _hostWindow.level = NSStatusWindowLevel;
        _hostWindow.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                                         NSWindowCollectionBehaviorStationary |
                                         NSWindowCollectionBehaviorIgnoresCycle |
                                         NSWindowCollectionBehaviorFullScreenAuxiliary;
        mapView.frame = NSMakeRect(0, 0, size.width, size.height);
        mapView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        _hostWindow.contentView = mapView;
        // Order it in now, outside menu tracking (see MenuBuilder -prepareMapMirror).
        [self showHostWindow];
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(screenParametersChanged:)
                                                     name:NSApplicationDidChangeScreenParametersNotification
                                                   object:nil];

        // Fill the menu width (the submenu can be wider than the map's default
        // width); the live map is resized to match so the mirror is not stretched.
        self.autoresizingMask = NSViewWidthSizable;

        _imageView = [[NSImageView alloc] initWithFrame:self.bounds];
        _imageView.imageScaling = NSImageScaleAxesIndependently;
        _imageView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        [self addSubview:_imageView];

        _placeholderLabel = [NSTextField labelWithString:@"Loading map…"];
        _placeholderLabel.textColor = [NSColor secondaryLabelColor];
        [_placeholderLabel sizeToFit];
        NSRect labelFrame = _placeholderLabel.frame;
        labelFrame.origin = NSMakePoint(floor((size.width - labelFrame.size.width) / 2.0),
                                        floor((size.height - labelFrame.size.height) / 2.0));
        _placeholderLabel.frame = labelFrame;
        [self addSubview:_placeholderLabel];
    }
    return self;
}

- (void)dealloc {
    [self invalidate];
}

- (void)screenParametersChanged:(NSNotification *)notification {
    (void)notification;
    [self showHostWindow];
}

- (void)invalidate {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self stopRefreshTimer];
    if (self.hostWindow) {
        [self.hostWindow orderOut:nil];
        self.hostWindow.contentView = nil;
        [self.hostWindow close];
        self.hostWindow = nil;
    }
}

- (BOOL)isFlipped {
    return NO;
}

- (BOOL)acceptsFirstMouse:(NSEvent *)event {
    (void)event;
    return YES;
}

#pragma mark - Refresh

- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    if (self.window) {
        [self startRefreshTimer];
        [self refreshSnapshot];
    } else {
        [self stopRefreshTimer];
    }
}

- (void)showHostWindow {
    if (!self.hostWindow) {
        return;
    }
    NSScreen *screen = [NSScreen mainScreen] ?: [NSScreen screens].firstObject;
    NSRect visible = screen.visibleFrame;
    // Bottom-left corner of the screen, away from the menu bar and the menu.
    [self.hostWindow setFrameOrigin:NSMakePoint(NSMinX(visible), NSMinY(visible))];
    [self.hostWindow orderFrontRegardless];
}

- (void)setFrameSize:(NSSize)newSize {
    [super setFrameSize:newSize];
    if (!self.hostWindow || newSize.width < 1.0 || newSize.height < 1.0) {
        return;
    }
    NSSize current = self.hostWindow.contentView.frame.size;
    if (fabs(current.width - newSize.width) < 0.5 && fabs(current.height - newSize.height) < 0.5) {
        return;
    }
    [self.hostWindow setContentSize:newSize];
    [self.mapView evaluateMapScript:@"window.map && map.invalidateSize({animate:false});"];
    NSRect labelFrame = self.placeholderLabel.frame;
    labelFrame.origin = NSMakePoint(floor((newSize.width - labelFrame.size.width) / 2.0),
                                    floor((newSize.height - labelFrame.size.height) / 2.0));
    self.placeholderLabel.frame = labelFrame;
    [self refreshSoon];
}

- (void)startRefreshTimer {
    if (self.refreshTimer || !self.hostWindow) {
        return;
    }
    __weak typeof(self) weakSelf = self;
    self.refreshTimer = [NSTimer timerWithTimeInterval:kSNBMapMirrorRefreshInterval
                                               repeats:YES
                                                 block:^(NSTimer *timer) {
        (void)timer;
        [weakSelf refreshSnapshot];
    }];
    // Common modes so it keeps firing while the menu is tracking events.
    [[NSRunLoop mainRunLoop] addTimer:self.refreshTimer forMode:NSRunLoopCommonModes];
}

- (void)stopRefreshTimer {
    [self.refreshTimer invalidate];
    self.refreshTimer = nil;
}

- (void)refreshSnapshot {
    if (self.snapshotInFlight || !self.hostWindow) {
        return;
    }
    self.snapshotInFlight = YES;
    __weak typeof(self) weakSelf = self;
    [self.mapView takeMapSnapshotWithCompletion:^(NSImage *image) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        strongSelf.snapshotInFlight = NO;
        if (image) {
            strongSelf.imageView.image = image;
            strongSelf.placeholderLabel.hidden = YES;
        }
    }];
}

- (void)refreshSoon {
    __weak typeof(self) weakSelf = self;
    NSTimer *timer = [NSTimer timerWithTimeInterval:0.12 repeats:NO block:^(NSTimer *t) {
        (void)t;
        [weakSelf refreshSnapshot];
    }];
    [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
}

#pragma mark - Event forwarding

- (NSPoint)mapPointForEvent:(NSEvent *)event {
    NSPoint point = [self convertPoint:event.locationInWindow fromView:nil];
    NSSize mapSize = self.mapView.bounds.size;
    if (self.bounds.size.width > 0 && self.bounds.size.height > 0) {
        point.x *= mapSize.width / self.bounds.size.width;
        point.y *= mapSize.height / self.bounds.size.height;
    }
    return point;
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    for (NSTrackingArea *area in self.trackingAreas) {
        [self removeTrackingArea:area];
    }
    NSTrackingArea *area = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                        options:(NSTrackingMouseMoved |
                                                                 NSTrackingActiveAlways |
                                                                 NSTrackingInVisibleRect)
                                                          owner:self
                                                       userInfo:nil];
    [self addTrackingArea:area];
}

- (void)mouseDown:(NSEvent *)event {
    self.dragOrigin = [self convertPoint:event.locationInWindow fromView:nil];
    self.lastDragPoint = self.dragOrigin;
    self.dragging = NO;
}

- (void)mouseDragged:(NSEvent *)event {
    NSPoint point = [self convertPoint:event.locationInWindow fromView:nil];
    if (!self.dragging &&
        hypot(point.x - self.dragOrigin.x, point.y - self.dragOrigin.y) < kSNBMapMirrorDragThreshold) {
        return;
    }
    self.dragging = YES;
    CGFloat dx = point.x - self.lastDragPoint.x;
    CGFloat dy = point.y - self.lastDragPoint.y;
    self.lastDragPoint = point;
    // View y grows upwards, web y grows downwards.
    NSString *script = [NSString stringWithFormat:@"map.panBy([%f,%f],{animate:false});", -dx, dy];
    [self.mapView evaluateMapScript:script];
    [self refreshSoon];
}

- (void)mouseUp:(NSEvent *)event {
    if (!self.dragging) {
        [self.mapView injectClickAtPoint:[self mapPointForEvent:event]];
    }
    self.dragging = NO;
    [self refreshSoon];
}

- (void)mouseMoved:(NSEvent *)event {
    NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
    if (now - self.lastHoverTime < 0.05) {
        return;
    }
    self.lastHoverTime = now;
    [self.mapView injectHoverAtPoint:[self mapPointForEvent:event]];
}

- (void)scrollWheel:(NSEvent *)event {
    CGFloat threshold = event.hasPreciseScrollingDeltas ? 40.0 : 1.0;
    self.scrollAccumulator += event.scrollingDeltaY;
    if (fabs(self.scrollAccumulator) < threshold) {
        return;
    }
    NSInteger step = self.scrollAccumulator > 0 ? 1 : -1;
    self.scrollAccumulator = 0;
    NSPoint point = [self mapPointForEvent:event];
    CGFloat webY = self.mapView.bounds.size.height - point.y;
    NSString *script = [NSString stringWithFormat:
        @"map.setZoomAround(L.point(%f,%f),map.getZoom()+(%ld));", point.x, webY, (long)step];
    [self.mapView evaluateMapScript:script];
    [self refreshSoon];
}

- (void)magnifyWithEvent:(NSEvent *)event {
    self.scrollAccumulator += event.magnification * 100.0;
    if (fabs(self.scrollAccumulator) < 25.0) {
        return;
    }
    NSInteger step = self.scrollAccumulator > 0 ? 1 : -1;
    self.scrollAccumulator = 0;
    [self.mapView evaluateMapScript:[NSString stringWithFormat:@"map.setZoom(map.getZoom()+(%ld));", (long)step]];
    [self refreshSoon];
}

@end
