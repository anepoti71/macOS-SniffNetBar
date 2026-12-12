//
//  SNBMapMirrorView.h
//  SniffNetBar
//
//  Shows the map inside the status menu. On macOS 27.2+ a WKWebView hosted
//  directly in an NSMenu is never composited (it stays white), so the live
//  MapMenuView is kept in a transparent, click-through host window and this view displays
//  periodic snapshots of it, forwarding clicks, drags, hover and scroll.
//

#import <Cocoa/Cocoa.h>

@class MapMenuView;

@interface SNBMapMirrorView : NSView

@property (nonatomic, strong, readonly) MapMenuView *mapView;

- (instancetype)initWithMapView:(MapMenuView *)mapView size:(NSSize)size;

/// Stop refreshing and release the host window.
- (void)invalidate;

@end
