//
//  MapMenuView.h
//  SniffNetBar
//
//  Map visualization embedded in the menu
//

#import <Cocoa/Cocoa.h>
#import "TrafficStatistics.h"

@class MapMenuView;
@class TIEnrichmentResponse;

@protocol MapMenuViewDelegate <NSObject>
@optional
- (void)mapMenuView:(MapMenuView *)mapView didSelectConnectionWithSource:(NSString *)sourceIP destination:(NSString *)destinationIP;
- (void)mapMenuViewDidClearSelection:(MapMenuView *)mapView;
- (void)mapMenuView:(MapMenuView *)mapView didRequestAction:(NSString *)action forIP:(NSString *)ipAddress;
- (void)mapMenuViewDidDetachMap:(MapMenuView *)mapView;
- (void)mapMenuViewDidAttachMap:(MapMenuView *)mapView;
@end

/// Map layer type for visualization options
typedef NS_ENUM(NSInteger, SNBMapLayerType) {
    SNBMapLayerTypeStandard = 0,   // CARTO Voyager (default)
    SNBMapLayerTypeSatellite = 1   // Esri World Imagery
};

@interface MapMenuView : NSView

@property (nonatomic, weak) id<MapMenuViewDelegate> delegate;

@property (nonatomic, copy) NSString *providerName;
@property (nonatomic, assign, readonly) NSUInteger drawnConnectionCount;
@property (nonatomic, assign, readonly) BOOL detachedWindowVisible;

/// Current base layer type (standard or satellite)
@property (nonatomic, assign) SNBMapLayerType baseLayerType;

/// Whether heat map overlay is enabled
@property (nonatomic, assign) BOOL heatMapEnabled;

/// Whether legend panel is visible
@property (nonatomic, assign) BOOL legendVisible;

- (void)updateWithConnections:(NSArray<ConnectionTraffic *> *)connections;
- (void)updateWithConnections:(NSArray<ConnectionTraffic *> *)connections
           threatIntelResults:(NSDictionary<NSString *, TIEnrichmentResponse *> *)threatIntelResults
                    blockedIPs:(NSSet<NSString *> *)blockedIPs;

- (void)openDetachedWindow;

/// Bring the detached map window to the front if it is open.
- (void)bringDetachedWindowToFront;

/// Snapshot of the current map rendering (used to mirror the map inside the
/// menu, where a live WKWebView is not composited on macOS 27.2+).
- (void)takeMapSnapshotWithCompletion:(void (^)(NSImage *image))completion;

/// Dispatch a synthetic click at a point in view coordinates (origin bottom-left).
- (void)injectClickAtPoint:(NSPoint)point;

/// Dispatch a synthetic mouse move at a point in view coordinates (origin bottom-left).
- (void)injectHoverAtPoint:(NSPoint)point;

/// Run a script in the map page (the Leaflet map is the global `map`).
- (void)evaluateMapScript:(NSString *)script;

/// Toggle between standard and satellite base layers
- (void)toggleSatelliteLayer;

/// Toggle heat map overlay on/off
- (void)toggleHeatMap;

/// Toggle legend panel visibility
- (void)toggleLegend;

@end
