import Foundation
import Network
#if os(iOS) || os(tvOS)
import UIKit
#endif

/// Watches the OS's network, low power switch and app visibility, and pushes the state to a sink as one JSON
/// object, the platform state of the device core: `low_power`, `foreground`, `background_media` and `route_epoch`.
///
/// The state is process-wide, so there is one observer: `PlatformObserver.shared`. `route_epoch` rises on every path
/// update, which is a network change the engine must read again. Interface lists are not pushed: the engine reads the
/// default route from the OS on Apple platforms.
///
/// Low power is read on iPhone and iPad only (`ProcessInfo.isLowPowerModeEnabled`); tvOS and macOS report false.
/// Visibility is observed on iOS and tvOS; macOS stays in the foreground. An app that plays audio while it is in the
/// background calls `setBackgroundMedia(true)` for as long as it does, so the core keeps its listener and engine.
public final class PlatformObserver: @unchecked Sendable {
    public static let shared = PlatformObserver()

    private let queue = DispatchQueue(label: "shunpike.device.platform")
    private var monitor: NWPathMonitor?
    private var sink: (@Sendable (String) -> Void)?
    private var tokens: [NSObjectProtocol] = []
    private var epoch: Int64 = 0
    private var lowPower = false
    private var foreground = true
    private var backgroundMedia = false

    private init() {}

    /// Starts watching. `sink` receives each platform state and must not block. A second call while the observer runs
    /// does nothing.
    public func start(sink: @escaping @Sendable (String) -> Void) {
        queue.async { [self] in
            guard monitor == nil else { return }
            self.sink = sink
            #if os(iOS)
            lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
            observe(.NSProcessInfoPowerStateDidChange) { [self] in
                let now = ProcessInfo.processInfo.isLowPowerModeEnabled
                if now != lowPower {
                    lowPower = now
                    push()
                }
            }
            #endif
            #if os(iOS) || os(tvOS)
            observe(UIApplication.didEnterBackgroundNotification) { [self] in setForeground(false) }
            observe(UIApplication.willEnterForegroundNotification) { [self] in setForeground(true) }
            #endif
            let watcher = NWPathMonitor()
            watcher.pathUpdateHandler = { [self] _ in
                epoch += 1
                push()
            }
            monitor = watcher
            // The handler runs on this queue, so every field above is touched from one queue.
            watcher.start(queue: queue)
        }
    }

    /// Stops watching, so a later `start` begins again.
    public func stop() {
        queue.async { [self] in
            monitor?.cancel()
            monitor = nil
            tokens.forEach { NotificationCenter.default.removeObserver($0) }
            tokens = []
            sink = nil
        }
    }

    /// Raises `route_epoch` and pushes, for a change the OS does not announce as a path update but the engine must read
    /// again, such as the user granting the Local Network permission.
    public func reportNetworkChange() {
        queue.async { [self] in
            epoch += 1
            push()
        }
    }

    /// Says whether the app plays media while it is in the background.
    public func setBackgroundMedia(_ playing: Bool) {
        queue.async { [self] in
            guard playing != backgroundMedia else { return }
            backgroundMedia = playing
            push()
        }
    }

    private func setForeground(_ now: Bool) {
        guard now != foreground else { return }
        foreground = now
        push()
    }

    // Runs body on the queue for each posting of name.
    private func observe(_ name: Notification.Name, _ body: @escaping () -> Void) {
        tokens.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { [queue] _ in
            queue.async(execute: body)
        })
    }

    // Called on the queue.
    private func push() {
        guard let sink else { return }
        let state: [String: Any] = [
            "low_power": lowPower,
            "foreground": foreground,
            "background_media": backgroundMedia,
            "route_epoch": epoch,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: state), let text = String(data: data, encoding: .utf8) else { return }
        sink(text)
    }
}
