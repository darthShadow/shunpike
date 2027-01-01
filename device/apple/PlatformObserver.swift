import Foundation
import Network
#if os(iOS) || os(tvOS)
import UIKit
#endif

/// What `PlatformObserver` reads from one network path update.
struct PathState {
    var satisfied: Bool
    var expensive: Bool
    var constrained: Bool
    /// The preferred interface's name, empty when the path names none.
    var interfaceName: String
}

/// The network path monitor `PlatformObserver` watches, so that a test can deliver the updates itself.
protocol PathSource: AnyObject, Sendable {
    /// Receives each update on the queue given to `start`. Set it before `start`.
    var update: (@Sendable (PathState) -> Void)? { get set }
    func start(queue: DispatchQueue)
    func cancel()
}

/// The system's monitor. `update` is written before `start` and only read after it.
final class SystemPathSource: PathSource, @unchecked Sendable {
    private let monitor = NWPathMonitor()
    var update: (@Sendable (PathState) -> Void)?

    func start(queue: DispatchQueue) {
        let update = self.update
        monitor.pathUpdateHandler = { path in
            update?(PathState(
                satisfied: path.status == .satisfied,
                expensive: path.isExpensive,
                constrained: path.isConstrained,
                interfaceName: path.availableInterfaces.first?.name ?? ""
            ))
        }
        monitor.start(queue: queue)
    }

    func cancel() { monitor.cancel() }
}

/// Watches the OS's network, low power switch and app visibility, and pushes the state to a sink as one JSON
/// object, the platform state of the device core: `low_power`, `foreground`, `route_epoch`, `network_cost` and
/// `default_route_interface`.
///
/// The state is process-wide, so there is one observer: `PlatformObserver.shared`. `route_epoch` rises on every path
/// update, which is a network change the engine must read again. Interface lists are not pushed: the engine reads the
/// default route from the OS on Apple platforms.
///
/// `network_cost` is `metered` on a path the system calls expensive or constrained (cellular, a personal hotspot, Low
/// Data Mode), `unmetered` on another satisfied path, and `unknown` without a satisfied path and after `stop`.
///
/// `default_route_interface` is the name of the interface the path prefers, a VPN's when the VPN is preferred, and
/// empty without a satisfied path and after `stop`. It comes from the same path as `network_cost`, in the same push.
/// The core binds the sockets of a regular speed test that may use only an unmetered network to it.
///
/// Low power is read on iPhone and iPad only (`ProcessInfo.isLowPowerModeEnabled`); tvOS and macOS report false.
/// Visibility is observed on iOS and tvOS, from the app's state at `start` on: `foreground` is false while that state
/// is the background one, which is also where a scene-based app is at launch, and true while the app is active or
/// inactive. Nothing is pushed before the state is read, on the main thread, just after `start`; macOS stays in the
/// foreground. The state comes from `UIApplication.shared`, which an app extension does not have. An app that stays
/// active while it is in the background tells each core client so with `Client.SetBackgroundActive`; the claim is per
/// client, not part of this state.
public final class PlatformObserver: @unchecked Sendable {
    public static let shared = PlatformObserver()

    // Every `var` below is read and written on this queue.
    let queue = DispatchQueue(label: "shunpike.device.platform")
    private let makePathSource: () -> any PathSource
    private var epoch: Int64 = 0
    private var cost = "unknown"
    private var interfaceName = ""
    private var monitor: (any PathSource)?
    private var sink: (@Sendable (String) -> Void)?
    private var tokens: [NSObjectProtocol] = []
    private var lowPower = false
    // nil from `start` until the app's state is read: nothing is pushed while it is.
    private var foreground: Bool?

    // Apps use `shared`; tests pass their own path source.
    init(pathSource: @escaping () -> any PathSource = { SystemPathSource() }) {
        makePathSource = pathSource
    }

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
            // A scene-based app launches in the background state, so its first activation can be the only word that
            // it is on screen.
            observe(UIApplication.didBecomeActiveNotification) { [self] in setForeground(true) }
            #endif
            let watcher = makePathSource()
            watcher.update = { [self, weak watcher] path in
                // An update still queued when stop canceled this monitor says nothing about now.
                guard let watcher, watcher === monitor else { return }
                if !path.satisfied {
                    cost = "unknown"
                    interfaceName = ""
                } else {
                    cost = path.expensive || path.constrained ? "metered" : "unmetered"
                    interfaceName = path.interfaceName
                }
                epoch += 1
                push()
            }
            monitor = watcher
            // The handler runs on this queue, so every field above is touched from one queue.
            #if os(iOS) || os(tvOS)
            // The app may already be in the background, and only the main thread may read its state. Until the read is
            // here, `push` sends nothing, so a stop or a change reported meanwhile publishes no guess. The visibility
            // notifications are posted on the main thread too, so this queue takes the read and the changes in the
            // order they happened.
            foreground = nil
            DispatchQueue.main.async { [self] in
                let background = UIApplication.shared.applicationState == .background
                queue.async { [self] in
                    // stop may have canceled this monitor meanwhile.
                    guard watcher === monitor else { return }
                    foreground = !background
                    watcher.start(queue: queue)
                }
            }
            #else
            foreground = true
            watcher.start(queue: queue)
            #endif
        }
    }

    /// Stops watching, so a later `start` begins again.
    public func stop() {
        queue.async { [self] in
            monitor?.cancel()
            monitor = nil
            tokens.forEach { NotificationCenter.default.removeObserver($0) }
            tokens = []
            // A stopped observer cannot see the network change, so nothing may go on counting on the last cost.
            cost = "unknown"
            interfaceName = ""
            push()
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

    private func setForeground(_ now: Bool) {
        // Before the app's state is read, the read that follows sees this change.
        guard let was = foreground, now != was else { return }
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
        guard let sink, let foreground else { return }
        let state: [String: Any] = [
            "low_power": lowPower,
            "foreground": foreground,
            "route_epoch": epoch,
            "network_cost": cost,
            "default_route_interface": interfaceName,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: state), let text = String(data: data, encoding: .utf8) else { return }
        sink(text)
    }
}
