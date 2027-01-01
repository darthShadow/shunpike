import Foundation
import XCTest

@testable import ShunpikeDevice

/// A path monitor that the test drives. The observer calls it on its queue.
final class FakePathSource: PathSource, @unchecked Sendable {
    var update: (@Sendable (PathState) -> Void)?
    private(set) var startedOn: DispatchQueue?
    private(set) var canceled = false

    func start(queue: DispatchQueue) { startedOn = queue }
    func cancel() { canceled = true }
}

private struct Push: Equatable {
    let sink: Int
    let state: NSDictionary
}

// What the observer made and sent: written on its queue, read after the test has drained it.
private final class Record: @unchecked Sendable {
    var sources: [FakePathSource] = []
    var pushes: [Push] = []
}

private enum Event {
    case start
    case stop
    case report
    case path(PathState)
    /// An update from a monitor that `stop` has canceled, still queued when it did.
    case late
}

// The state the observer should hold, kept from its documented rules.
private struct Reference {
    var sink: Int?
    var epoch = 0
    var cost = "unknown"
    var interfaceName = ""
    var pushes: [Push] = []

    mutating func apply(_ event: Event, at index: Int) {
        switch event {
        case .start:
            // A second start while the observer runs does nothing.
            if sink == nil { sink = index }
        case .stop:
            cost = "unknown"
            interfaceName = ""
            push()
            sink = nil
        case .report:
            epoch += 1
            push()
        case .path(let path):
            guard sink != nil else { return }
            if !path.satisfied {
                cost = "unknown"
                interfaceName = ""
            } else {
                cost = path.expensive || path.constrained ? "metered" : "unmetered"
                interfaceName = path.interfaceName
            }
            epoch += 1
            push()
        case .late:
            break
        }
    }

    private mutating func push() {
        guard let sink else { return }
        // macOS stays in the foreground and reports no low power.
        let state: [String: Any] = [
            "low_power": false,
            "foreground": true,
            "route_epoch": epoch,
            "network_cost": cost,
            "default_route_interface": interfaceName,
        ]
        pushes.append(Push(sink: sink, state: state as NSDictionary))
    }
}

final class PlatformObserverTests: XCTestCase {
    // Every sequence of four callbacks, against the reference.
    func testEverySequenceOfCallbacksMatchesTheReference() {
        let events: [Event] = [
            .start,
            .stop,
            .report,
            .path(PathState(satisfied: true, expensive: false, constrained: false, interfaceName: "en0")),
            .path(PathState(satisfied: true, expensive: true, constrained: false, interfaceName: "pdp_ip0")),
            .path(PathState(satisfied: true, expensive: false, constrained: true, interfaceName: "en1")),
            .path(PathState(satisfied: false, expensive: false, constrained: false, interfaceName: "en2")),
            .late,
        ]
        let n = events.count
        for number in 0..<(n * n * n * n) {
            let sequence = [number / (n * n * n), number / (n * n) % n, number / n % n, number % n].map { events[$0] }
            if let failure = run(sequence) {
                XCTFail("\(sequence): \(failure)")
                return
            }
        }
    }

    // Returns what went against the reference, or nil.
    private func run(_ sequence: [Event]) -> String? {
        let record = Record()
        let observer = PlatformObserver(pathSource: {
            let source = FakePathSource()
            record.sources.append(source)
            return source
        })
        var reference = Reference()
        let late = PathState(satisfied: true, expensive: true, constrained: false, interfaceName: "late0")
        for (index, event) in sequence.enumerated() {
            switch event {
            case .start:
                observer.start { text in
                    let state = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? NSDictionary
                    record.pushes.append(Push(sink: index, state: state ?? [:]))
                }
            case .stop:
                observer.stop()
            case .report:
                observer.reportNetworkChange()
            case .path(let path):
                observer.queue.sync { record.sources.last(where: { !$0.canceled })?.update?(path) }
            case .late:
                observer.queue.sync { record.sources.last(where: { $0.canceled })?.update?(late) }
            }
            observer.queue.sync {}
            reference.apply(event, at: index)
            if record.pushes != reference.pushes {
                return "after step \(index) it sent \(record.pushes), not \(reference.pushes)"
            }
        }
        if !record.sources.allSatisfy({ $0.startedOn === observer.queue }) {
            return "a monitor was not started on the observer's queue"
        }
        return nil
    }
}
