#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import XCTest

/// A loopback HTTP endpoint for fixtures that need a controlled peer.
///
/// The listener binds an OS-assigned port, so two tests never fight over one. The
/// responder and the delay are mutable under a lock: a fixture can serve a quick
/// body while the core starts and then make the next request slow or failing.
final class LoopbackHTTPServer {
    struct Response {
        let status: Int
        let body: String

        init(status: Int = 200, body: String) {
            self.status = status
            self.body = body
        }
    }

    private let lock = NSLock()
    private var responder: (String) -> Response
    private var delay: TimeInterval
    private var listening: Int32 = -1
    private var stopped = false

    let port: UInt16

    init(responder: @escaping (String) -> Response, delay: TimeInterval = 0) throws {
        self.responder = responder
        self.delay = delay

        #if canImport(Darwin)
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        #else
        let descriptor = socket(AF_INET, Int32(bitPattern: SOCK_STREAM.rawValue), 0)
        #endif
        guard descriptor >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        address.sin_port = 0
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(descriptor, 16) == 0 else {
            close(descriptor)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        // A bounded accept lets stop() close the listener without leaving a thread
        // blocked forever in a syscall.
        var timeout = timeval()
        timeout.tv_sec = 0
        timeout.tv_usec = 200_000
        _ = withUnsafePointer(to: &timeout) { pointer in
            setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, pointer, socklen_t(MemoryLayout<timeval>.size))
        }

        var actual = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(descriptor, $0, &length)
            }
        }
        port = UInt16(bigEndian: actual.sin_port)
        listening = descriptor
        DispatchQueue(label: "org.melonarc.test-http", attributes: .concurrent).async { [weak self] in
            self?.serve()
        }
    }

    func setResponder(_ responder: @escaping (String) -> Response) {
        lock.lock()
        self.responder = responder
        lock.unlock()
    }

    func setDelay(_ delay: TimeInterval) {
        lock.lock()
        self.delay = delay
        lock.unlock()
    }

    func stop() {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        stopped = true
        let descriptor = listening
        listening = -1
        lock.unlock()
        if descriptor >= 0 { close(descriptor) }
    }

    deinit {
        stop()
    }

    private func serve() {
        while true {
            lock.lock()
            let descriptor = listening
            let isStopped = stopped
            lock.unlock()
            guard !isStopped, descriptor >= 0 else { return }
            let client = accept(descriptor, nil, nil)
            if client < 0 { continue }
            respond(to: client)
        }
    }

    private func respond(to client: Int32) {
        #if canImport(Darwin)
        var enabled: Int32 = 1
        _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        #endif
        let request = readRequest(client)
        lock.lock()
        let responder = self.responder
        let delay = self.delay
        lock.unlock()
        if delay > 0 { Thread.sleep(forTimeInterval: delay) }

        let answer = responder(request)
        let reason = answer.status == 200 ? "OK" : "Status"
        let header = "HTTP/1.1 \(answer.status) \(reason)\r\n"
            + "Content-Type: text/plain; charset=utf-8\r\n"
            + "Content-Length: \(answer.body.utf8.count)\r\n"
            + "Connection: close\r\n\r\n"
        let payload = Data((header + answer.body).utf8)
        payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < payload.count {
                #if canImport(Darwin)
                let written = write(client, base.advanced(by: offset), payload.count - offset)
                #else
                let written = send(client, base.advanced(by: offset), payload.count - offset, Int32(MSG_NOSIGNAL))
                #endif
                if written <= 0 { break }
                offset += written
            }
        }
        close(client)
    }

    private func readRequest(_ client: Int32) -> String {
        var bytes = [UInt8]()
        var buffer = [UInt8](repeating: 0, count: 2048)
        while bytes.count < 16 * 1024 {
            let count = read(client, &buffer, buffer.count)
            if count <= 0 { break }
            bytes.append(contentsOf: buffer.prefix(count))
            if let text = String(bytes: bytes, encoding: .utf8), text.contains("\r\n\r\n") { break }
        }
        let text = String(bytes: bytes, encoding: .utf8) ?? ""
        return text.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? ""
    }
}

/// A scratch directory that removes itself.
final class TemporaryDirectory {
    let url: URL

    init(_ label: String = "melonarc") throws {
        let base = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        url = base.appendingPathComponent("\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }

    func file(_ name: String) -> URL {
        url.appendingPathComponent(name)
    }

    deinit {
        try? FileManager.default.removeItem(at: url)
    }
}

/// Collects supervisor snapshots from the background queue so a test can wait for a
/// state or a failure reason without racing the next transition.
final class SnapshotRecorder {
    private let lock = NSLock()
    private var snapshots: [CoreSnapshot] = []

    func append(_ snapshot: CoreSnapshot) {
        lock.lock()
        defer { lock.unlock() }
        snapshots.append(snapshot)
    }

    var all: [CoreSnapshot] {
        lock.lock()
        defer { lock.unlock() }
        return snapshots
    }

    func contains(_ state: CoreState) -> Bool {
        all.contains { $0.state == state }
    }

    func containsFailure(_ reason: CoreFailure.Reason) -> Bool {
        all.contains { $0.failure?.reason == reason }
    }

    /// Waits for a condition, polling while pumping the main run loop.
    ///
    /// The supervisor delivers every snapshot on the main queue — that is what the
    /// interface needs — and XCTest runs a synchronous test on the main thread, so a
    /// wait that only sleeps would never see one arrive.
    func wait(until condition: @escaping ([CoreSnapshot]) -> Bool, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition(all) { return true }
            RunLoop.current.run(until: Date().addingTimeInterval(0.05))
        }
        return condition(all)
    }
}
