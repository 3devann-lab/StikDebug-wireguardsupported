//
//  WireGuardServer.swift
//  StikDebug
//

import Darwin
import EMProxy
import Foundation
import UIKit

final class WireGuardServer {
    static let shared = WireGuardServer()

    static let bindAddress = "127.0.0.1:51820"
    static let tunnelAddress = "10.7.0.10"
    static let appStoreURL = URL(string: "https://apps.apple.com/app/wireguard/id1441195209")!

    enum State: Equatable {
        case stopped
        case running
        case portTaken
        case failed(Int32)
    }

    private let queue = DispatchQueue(label: "com.stik.wireguardServer")
    private var retryTimer: DispatchSourceTimer?
    private var observers: [NSObjectProtocol] = []
    private(set) var state: State = .stopped

    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: UserDefaults.Keys.builtInWireGuardServer)
    }

    private init() {
        set_log_callback { level, message in
            guard let message else { return true }
            let text = "[WireGuard] \(String(cString: message))"
            switch level {
            case 3: LogManager.shared.addErrorLog(text)
            case 2: LogManager.shared.addDebugLog(text)
            default: break
            }
            return true
        }
    }

    func begin() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.willEnterForegroundNotification,
                                            object: nil, queue: .main) { _ in
            WireGuardServer.shared.start()
        })
        observers.append(center.addObserver(forName: UIApplication.didEnterBackgroundNotification,
                                            object: nil, queue: .main) { _ in
            WireGuardServer.shared.backgroundUpdate()
        })
        start()
    }

    func start() {
        guard Self.isEnabled else {
            stop()
            return
        }
        queue.async { self.startLocked() }
    }

    func stop() {
        queue.async {
            self.cancelRetry()
            guard self.state == .running else {
                self.state = .stopped
                return
            }
            _ = stop_emotional_damage()
            self.state = .stopped
            LogManager.shared.addInfoLog("WireGuard server stopped")
        }
    }

    func settingDidChange() {
        Self.isEnabled ? start() : stop()
    }

    func currentState() -> State {
        queue.sync { state }
    }

    private func backgroundUpdate() {
        let keepRunning = TunnelManager.shared.isConnected || TunnelManager.shared.isStarting
        guard !keepRunning else { return }
        let application = UIApplication.shared
        var task = UIBackgroundTaskIdentifier.invalid
        task = application.beginBackgroundTask(withName: "WireGuard port") {
            application.endBackgroundTask(task)
        }
        queue.async {
            self.cancelRetry()
            if self.state == .running {
                _ = stop_emotional_damage()
                LogManager.shared.addInfoLog("WireGuard server released the port in the background")
            }
            self.state = .stopped
            DispatchQueue.main.async { application.endBackgroundTask(task) }
        }
    }

    private func startLocked() {
        guard state != .running else { return }
        let result = start_emotional_damage(Self.bindAddress)
        switch result {
        case 0:
            cancelRetry()
            state = .running
            LogManager.shared.addInfoLog("WireGuard server listening on \(Self.bindAddress)")
        case -4:
            if state != .portTaken {
                LogManager.shared.addWarningLog("WireGuard port is held by another app (SideStore, SideInstaller or siboot); retrying")
            }
            state = .portTaken
            scheduleRetry()
        default:
            state = .failed(result)
            LogManager.shared.addErrorLog("WireGuard server failed to start (code \(result))")
        }
    }

    private func scheduleRetry() {
        guard retryTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 3, repeating: 3)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            DispatchQueue.main.async {
                guard UIApplication.shared.applicationState != .background else { return }
                self.queue.async { self.startLocked() }
            }
        }
        retryTimer = timer
        timer.resume()
    }

    private func cancelRetry() {
        retryTimer?.cancel()
        retryTimer = nil
    }

    static func configFileURL() -> URL? {
        Bundle.main.url(forResource: "Loopback", withExtension: "conf")
    }

    static func isWireGuardTunnelUp() -> Bool {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { return false }
        defer { freeifaddrs(first) }
        var current = first
        while let interface = current {
            defer { current = interface.pointee.ifa_next }
            guard String(cString: interface.pointee.ifa_name).hasPrefix("utun"),
                  interface.pointee.ifa_flags & UInt32(IFF_UP) != 0,
                  let address = interface.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            if String(cString: host) == tunnelAddress { return true }
        }
        return false
    }
}
