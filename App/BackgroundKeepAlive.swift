import AVFoundation
import Foundation
import UIKit

private enum KeepAliveAudioError: LocalizedError {
    case formatUnavailable

    var errorDescription: String? {
        "Unable to create the silent audio format"
    }
}

/// Keeps the app alive while the in-process SOCKS5 proxy is running.
///
/// Two mechanisms work together:
/// - A silent, looping `AVAudioEngine` graph on a `.playback` session with
///   `.mixWithOthers`. With the `audio` background mode this keeps the app
///   scheduled when the user switches away, without interrupting music from
///   other apps.
/// - A `UIApplication` background task that bridges the transition into the
///   background and is renewed while audio is rendering. When the user has
///   disabled silent audio, the background task still gives the proxy a short
///   grace period instead of letting it suspend immediately.
///
/// The manager is main-actor isolated and idempotent. It is active only while
/// the proxy runs: `start(audioEnabled:)` when the engine starts,
/// `setAudioEnabled(_:)` when the preference changes, and `stop()` when the
/// engine stops.
@MainActor
final class BackgroundKeepAlive {
    private static let backgroundTaskName = "zapret.proxy.keepalive"
    private static let maxAutomaticRetries = 3
    private static let audioRestartCooldown: TimeInterval = 1.0
    private static let sampleRate: Double = 22_050
    private static let bufferFrameCount: AVAudioFrameCount = 22_050

    /// True between `start(audioEnabled:)` and `stop()`.
    private(set) var isActive = false
    /// Silent audio is part of the keep-alive strategy.
    private(set) var isAudioEnabled = false
    /// The silent audio graph is currently running.
    private(set) var isAudioRunning = false

    private var engine: AVAudioEngine?
    private var player: AVAudioPlayerNode?
    private var didActivateSession = false

    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    private var backgroundTaskGeneration = 0
    private var backgroundTaskStartedAt = Date.distantPast

    private var observers: [NSObjectProtocol] = []
    private var audioRestartTask: Task<Void, Never>?
    private var audioFailureCount = 0
    private var lastAudioStart = Date.distantPast

    // MARK: - Public API

    /// Starts keeping the app alive. Safe to call repeatedly.
    ///
    /// The background task is always used while the proxy runs; `audioEnabled`
    /// controls whether the silent audio graph is also running.
    func start(audioEnabled: Bool) {
        if isActive {
            setAudioEnabled(audioEnabled)
            if backgroundTask == .invalid {
                refreshBackgroundTask()
            }
            return
        }

        isActive = true
        isAudioEnabled = audioEnabled
        audioFailureCount = 0
        observe()

        refreshBackgroundTask()
        if audioEnabled {
            startAudio()
        }
        Log.write("keepalive: started (audio=\(audioEnabled ? "on" : "off"))")
    }

    /// Stops all keep-alive activity. Safe to call repeatedly.
    func stop() {
        let wasActive = isActive
        isActive = false
        isAudioEnabled = false
        removeObservers()
        stopAudio(deactivateSession: true)
        endBackgroundTask()
        backgroundTaskGeneration &+= 1
        audioFailureCount = 0
        if wasActive {
            Log.write("keepalive: stopped")
        }
    }

    /// Enables or disables the silent audio loop while keep-alive is active.
    /// The background task stays in place either way.
    func setAudioEnabled(_ enabled: Bool) {
        guard isActive, isAudioEnabled != enabled else { return }
        isAudioEnabled = enabled

        if enabled {
            audioFailureCount = 0
            startAudio()
        } else {
            stopAudio(deactivateSession: true)
        }
        Log.write("keepalive: audio \(enabled ? "enabled" : "disabled")")
    }

    // MARK: - Silent audio

    private func startAudio() {
        guard isActive, isAudioEnabled, !isAudioRunning else { return }
        teardownAudioGraph(deactivateSession: false)

        let session = AVAudioSession.sharedInstance()
        do {
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            didActivateSession = true

            let frameCount = Self.bufferFrameCount
            guard let format = AVAudioFormat(standardFormatWithSampleRate: Self.sampleRate, channels: 1),
                  let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: frameCount) else {
                throw KeepAliveAudioError.formatUnavailable
            }
            buffer.frameLength = frameCount
            guard let samples = buffer.floatChannelData?[0] else {
                throw KeepAliveAudioError.formatUnavailable
            }
            samples.update(repeating: 0, count: Int(frameCount))

            let engine = AVAudioEngine()
            let player = AVAudioPlayerNode()
            engine.attach(player)
            engine.connect(player, to: engine.mainMixerNode, format: format)
            // Zero gain is still rendered by the graph, so the audio session
            // (and with it the app's background execution) stays live while
            // other apps' audio keeps playing thanks to `.mixWithOthers`.
            player.volume = 0
            engine.prepare()
            do {
                try engine.start()
            } catch {
                engine.stop()
                throw error
            }
            player.scheduleBuffer(buffer, at: nil, options: .loops)
            player.play()

            self.engine = engine
            self.player = player
            isAudioRunning = true
            audioFailureCount = 0
            lastAudioStart = Date()
            Log.write("keepalive: audio started")
        } catch {
            teardownAudioGraph(deactivateSession: true)
            handleAudioFailure(error)
        }
    }

    private var isAudioHealthy: Bool {
        guard isAudioRunning, let engine = engine, let player = player else { return false }
        return engine.isRunning && player.isPlaying
    }

    private func stopAudio(deactivateSession: Bool) {
        audioRestartTask?.cancel()
        audioRestartTask = nil
        let wasRunning = isAudioRunning
        teardownAudioGraph(deactivateSession: deactivateSession)
        if deactivateSession {
            audioFailureCount = 0
        }
        if wasRunning, deactivateSession {
            Log.write("keepalive: audio stopped")
        }
    }

    private func teardownAudioGraph(deactivateSession: Bool) {
        if let player = player {
            player.stop()
        }
        if let engine = engine {
            if engine.isRunning {
                engine.stop()
            }
            engine.reset()
        }
        player = nil
        engine = nil
        isAudioRunning = false

        if deactivateSession, didActivateSession {
            didActivateSession = false
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }

    private func handleAudioFailure(_ error: Error) {
        audioFailureCount += 1
        Log.write("keepalive: audio failed (attempt \(audioFailureCount)): \(error.localizedDescription)")
        guard isActive, isAudioEnabled, audioFailureCount <= Self.maxAutomaticRetries else {
            Log.write("keepalive: audio unavailable after \(Self.maxAutomaticRetries) retries; will retry when app becomes active")
            return
        }
        let milliseconds: Int
        switch audioFailureCount {
        case 1: milliseconds = 1_000
        case 2: milliseconds = 2_000
        default: milliseconds = 4_000
        }
        scheduleAudioRestart(reason: "retry \(audioFailureCount)", delay: .milliseconds(milliseconds))
    }

    /// Coalesces bursts of audio notifications (configuration changes often
    /// arrive in groups) into a single delayed restart.
    private func scheduleAudioRestart(reason: String, delay: Duration) {
        guard isActive, isAudioEnabled else { return }
        guard audioFailureCount <= Self.maxAutomaticRetries else { return }
        audioRestartTask?.cancel()
        audioRestartTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self = self else { return }
            guard self.isActive, self.isAudioEnabled else { return }
            self.audioRestartTask = nil
            Log.write("keepalive: restarting audio (\(reason))")
            self.teardownAudioGraph(deactivateSession: false)
            self.startAudio()
        }
    }

    // MARK: - Notifications

    private func observe() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default

        observers.append(center.addObserver(
            forName: AVAudioSession.interruptionNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let typeRaw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt
            let optionsRaw = note.userInfo?[AVAudioSessionInterruptionOptionKey] as? UInt
            Task { @MainActor in
                self?.handleInterruption(typeRaw: typeRaw, optionsRaw: optionsRaw)
            }
        })

        observers.append(center.addObserver(
            forName: AVAudioSession.mediaServicesWereResetNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleMediaServicesReset()
            }
        })

        observers.append(center.addObserver(
            forName: .AVAudioEngineConfigurationChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let changedEngineID = (note.object as? NSObject).map { ObjectIdentifier($0) }
            Task { @MainActor in
                self?.handleConfigurationChange(changedEngineID: changedEngineID)
            }
        })

        observers.append(center.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.appDidBecomeActive()
            }
        })

        observers.append(center.addObserver(
            forName: UIApplication.willResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.appWillResignActive()
            }
        })
    }

    private func removeObservers() {
        let center = NotificationCenter.default
        observers.forEach { center.removeObserver($0) }
        observers.removeAll()
    }

    private func handleInterruption(typeRaw: UInt?, optionsRaw: UInt?) {
        guard isActive, isAudioEnabled,
              let typeRaw = typeRaw,
              let type = AVAudioSession.InterruptionType(rawValue: typeRaw) else { return }

        switch type {
        case .began:
            Log.write("keepalive: audio interruption began")
            audioRestartTask?.cancel()
            audioRestartTask = nil
            teardownAudioGraph(deactivateSession: false)
            // The system has already deactivated our session until the
            // interruption ends.
            didActivateSession = false

        case .ended:
            let options = optionsRaw.map { AVAudioSession.InterruptionOptions(rawValue: $0) } ?? []
            let hint = options.contains(.shouldResume) ? "" : " (without resume hint)"
            Log.write("keepalive: audio interruption ended\(hint)")
            audioFailureCount = 0
            scheduleAudioRestart(reason: "interruption ended", delay: .milliseconds(300))

        @unknown default:
            break
        }
    }

    private func handleMediaServicesReset() {
        guard isActive, isAudioEnabled else { return }
        Log.write("keepalive: media services reset")
        audioRestartTask?.cancel()
        audioRestartTask = nil
        didActivateSession = false
        teardownAudioGraph(deactivateSession: false)
        audioFailureCount = 0
        scheduleAudioRestart(reason: "media services reset", delay: .milliseconds(300))
    }

    private func handleConfigurationChange(changedEngineID: ObjectIdentifier?) {
        // Ignore notifications from engines that have already been torn down
        // or replaced; reacting to those would cause restart loops.
        guard isActive, isAudioEnabled, let engine = engine else { return }
        if let changedEngineID = changedEngineID, changedEngineID != ObjectIdentifier(engine) {
            return
        }
        // One pending restart is enough; a burst of these notifications must
        // not keep postponing or repeating the rebuild.
        guard audioRestartTask == nil else { return }

        let sinceStart = Date().timeIntervalSince(lastAudioStart)
        if sinceStart < Self.audioRestartCooldown {
            if isAudioHealthy {
                Log.write("keepalive: ignoring configuration change right after audio start")
                return
            }
            let remaining = Int((Self.audioRestartCooldown - sinceStart) * 1_000) + 50
            scheduleAudioRestart(reason: "configuration change", delay: .milliseconds(remaining))
            return
        }
        Log.write("keepalive: audio configuration changed")
        scheduleAudioRestart(reason: "configuration change", delay: .milliseconds(300))
    }

    private func appDidBecomeActive() {
        guard isActive else { return }
        audioFailureCount = 0
        refreshBackgroundTask()
        guard isAudioEnabled, !isAudioHealthy else { return }
        scheduleAudioRestart(reason: "app became active", delay: .milliseconds(150))
    }

    private func appWillResignActive() {
        guard isActive else { return }
        refreshBackgroundTask()
        guard isAudioEnabled, !isAudioHealthy else { return }
        audioFailureCount = 0
        scheduleAudioRestart(reason: "will resign active", delay: .milliseconds(150))
    }

    // MARK: - Background task

    private func refreshBackgroundTask() {
        guard isActive else { return }
        endBackgroundTask()
        backgroundTaskGeneration &+= 1
        let generation = backgroundTaskGeneration
        let task = UIApplication.shared.beginBackgroundTask(withName: Self.backgroundTaskName) { [weak self] in
            Task { @MainActor in
                self?.backgroundTaskExpired(generation: generation)
            }
        }
        backgroundTask = task
        backgroundTaskStartedAt = Date()
        if task == .invalid {
            Log.write("keepalive: background task unavailable")
        }
    }

    private func endBackgroundTask() {
        let task = backgroundTask
        backgroundTask = .invalid
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
    }

    private func backgroundTaskExpired(generation: Int) {
        // Ignore stale handlers: the task may have been ended and replaced
        // by an explicit refresh while this notification was in flight.
        guard isActive, generation == backgroundTaskGeneration else { return }
        let expired = backgroundTask
        backgroundTask = .invalid
        if expired != .invalid {
            UIApplication.shared.endBackgroundTask(expired)
        }
        let audioRunning = isAudioRunning
        Log.write("keepalive: background task expired (audio=\(audioRunning ? "on" : "off"))")
        // While the silent audio graph is rendering, iOS keeps the app alive
        // in the background; renew the bridging task. Without audio, respect
        // the expiration and let iOS suspend the app until the user returns.
        // Skip renewal if the system expired the task almost immediately,
        // which would otherwise turn into a tight begin/expire loop.
        if audioRunning {
            let lifetime = Date().timeIntervalSince(backgroundTaskStartedAt)
            if lifetime >= 5 {
                refreshBackgroundTask()
            } else {
                Log.write("keepalive: background task expired immediately, not renewing")
            }
        }
    }
}
