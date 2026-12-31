import AppKit
import SwiftUI
import Foundation

// MARK: - Models

enum ProcessCategory: String {
    case orphanMCP
    case highCPU
}

struct ProcessItem: Identifiable, Hashable {
    let id: Int32
    let pid: Int32
    let ppid: Int32
    let cpu: Double
    let rssMB: Double
    let elapsed: String
    let command: String
    let displayName: String
    let category: ProcessCategory
}

struct ScanResult: Equatable {
    var orphans: [ProcessItem] = []
    var highCPU: [ProcessItem] = []
    var timestamp: Date = Date()
}

// MARK: - Preferences

final class Preferences {
    static let shared = Preferences()
    private let defaults = UserDefaults.standard

    private enum Keys {
        static let autoScan = "pg.autoScan"
        static let autoCleanOrphans = "pg.autoCleanOrphans"
    }

    var autoScan: Bool {
        get {
            if defaults.object(forKey: Keys.autoScan) == nil { return true }
            return defaults.bool(forKey: Keys.autoScan)
        }
        set { defaults.set(newValue, forKey: Keys.autoScan) }
    }

    var autoCleanOrphans: Bool {
        get { defaults.bool(forKey: Keys.autoCleanOrphans) }
        set { defaults.set(newValue, forKey: Keys.autoCleanOrphans) }
    }
}

// MARK: - Formatting

enum Fmt {
    static func memory(_ mb: Double) -> String {
        mb >= 1024 ? String(format: "%.1f ГБ", mb / 1024) : "\(Int(mb.rounded())) МБ"
    }
}

// MARK: - Scanner

final class ProcessScanner {
    static let cpuThreshold: Double = 50.0

    // Процессы, которые должны жить под launchd / в фоне и не считаются «осиротевшими»
    private static let protectedSubstrings: [String] = [
        "bridge-service.mjs",
        "bridge-watchdog.mjs",
        "figma_agent",
        "ProcessGuard.app",
        "ProcessGuard"
    ]

    // Системные и базовые GUI-процессы, которые исключаем из списка высокой нагрузки
    private static let systemExcludedNames: Set<String> = [
        "kernel_task",
        "launchd",
        "WindowServer",
        "loginwindow",
        "coreaudiod",
        "distnoted",
        "cfprefsd",
        "SystemUIServer",
        "Dock",
        "Finder",
        "ControlCenter",
        "ProcessGuard"
    ]

    // Сигнатуры MCP / dev-серверов, которые при PPID=1 почти наверняка осиротели
    private static let mcpSignatures: [String] = [
        "open-figma-mcp",
        "mcp-server.mjs",
        "illustrator-mcp",
        "ableton-mcp",
        "chrome-devtools-mcp",
        "daemon-cli.mjs",
        "modelcontextprotocol",
        "mcp-stdio-guard",
        "node_modules/.bin/mcp",
        "@modelcontextprotocol"
    ]

    static func scan(threshold: Double = cpuThreshold) -> ScanResult {
        let myPID = ProcessInfo.processInfo.processIdentifier
        let output = runCommand("/bin/ps", ["-axo", "pid=,ppid=,pcpu=,rss=,etime=,user=,command="])
        let currentUser = NSUserName()

        var orphans: [ProcessItem] = []
        var highCPU: [ProcessItem] = []

        for rawLine in output.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            let parts = splitLeadingFields(line, count: 6)
            guard parts.count == 7 else { continue }

            guard let pid = Int32(parts[0]),
                  let ppid = Int32(parts[1]) else { continue }
            if pid == myPID { continue }

            let cpu = Double(parts[2].replacingOccurrences(of: ",", with: ".")) ?? 0.0
            let rssKB = Double(parts[3]) ?? 0.0
            let rssMB = rssKB / 1024.0
            let elapsed = parts[4]
            let user = parts[5]
            let command = parts[6]

            guard user == currentUser else { continue }
            if protectedSubstrings.contains(where: { command.contains($0) }) {
                continue
            }

            let shortName = deriveDisplayName(from: command)
            let isOrphanMCP = (ppid == 1) && isMCPLike(command)

            if isOrphanMCP {
                orphans.append(ProcessItem(
                    id: pid,
                    pid: pid,
                    ppid: ppid,
                    cpu: cpu,
                    rssMB: rssMB,
                    elapsed: elapsed,
                    command: command,
                    displayName: shortName,
                    category: .orphanMCP
                ))
            } else if cpu >= threshold && !systemExcludedNames.contains(shortName) {
                highCPU.append(ProcessItem(
                    id: pid,
                    pid: pid,
                    ppid: ppid,
                    cpu: cpu,
                    rssMB: rssMB,
                    elapsed: elapsed,
                    command: command,
                    displayName: shortName,
                    category: .highCPU
                ))
            }
        }

        orphans.sort { $0.cpu != $1.cpu ? $0.cpu > $1.cpu : $0.rssMB > $1.rssMB }
        highCPU.sort { $0.cpu > $1.cpu }

        return ScanResult(orphans: orphans, highCPU: highCPU, timestamp: Date())
    }

    static func terminate(pid: Int32, completion: @escaping (Bool) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let result = kill(pid, SIGTERM)
            if result != 0 && errno == ESRCH {
                DispatchQueue.main.async { completion(true) }
                return
            }

            for _ in 0..<12 {
                usleep(100_000)
                if kill(pid, 0) != 0 && errno == ESRCH {
                    DispatchQueue.main.async { completion(true) }
                    return
                }
            }

            _ = kill(pid, SIGKILL)
            usleep(150_000)
            let dead = (kill(pid, 0) != 0 && errno == ESRCH)
            DispatchQueue.main.async { completion(dead) }
        }
    }

    static func terminateAll(_ items: [ProcessItem], completion: @escaping (Int) -> Void) {
        let group = DispatchGroup()
        var killedCount = 0
        let lock = NSLock()

        for item in items {
            group.enter()
            terminate(pid: item.pid) { ok in
                if ok {
                    lock.lock()
                    killedCount += 1
                    lock.unlock()
                }
                group.leave()
            }
        }

        group.notify(queue: .main) {
            completion(killedCount)
        }
    }

    private static func isMCPLike(_ command: String) -> Bool {
        let lower = command.lowercased()
        return mcpSignatures.contains(where: { lower.contains($0) })
    }

    private static func deriveDisplayName(from command: String) -> String {
        if command.contains("open-figma-mcp") { return "open-figma-mcp" }
        if command.contains("mcp-server.mjs") { return "figma-bridge (mcp-server)" }
        if command.contains("illustrator-mcp") { return "illustrator-mcp" }
        if command.contains("ableton-mcp") { return "ableton-mcp" }
        if command.contains("chrome-devtools-mcp") { return "chrome-devtools-mcp" }
        if command.contains("daemon-cli.mjs") { return "open-design (daemon)" }

        let firstToken = command.split(separator: " ").first.map(String.init) ?? command
        return URL(fileURLWithPath: firstToken).lastPathComponent
    }

    private static func splitLeadingFields(_ s: String, count: Int) -> [String] {
        var result: [String] = []
        var idx = s.startIndex

        for _ in 0..<count {
            while idx < s.endIndex && s[idx].isWhitespace {
                idx = s.index(after: idx)
            }
            guard idx < s.endIndex else { return result }
            let start = idx
            while idx < s.endIndex && !s[idx].isWhitespace {
                idx = s.index(after: idx)
            }
            result.append(String(s[start..<idx]))
        }

        while idx < s.endIndex && s[idx].isWhitespace {
            idx = s.index(after: idx)
        }
        result.append(idx < s.endIndex ? String(s[idx...]) : "")
        return result
    }

    private static func runCommand(_ path: String, _ args: [String]) -> String {
        let task = Process()
        let pipe = Pipe()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = args
        task.standardOutput = pipe
        task.standardError = Pipe()

        do {
            try task.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }
}

// MARK: - ViewModel

@MainActor
final class GuardModel: ObservableObject {
    @Published var scan = ScanResult()
    @Published var busy = false
    @Published var totalCleaned = 0
    @Published var autoScan: Bool = Preferences.shared.autoScan {
        didSet {
            Preferences.shared.autoScan = autoScan
            onTimerSettingChanged?()
        }
    }
    @Published var autoClean: Bool = Preferences.shared.autoCleanOrphans {
        didSet {
            Preferences.shared.autoCleanOrphans = autoClean
            if autoClean { refresh() }
        }
    }

    var onDataUpdated: (() -> Void)?
    var onTimerSettingChanged: (() -> Void)?
    var onQuit: (() -> Void)?
    var onRequestKill: ((ProcessItem) -> Void)?
    var onRequestKillAll: (([ProcessItem]) -> Void)?

    private var isScanning = false

    func refresh() {
        guard !isScanning else { return }
        isScanning = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = ProcessScanner.scan()
            DispatchQueue.main.async {
                guard let self = self else { return }

                if self.autoClean && !result.orphans.isEmpty {
                    self.busy = true
                    ProcessScanner.terminateAll(result.orphans) { [weak self] killed in
                        guard let self = self else { return }
                        self.totalCleaned += killed
                        let fresh = ProcessScanner.scan()
                        self.scan = fresh
                        self.busy = false
                        self.isScanning = false
                        self.onDataUpdated?()
                    }
                    return
                }

                self.scan = result
                self.isScanning = false
                self.onDataUpdated?()
            }
        }
    }
}

// MARK: - SwiftUI Panel (в стиле «Локалок»)

struct PanelView: View {
    static let width: CGFloat = 400
    @ObservedObject var model: GuardModel

    var body: some View {
        let orphans = model.scan.orphans
        let highCPU = model.scan.highCPU
        let totalIssues = orphans.count + highCPU.count

        VStack(alignment: .leading, spacing: 0) {
            // Шапка (как в «Локалках»)
            HStack(spacing: 6) {
                Text("Process Guard")
                    .font(.system(size: 13, weight: .semibold))
                Text("\(totalIssues)")
                    .font(.system(size: 13))
                    .foregroundStyle(totalIssues == 0 ? AnyShapeStyle(.secondary) : AnyShapeStyle(orphans.isEmpty ? Color.orange : Color.red))
                    .monospacedDigit()
                Spacer()
                if model.busy {
                    ProgressView().controlSize(.small)
                }
                IconButton(symbol: "arrow.clockwise", help: "Обновить") {
                    model.refresh()
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 8)

            // Осиротевшие MCP / dev-процессы
            if orphans.isEmpty && highCPU.isEmpty {
                HStack(spacing: 6) {
                    Spacer()
                    Image(systemName: "checkmark.circle")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Text(model.totalCleaned > 0 ? "Всё чисто · очищено \(model.totalCleaned)" : "Всё чисто")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.vertical, 18)
            } else {
                if !orphans.isEmpty {
                    Text("Осиротевшие MCP / dev (PPID = 1)")
                        .font(.system(size: 12, weight: .semibold))
                        .padding(.horizontal, 14)
                        .padding(.top, 4)
                        .padding(.bottom, 4)

                    let orphanRows = VStack(spacing: 0) {
                        ForEach(orphans) { item in
                            ProcessRow(item: item) { model.onRequestKill?(item) }
                        }
                    }
                    if orphans.count <= 6 {
                        orphanRows
                    } else {
                        ScrollView { orphanRows }
                            .frame(height: 6 * ProcessRow.height)
                    }

                    HStack(spacing: 8) {
                        Button("Очистить все (\(orphans.count))") {
                            model.onRequestKillAll?(orphans)
                        }
                        .disabled(model.busy)
                        Spacer()
                    }
                    .controlSize(.small)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                }

                // Высокая нагрузка CPU
                if !highCPU.isEmpty {
                    if !orphans.isEmpty { Divider() }
                    Text("Высокая нагрузка CPU (≥ 50%)")
                        .font(.system(size: 12, weight: .semibold))
                        .padding(.horizontal, 14)
                        .padding(.top, orphans.isEmpty ? 4 : 10)
                        .padding(.bottom, 4)

                    let cpuRows = VStack(spacing: 0) {
                        ForEach(highCPU) { item in
                            ProcessRow(item: item) { model.onRequestKill?(item) }
                        }
                    }
                    if highCPU.count <= 6 {
                        cpuRows
                    } else {
                        ScrollView { cpuRows }
                            .frame(height: 6 * ProcessRow.height)
                    }
                    Spacer().frame(height: 6)
                }
            }

            Divider()

            // Футер
            HStack(spacing: 12) {
                Toggle("Автоскан 30 с", isOn: $model.autoScan)
                    .toggleStyle(.checkbox)
                    .controlSize(.small)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Toggle("Автоочистка PPID=1", isOn: $model.autoClean)
                    .toggleStyle(.checkbox)
                    .controlSize(.small)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .help("Автоматически завершать только осиротевшие MCP/dev-процессы (PPID=1).")
                Spacer()
                Button("Выйти") {
                    model.onQuit?()
                }
                .buttonStyle(.plain)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
        }
        .frame(width: Self.width)
        .background(VisualEffectBackground())
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75)
        )
    }
}

struct ProcessRow: View {
    static let height: CGFloat = 46
    let item: ProcessItem
    let onStop: () -> Void
    @State private var hover = false

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.displayName)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(details)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 6)
            IconButton(symbol: "stop.circle", help: "Завершить процесс", role: .destructive, action: onStop)
        }
        .padding(.horizontal, 14)
        .frame(height: Self.height)
        .background(hover ? Color.primary.opacity(0.06) : .clear)
        .onHover { hover = $0 }
        .help(item.command)
    }

    private var details: String {
        var parts = [
            "PID \(item.pid)",
            "CPU \(String(format: "%.0f%%", item.cpu))",
            Fmt.memory(item.rssMB),
            item.elapsed
        ]
        if item.category == .orphanMCP {
            parts.append("PPID=1")
        }
        return parts.joined(separator: " · ")
    }
}

struct IconButton: View {
    let symbol: String
    let help: String
    var role: ButtonRole? = nil
    let action: () -> Void
    @State private var hover = false

    var body: some View {
        Button(role: role, action: action) {
            Image(systemName: symbol)
                .font(.system(size: 13))
                .frame(width: 26, height: 24)
                .foregroundStyle(role == .destructive && hover ? Color.red : Color.secondary)
                .background(RoundedRectangle(cornerRadius: 6).fill(hover ? Color.primary.opacity(0.08) : .clear))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
        .help(help)
        .accessibilityLabel(help)
    }
}

struct VisualEffectBackground: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .menu
        view.blendingMode = .behindWindow
        view.state = .active
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {}
}

// MARK: - Статичная плавающая панель (не уезжает за границы экрана при автоскрытии меню-бара)

final class FloatingPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    init() {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: PanelView.width, height: 140),
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered,
            defer: false
        )
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        level = .statusBar
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        isMovable = false
        hidesOnDeactivate = false
    }

    override func cancelOperation(_ sender: Any?) {
        orderOut(nil)
    }
}

// MARK: - AppDelegate

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let panel = FloatingPanel()
    private let model = GuardModel()
    private var hostingView: NSHostingView<PanelView>!
    private var scanTimer: Timer?
    private var outsideClickMonitor: Any?
    private var escapeKeyMonitor: Any?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.imagePosition = .imageLeading
            button.refusesFirstResponder = true
            button.focusRingType = .none
            button.setButtonType(.momentaryPushIn)
            button.target = self
            button.action = #selector(togglePanel)
        }

        hostingView = NSHostingView(rootView: PanelView(model: model))
        hostingView.wantsLayer = true
        hostingView.layer?.backgroundColor = NSColor.clear.cgColor
        panel.contentView = hostingView

        model.onDataUpdated = { [weak self] in
            self?.updateStatusButton()
            if self?.panel.isVisible == true {
                self?.resizeAndPositionPanel(keepCurrentOrigin: true)
            }
        }
        model.onTimerSettingChanged = { [weak self] in
            self?.configureTimer()
        }
        model.onRequestKill = { [weak self] item in
            self?.confirmAndKill(item)
        }
        model.onRequestKillAll = { [weak self] items in
            self?.confirmAndKillAll(items)
        }
        model.onQuit = { NSApp.terminate(nil) }

        escapeKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            if event.keyCode == 53, self?.panel.isVisible == true {
                self?.hidePanel()
                return nil
            }
            return event
        }

        updateStatusButton()
        model.refresh()
        configureTimer()
    }

    private func configureTimer() {
        scanTimer?.invalidate()
        scanTimer = nil
        guard model.autoScan else { return }
        scanTimer = Timer.scheduledTimer(withTimeInterval: 30.0, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.model.refresh() }
        }
    }

    private func updateStatusButton() {
        guard let button = statusItem.button else { return }
        let orphanCount = model.scan.orphans.count
        let highCount = model.scan.highCPU.count
        let total = orphanCount + highCount

        button.highlight(false)
        button.state = .off

        if total == 0 {
            let sym = NSImage(systemSymbolName: "waveform.path.ecg", accessibilityDescription: "Process Guard")
            sym?.isTemplate = true
            button.image = sym
            button.contentTintColor = nil
            button.title = ""
        } else {
            let symbolName = orphanCount > 0 ? "exclamationmark.triangle.fill" : "flame.fill"
            let color: NSColor = orphanCount > 0 ? .systemRed : .systemOrange
            let config = NSImage.SymbolConfiguration(paletteColors: [color])
            let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "Проблемы")?.withSymbolConfiguration(config)
            img?.isTemplate = false
            button.image = img
            button.contentTintColor = color
            button.title = " \(total)"
        }
    }

    @objc private func togglePanel() {
        if panel.isVisible {
            hidePanel()
        } else {
            showPanel()
        }
    }

    private func showPanel() {
        statusItem.button?.highlight(false)
        model.refresh()
        resizeAndPositionPanel(keepCurrentOrigin: false)
        panel.makeKeyAndOrderFront(nil)
        startOutsideClickMonitor()
    }

    private func hidePanel() {
        panel.orderOut(nil)
        statusItem.button?.highlight(false)
        statusItem.button?.state = .off
        stopOutsideClickMonitor()
    }

    /// Статичное позиционирование строго внутри `visibleFrame` активного экрана —
    /// окно никогда не уходит за границы экрана даже при автоскрытии строки меню.
    private func resizeAndPositionPanel(keepCurrentOrigin: Bool) {
        hostingView.layoutSubtreeIfNeeded()
        let fitting = hostingView.fittingSize
        let size = NSSize(width: PanelView.width, height: max(110, ceil(fitting.height)))

        let anchorRect: NSRect = {
            if let btn = statusItem.button, let win = btn.window {
                return win.convertToScreen(btn.convert(btn.bounds, to: nil))
            }
            return .zero
        }()

        let screen = NSScreen.screens.first(where: { $0.frame.contains(CGPoint(x: anchorRect.midX, y: anchorRect.midY)) })
            ?? NSScreen.main
            ?? NSScreen.screens.first

        guard let visible = screen?.visibleFrame else {
            panel.setContentSize(size)
            return
        }

        let margin: CGFloat = 10
        var originX: CGFloat
        var topY: CGFloat

        if keepCurrentOrigin && panel.isVisible {
            originX = panel.frame.origin.x
            topY = panel.frame.maxY
        } else {
            // Центрируем под иконкой, если она в видимой зоне, иначе — в правом верхнем углу экрана
            if anchorRect != .zero && anchorRect.midX >= visible.minX && anchorRect.midX <= visible.maxX {
                originX = anchorRect.midX - size.width / 2
            } else {
                originX = visible.maxX - size.width - margin
            }
            topY = visible.maxY - 6
        }

        // Жёсткий clamp в видимую область экрана
        originX = min(max(originX, visible.minX + margin), visible.maxX - size.width - margin)
        topY = min(topY, visible.maxY - 4)
        let originY = max(visible.minY + margin, topY - size.height)

        panel.setFrame(NSRect(x: round(originX), y: round(originY), width: size.width, height: size.height), display: true)
    }

    private func startOutsideClickMonitor() {
        stopOutsideClickMonitor()
        outsideClickMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            guard let self = self, self.panel.isVisible else { return }
            let click = NSEvent.mouseLocation
            if self.panel.frame.contains(click) { return }
            if let btn = self.statusItem.button, let win = btn.window {
                let btnRect = win.convertToScreen(btn.convert(btn.bounds, to: nil))
                if btnRect.contains(click) { return }
            }
            self.hidePanel()
        }
    }

    private func stopOutsideClickMonitor() {
        if let m = outsideClickMonitor {
            NSEvent.removeMonitor(m)
            outsideClickMonitor = nil
        }
    }

    private func confirmAndKill(_ item: ProcessItem) {
        hidePanel()
        let alert = NSAlert()
        alert.alertStyle = item.category == .orphanMCP ? .informational : .warning
        alert.messageText = "Завершить «\(item.displayName)» (PID \(item.pid))?"
        let detail = item.command.count > 260 ? String(item.command.prefix(260)) + "…" : item.command
        alert.informativeText = "CPU \(String(format: "%.1f%%", item.cpu)) · \(Fmt.memory(item.rssMB)) · \(item.elapsed)\n\nКоманда:\n\(detail)\n\nСначала будет отправлен SIGTERM, при отсутствии ответа — SIGKILL."
        alert.addButton(withTitle: "Завершить")
        alert.addButton(withTitle: "Отмена")

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        model.busy = true
        ProcessScanner.terminate(pid: item.pid) { [weak self] ok in
            guard let self = self else { return }
            if ok { self.model.totalCleaned += 1 }
            self.model.busy = false
            self.model.refresh()
        }
    }

    private func confirmAndKillAll(_ items: [ProcessItem]) {
        guard !items.isEmpty else { return }
        hidePanel()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Завершить все осиротевшие MCP-процессы (\(items.count))?"
        let list = items.map { "• \($0.displayName) (PID \($0.pid), CPU \(String(format: "%.0f%%", $0.cpu)))" }.joined(separator: "\n")
        alert.informativeText = "\(list)\n\nЗащищённые службы (bridge-service.mjs, figma_agent, GUI-приложения) не затрагиваются."
        alert.addButton(withTitle: "Очистить все")
        alert.addButton(withTitle: "Отмена")

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        model.busy = true
        ProcessScanner.terminateAll(items) { [weak self] killed in
            guard let self = self else { return }
            self.model.totalCleaned += killed
            self.model.busy = false
            self.model.refresh()
        }
    }
}

// MARK: - Entry

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}
