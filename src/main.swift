import AppKit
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
    let subtitle: String
    let category: ProcessCategory
}

struct ScanResult {
    let orphans: [ProcessItem]
    let highCPU: [ProcessItem]
    let timestamp: Date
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
                let subtitle = buildSubtitle(pid: pid, cpu: cpu, rssMB: rssMB, elapsed: elapsed, note: "PPID=1")
                orphans.append(ProcessItem(
                    id: pid,
                    pid: pid,
                    ppid: ppid,
                    cpu: cpu,
                    rssMB: rssMB,
                    elapsed: elapsed,
                    command: command,
                    displayName: shortName,
                    subtitle: subtitle,
                    category: .orphanMCP
                ))
            } else if cpu >= threshold && !systemExcludedNames.contains(shortName) {
                let subtitle = buildSubtitle(pid: pid, cpu: cpu, rssMB: rssMB, elapsed: elapsed, note: nil)
                highCPU.append(ProcessItem(
                    id: pid,
                    pid: pid,
                    ppid: ppid,
                    cpu: cpu,
                    rssMB: rssMB,
                    elapsed: elapsed,
                    command: command,
                    displayName: shortName,
                    subtitle: subtitle,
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

    private static func buildSubtitle(pid: Int32, cpu: Double, rssMB: Double, elapsed: String, note: String?) -> String {
        let cpuStr = String(format: "%.1f%%", cpu)
        let memStr = String(format: "%.0f МБ", rssMB)
        let base = "PID \(pid) • \(cpuStr) • \(memStr) • \(elapsed)"
        if let note = note, !note.isEmpty {
            return "\(base) • \(note)"
        }
        return base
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

// MARK: - Popover UI Controller

final class PopoverViewController: NSViewController {
    static let popoverWidth: CGFloat = 392
    private static let emptyContentHeight: CGFloat = 54
    private static let maxScrollHeight: CGFloat = 290
    private static let headerHeight: CGFloat = 50
    private static let footerHeight: CGFloat = 54
    private static let actionBarHeight: CGFloat = 34

    var onRefreshRequested: (() -> Void)?
    var onKillItem: ((ProcessItem) -> Void)?
    var onKillAllOrphans: (([ProcessItem]) -> Void)?
    var onToggleAutoScan: ((Bool) -> Void)?
    var onToggleAutoClean: ((Bool) -> Void)?
    var onPreferredHeightChanged: ((NSSize) -> Void)?
    var onQuit: (() -> Void)?

    private let stackView = NSStackView()
    private let scrollView = NSScrollView()
    private let contentContainer = NSView()
    private let statusLabel = NSTextField(labelWithString: "Проверка…")
    private let timestampLabel = NSTextField(labelWithString: "")
    private let autoScanCheckbox = NSButton(checkboxWithTitle: "Автоскан (30 с)", target: nil, action: nil)
    private let autoCleanCheckbox = NSButton(checkboxWithTitle: "Автоочистка PPID=1", target: nil, action: nil)
    private let killAllButton = NSButton(title: "Очистить осиротевшие", target: nil, action: nil)
    private let killAllContainer = NSView()
    private var scrollHeightConstraint: NSLayoutConstraint?
    private var killAllHeightConstraint: NSLayoutConstraint?

    private var currentScan = ScanResult(orphans: [], highCPU: [], timestamp: Date())
    private var pendingUpdate: (ScanResult, Int)?

    override func loadView() {
        let root = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: Self.popoverWidth, height: 170))
        root.material = .popover
        root.blendingMode = .behindWindow
        root.state = .active
        self.view = root

        buildLayout(in: root)
        if let (scan, cleaned) = pendingUpdate {
            pendingUpdate = nil
            update(with: scan, totalCleaned: cleaned)
        }
    }

    private func disableFocusRing(_ control: NSControl) {
        control.refusesFirstResponder = true
        control.focusRingType = .none
    }

    private func buildLayout(in root: NSView) {
        // Header
        let header = NSStackView()
        header.orientation = .horizontal
        header.alignment = .centerY
        header.spacing = 8
        header.translatesAutoresizingMaskIntoConstraints = false

        let titleLabel = NSTextField(labelWithString: "Process Guard")
        titleLabel.font = NSFont.systemFont(ofSize: 13, weight: .semibold)

        statusLabel.font = NSFont.systemFont(ofSize: 11, weight: .medium)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.usesSingleLineMode = true
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let titleStack = NSStackView(views: [titleLabel, statusLabel])
        titleStack.orientation = .vertical
        titleStack.alignment = .leading
        titleStack.spacing = 1
        titleStack.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        spacer.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        timestampLabel.font = NSFont.monospacedDigitSystemFont(ofSize: 10, weight: .regular)
        timestampLabel.textColor = .tertiaryLabelColor
        timestampLabel.setContentHuggingPriority(.required, for: .horizontal)
        timestampLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        let refreshBtn = NSButton()
        refreshBtn.bezelStyle = .inline
        refreshBtn.isBordered = false
        refreshBtn.image = NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: "Обновить")
        refreshBtn.contentTintColor = .secondaryLabelColor
        refreshBtn.target = self
        refreshBtn.action = #selector(refreshClicked)
        refreshBtn.toolTip = "Обновить список"
        refreshBtn.setContentHuggingPriority(.required, for: .horizontal)
        refreshBtn.setContentCompressionResistancePriority(.required, for: .horizontal)
        disableFocusRing(refreshBtn)

        header.addArrangedSubview(titleStack)
        header.addArrangedSubview(spacer)
        header.addArrangedSubview(timestampLabel)
        header.addArrangedSubview(refreshBtn)

        let topDivider = NSBox()
        topDivider.boxType = .separator
        topDivider.translatesAutoresizingMaskIntoConstraints = false

        // Scrollable content
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.hasVerticalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        scrollView.automaticallyAdjustsContentInsets = false

        stackView.orientation = .vertical
        stackView.alignment = .leading
        stackView.spacing = 6
        stackView.edgeInsets = NSEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
        stackView.translatesAutoresizingMaskIntoConstraints = false

        contentContainer.translatesAutoresizingMaskIntoConstraints = false
        contentContainer.addSubview(stackView)
        scrollView.documentView = contentContainer

        // Action bar (only visible when orphans exist)
        killAllContainer.translatesAutoresizingMaskIntoConstraints = false
        killAllButton.translatesAutoresizingMaskIntoConstraints = false
        killAllButton.bezelStyle = .rounded
        killAllButton.controlSize = .small
        killAllButton.contentTintColor = .systemRed
        killAllButton.target = self
        killAllButton.action = #selector(killAllClicked)
        disableFocusRing(killAllButton)
        killAllContainer.addSubview(killAllButton)

        let bottomDivider = NSBox()
        bottomDivider.boxType = .separator
        bottomDivider.translatesAutoresizingMaskIntoConstraints = false

        // Footer (2 compact rows: toggles + quit)
        let togglesStack = NSStackView()
        togglesStack.orientation = .horizontal
        togglesStack.alignment = .centerY
        togglesStack.spacing = 12
        togglesStack.translatesAutoresizingMaskIntoConstraints = false

        autoScanCheckbox.state = Preferences.shared.autoScan ? .on : .off
        autoScanCheckbox.controlSize = .small
        autoScanCheckbox.font = NSFont.systemFont(ofSize: 11)
        autoScanCheckbox.target = self
        autoScanCheckbox.action = #selector(autoScanChanged)
        autoScanCheckbox.setContentCompressionResistancePriority(.required, for: .horizontal)
        disableFocusRing(autoScanCheckbox)

        autoCleanCheckbox.state = Preferences.shared.autoCleanOrphans ? .on : .off
        autoCleanCheckbox.controlSize = .small
        autoCleanCheckbox.font = NSFont.systemFont(ofSize: 11)
        autoCleanCheckbox.toolTip = "Автоматически завершать только осиротевшие MCP/dev-процессы (PPID=1). Защищённые службы и высокий CPU не затрагиваются."
        autoCleanCheckbox.target = self
        autoCleanCheckbox.action = #selector(autoCleanChanged)
        autoCleanCheckbox.setContentCompressionResistancePriority(.required, for: .horizontal)
        disableFocusRing(autoCleanCheckbox)

        let footerSpacer = NSView()
        footerSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        footerSpacer.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let quitBtn = NSButton(title: "Выход", target: self, action: #selector(quitClicked))
        quitBtn.bezelStyle = .inline
        quitBtn.isBordered = false
        quitBtn.font = NSFont.systemFont(ofSize: 11, weight: .medium)
        quitBtn.contentTintColor = .secondaryLabelColor
        quitBtn.setContentHuggingPriority(.required, for: .horizontal)
        quitBtn.setContentCompressionResistancePriority(.required, for: .horizontal)
        disableFocusRing(quitBtn)

        togglesStack.addArrangedSubview(autoScanCheckbox)
        togglesStack.addArrangedSubview(autoCleanCheckbox)
        togglesStack.addArrangedSubview(footerSpacer)
        togglesStack.addArrangedSubview(quitBtn)

        root.addSubview(header)
        root.addSubview(topDivider)
        root.addSubview(scrollView)
        root.addSubview(killAllContainer)
        root.addSubview(bottomDivider)
        root.addSubview(togglesStack)

        let scrollH = scrollView.heightAnchor.constraint(equalToConstant: Self.emptyContentHeight)
        let killAllH = killAllContainer.heightAnchor.constraint(equalToConstant: 0)
        scrollHeightConstraint = scrollH
        killAllHeightConstraint = killAllH

        NSLayoutConstraint.activate([
            root.widthAnchor.constraint(equalToConstant: Self.popoverWidth),

            header.topAnchor.constraint(equalTo: root.topAnchor, constant: 10),
            header.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            header.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),

            topDivider.topAnchor.constraint(equalTo: header.bottomAnchor, constant: 8),
            topDivider.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            topDivider.trailingAnchor.constraint(equalTo: root.trailingAnchor),

            scrollView.topAnchor.constraint(equalTo: topDivider.bottomAnchor),
            scrollView.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scrollH,

            contentContainer.widthAnchor.constraint(equalTo: scrollView.widthAnchor),
            stackView.topAnchor.constraint(equalTo: contentContainer.topAnchor),
            stackView.leadingAnchor.constraint(equalTo: contentContainer.leadingAnchor),
            stackView.trailingAnchor.constraint(equalTo: contentContainer.trailingAnchor),
            stackView.bottomAnchor.constraint(equalTo: contentContainer.bottomAnchor),

            killAllContainer.topAnchor.constraint(equalTo: scrollView.bottomAnchor),
            killAllContainer.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            killAllContainer.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),
            killAllH,

            killAllButton.leadingAnchor.constraint(equalTo: killAllContainer.leadingAnchor),
            killAllButton.trailingAnchor.constraint(equalTo: killAllContainer.trailingAnchor),
            killAllButton.centerYAnchor.constraint(equalTo: killAllContainer.centerYAnchor),

            bottomDivider.topAnchor.constraint(equalTo: killAllContainer.bottomAnchor, constant: 2),
            bottomDivider.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            bottomDivider.trailingAnchor.constraint(equalTo: root.trailingAnchor),

            togglesStack.topAnchor.constraint(equalTo: bottomDivider.bottomAnchor, constant: 8),
            togglesStack.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            togglesStack.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),
            togglesStack.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -9),
        ])
    }

    func update(with result: ScanResult, totalCleaned: Int) {
        currentScan = result
        guard isViewLoaded else {
            pendingUpdate = (result, totalCleaned)
            return
        }

        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        timestampLabel.stringValue = formatter.string(from: result.timestamp)

        let total = result.orphans.count + result.highCPU.count
        if total == 0 {
            if totalCleaned > 0 {
                statusLabel.stringValue = "Всё чисто • очищено: \(totalCleaned)"
            } else {
                statusLabel.stringValue = "Всё чисто"
            }
            statusLabel.textColor = .systemGreen
        } else {
            var parts: [String] = []
            if !result.orphans.isEmpty { parts.append("Осиротевших: \(result.orphans.count)") }
            if !result.highCPU.isEmpty { parts.append("CPU: \(result.highCPU.count)") }
            statusLabel.stringValue = parts.joined(separator: " • ")
            statusLabel.textColor = result.orphans.isEmpty ? .systemOrange : .systemRed
        }

        let hasOrphans = !result.orphans.isEmpty
        killAllContainer.isHidden = !hasOrphans
        killAllHeightConstraint?.constant = hasOrphans ? Self.actionBarHeight : 0
        if hasOrphans {
            killAllButton.title = "Очистить все осиротевшие (\(result.orphans.count))"
        }

        // Перестраиваем список
        for v in stackView.arrangedSubviews {
            stackView.removeArrangedSubview(v)
            v.removeFromSuperview()
        }

        if total == 0 {
            let emptyView = makeEmptyState()
            stackView.addArrangedSubview(emptyView)
            emptyView.widthAnchor.constraint(equalTo: stackView.widthAnchor, constant: -24).isActive = true
        } else {
            if !result.orphans.isEmpty {
                stackView.addArrangedSubview(makeSectionHeader("ОСИРОТЕВШИЕ MCP / DEV (PPID = 1)", color: .systemRed))
                for item in result.orphans {
                    let row = makeRow(for: item)
                    stackView.addArrangedSubview(row)
                    row.widthAnchor.constraint(equalTo: stackView.widthAnchor, constant: -24).isActive = true
                }
            }

            if !result.highCPU.isEmpty {
                stackView.addArrangedSubview(makeSectionHeader("ВЫСОКАЯ НАГРУЗКА CPU (≥ 50%)", color: .systemOrange))
                for item in result.highCPU {
                    let row = makeRow(for: item)
                    stackView.addArrangedSubview(row)
                    row.widthAnchor.constraint(equalTo: stackView.widthAnchor, constant: -24).isActive = true
                }
            }
        }

        // Пересчитываем точную компактную высоту под контент
        view.layoutSubtreeIfNeeded()
        stackView.layoutSubtreeIfNeeded()
        let contentHeight = total == 0
            ? Self.emptyContentHeight
            : min(Self.maxScrollHeight, max(Self.emptyContentHeight, ceil(stackView.fittingSize.height) + 2))
        scrollHeightConstraint?.constant = contentHeight

        let totalHeight = Self.headerHeight + contentHeight + (hasOrphans ? Self.actionBarHeight : 0) + Self.footerHeight
        let targetSize = NSSize(width: Self.popoverWidth, height: totalHeight)
        onPreferredHeightChanged?(targetSize)
    }

    private func makeEmptyState() -> NSView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 8
        row.translatesAutoresizingMaskIntoConstraints = false

        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: "OK")
        icon.contentTintColor = .systemGreen
        icon.translatesAutoresizingMaskIntoConstraints = false

        let label = NSTextField(labelWithString: "Зависших MCP-процессов и перегрузок CPU нет.")
        label.font = NSFont.systemFont(ofSize: 12)
        label.textColor = .secondaryLabelColor
        label.lineBreakMode = .byTruncatingTail

        row.addArrangedSubview(icon)
        row.addArrangedSubview(label)

        let container = NSView()
        container.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(row)
        NSLayoutConstraint.activate([
            container.heightAnchor.constraint(equalToConstant: 38),
            icon.widthAnchor.constraint(equalToConstant: 18),
            icon.heightAnchor.constraint(equalToConstant: 18),
            row.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 4),
            row.trailingAnchor.constraint(lessThanOrEqualTo: container.trailingAnchor, constant: -4),
            row.centerYAnchor.constraint(equalTo: container.centerYAnchor),
        ])
        return container
    }

    private func makeSectionHeader(_ text: String, color: NSColor) -> NSView {
        let label = NSTextField(labelWithString: text)
        label.font = NSFont.systemFont(ofSize: 10, weight: .bold)
        label.textColor = color
        return label
    }

    private func makeRow(for item: ProcessItem) -> NSView {
        let card = NSView()
        card.wantsLayer = true
        card.layer?.backgroundColor = NSColor.controlBackgroundColor.withAlphaComponent(0.55).cgColor
        card.layer?.cornerRadius = 7
        card.layer?.borderWidth = 0.5
        card.layer?.borderColor = NSColor.separatorColor.cgColor
        card.translatesAutoresizingMaskIntoConstraints = false

        let nameLabel = NSTextField(labelWithString: item.displayName)
        nameLabel.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.usesSingleLineMode = true
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        nameLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let subLabel = NSTextField(labelWithString: item.subtitle)
        subLabel.font = NSFont.monospacedDigitSystemFont(ofSize: 10, weight: .regular)
        subLabel.textColor = .secondaryLabelColor
        subLabel.lineBreakMode = .byTruncatingTail
        subLabel.usesSingleLineMode = true
        subLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        subLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let textStack = NSStackView(views: [nameLabel, subLabel])
        textStack.orientation = .vertical
        textStack.alignment = .leading
        textStack.spacing = 1
        textStack.translatesAutoresizingMaskIntoConstraints = false
        textStack.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        textStack.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let killBtn = KillButton(title: "Завершить", target: self, action: #selector(rowKillClicked(_:)))
        killBtn.item = item
        killBtn.bezelStyle = .rounded
        killBtn.controlSize = .small
        killBtn.contentTintColor = item.category == .orphanMCP ? .systemRed : .systemOrange
        killBtn.setContentHuggingPriority(.required, for: .horizontal)
        killBtn.setContentCompressionResistancePriority(.required, for: .horizontal)
        disableFocusRing(killBtn)
        killBtn.translatesAutoresizingMaskIntoConstraints = false

        card.toolTip = item.command
        card.addSubview(textStack)
        card.addSubview(killBtn)

        NSLayoutConstraint.activate([
            textStack.topAnchor.constraint(equalTo: card.topAnchor, constant: 6),
            textStack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -6),
            textStack.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 10),
            textStack.trailingAnchor.constraint(equalTo: killBtn.leadingAnchor, constant: -8),

            killBtn.centerYAnchor.constraint(equalTo: card.centerYAnchor),
            killBtn.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -8),
        ])

        return card
    }

    @objc private func refreshClicked() {
        onRefreshRequested?()
    }

    @objc private func rowKillClicked(_ sender: KillButton) {
        guard let item = sender.item else { return }
        onKillItem?(item)
    }

    @objc private func killAllClicked() {
        onKillAllOrphans?(currentScan.orphans)
    }

    @objc private func autoScanChanged() {
        onToggleAutoScan?(autoScanCheckbox.state == .on)
    }

    @objc private func autoCleanChanged() {
        onToggleAutoClean?(autoCleanCheckbox.state == .on)
    }

    @objc private func quitClicked() {
        onQuit?()
    }
}

final class KillButton: NSButton {
    var item: ProcessItem?
}

// MARK: - AppDelegate

final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private var statusItem: NSStatusItem!
    private let popover = NSPopover()
    private let contentVC = PopoverViewController()
    private var scanTimer: Timer?
    private var isScanning = false
    private var totalCleaned = 0

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.imagePosition = .imageLeading
            button.refusesFirstResponder = true
            button.focusRingType = .none
            button.setButtonType(.momentaryPushIn)
            button.target = self
            button.action = #selector(togglePopover)
        }

        popover.delegate = self
        popover.contentViewController = contentVC
        popover.behavior = .transient
        popover.animates = true
        popover.contentSize = NSSize(width: PopoverViewController.popoverWidth, height: 158)

        contentVC.onRefreshRequested = { [weak self] in self?.performScan() }
        contentVC.onKillItem = { [weak self] item in self?.confirmAndKill(item) }
        contentVC.onKillAllOrphans = { [weak self] items in self?.confirmAndKillAll(items) }
        contentVC.onToggleAutoScan = { [weak self] enabled in
            Preferences.shared.autoScan = enabled
            self?.configureTimer()
        }
        contentVC.onToggleAutoClean = { [weak self] enabled in
            Preferences.shared.autoCleanOrphans = enabled
            if enabled {
                self?.performScan()
            }
        }
        contentVC.onPreferredHeightChanged = { [weak self] size in
            guard let self = self else { return }
            self.popover.contentSize = size
        }
        contentVC.onQuit = { NSApp.terminate(nil) }

        performScan()
        configureTimer()
    }

    func popoverDidClose(_ notification: Notification) {
        statusItem.button?.highlight(false)
        statusItem.button?.state = .off
    }

    private func configureTimer() {
        scanTimer?.invalidate()
        scanTimer = nil
        guard Preferences.shared.autoScan else { return }
        scanTimer = Timer.scheduledTimer(withTimeInterval: 30.0, repeats: true) { [weak self] _ in
            self?.performScan()
        }
    }

    private func performScan() {
        guard !isScanning else { return }
        isScanning = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = ProcessScanner.scan()
            DispatchQueue.main.async {
                guard let self = self else { return }

                // Если включена автоочистка и найдены осиротевшие MCP-процессы — чистим их автоматически
                if Preferences.shared.autoCleanOrphans && !result.orphans.isEmpty {
                    let orphansToClean = result.orphans
                    ProcessScanner.terminateAll(orphansToClean) { [weak self] killed in
                        guard let self = self else { return }
                        self.totalCleaned += killed
                        let fresh = ProcessScanner.scan()
                        self.isScanning = false
                        self.updateStatusButton(with: fresh)
                        self.contentVC.update(with: fresh, totalCleaned: self.totalCleaned)
                    }
                    return
                }

                self.isScanning = false
                self.updateStatusButton(with: result)
                self.contentVC.update(with: result, totalCleaned: self.totalCleaned)
            }
        }
    }

    private func updateStatusButton(with result: ScanResult) {
        guard let button = statusItem.button else { return }
        let orphanCount = result.orphans.count
        let highCount = result.highCPU.count
        let total = orphanCount + highCount

        // Гарантированно сбрасываем системную синюю подсветку
        button.highlight(false)
        button.state = .off

        if total == 0 {
            let sym = NSImage(systemSymbolName: "waveform.path.ecg", accessibilityDescription: "Process Guard")
            sym?.isTemplate = true
            button.image = sym
            button.title = ""
            button.contentTintColor = nil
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

    private func confirmAndKill(_ item: ProcessItem) {
        let alert = NSAlert()
        alert.alertStyle = item.category == .orphanMCP ? .informational : .warning
        alert.messageText = "Завершить «\(item.displayName)» (PID \(item.pid))?"
        let detail = item.command.count > 260 ? String(item.command.prefix(260)) + "…" : item.command
        alert.informativeText = "\(item.subtitle)\n\nКоманда:\n\(detail)\n\nСначала будет отправлен SIGTERM, при отсутствии ответа — SIGKILL."
        alert.addButton(withTitle: "Завершить")
        alert.addButton(withTitle: "Отмена")

        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        guard response == .alertFirstButtonReturn else { return }

        ProcessScanner.terminate(pid: item.pid) { [weak self] ok in
            if ok { self?.totalCleaned += 1 }
            self?.performScan()
        }
    }

    private func confirmAndKillAll(_ items: [ProcessItem]) {
        guard !items.isEmpty else { return }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Завершить все осиротевшие MCP-процессы (\(items.count))?"
        let list = items.map { "• \($0.displayName) (PID \($0.pid), CPU \(String(format: "%.1f%%", $0.cpu)))" }.joined(separator: "\n")
        alert.informativeText = "\(list)\n\nЗащищённые службы (bridge-service.mjs, figma_agent, GUI-приложения) не затрагиваются."
        alert.addButton(withTitle: "Очистить все")
        alert.addButton(withTitle: "Отмена")

        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        guard response == .alertFirstButtonReturn else { return }

        ProcessScanner.terminateAll(items) { [weak self] killed in
            self?.totalCleaned += killed
            self?.performScan()
        }
    }

    @objc private func togglePopover() {
        guard let button = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(nil)
            button.highlight(false)
        } else {
            performScan()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            button.highlight(false)
            popover.contentViewController?.view.window?.makeFirstResponder(nil)
        }
    }
}

// MARK: - Entry

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
