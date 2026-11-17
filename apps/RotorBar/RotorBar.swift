// RotorBar: a menu bar front for `rotor inbox`. It shows what rotor is waiting on (a key to paste, a file to
// download, an old key to delete, a one-time admin key) and sends the user's answers back through the CLI. It never
// talks to a provider itself.
import SwiftUI
import AppKit
import UserNotifications

// MARK: - The contract with `rotor inbox --json`

struct Counts: Decodable {
    var waiting = 0, ready = 0, applying = 0, retire = 0, done = 0, kept = 0, skipped = 0, failed = 0

    init() {}

    enum CodingKeys: String, CodingKey { case waiting, ready, applying, retire, done, kept, skipped, failed }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        waiting = try c.decodeIfPresent(Int.self, forKey: .waiting) ?? 0
        ready = try c.decodeIfPresent(Int.self, forKey: .ready) ?? 0
        applying = try c.decodeIfPresent(Int.self, forKey: .applying) ?? 0
        retire = try c.decodeIfPresent(Int.self, forKey: .retire) ?? 0
        done = try c.decodeIfPresent(Int.self, forKey: .done) ?? 0
        kept = try c.decodeIfPresent(Int.self, forKey: .kept) ?? 0
        skipped = try c.decodeIfPresent(Int.self, forKey: .skipped) ?? 0
        failed = try c.decodeIfPresent(Int.self, forKey: .failed) ?? 0
    }
}

struct Job: Decodable, Identifiable {
    let id: String
    var created = ""
    var reason = ""
    var status = ""
    var counts = Counts()
    var canApply = false
    let summary: String

    enum CodingKeys: String, CodingKey { case id, created, reason, status, counts, summary, canApply = "can_apply" }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        summary = try c.decode(String.self, forKey: .summary)
        created = try c.decodeIfPresent(String.self, forKey: .created) ?? ""
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? ""
        counts = try c.decodeIfPresent(Counts.self, forKey: .counts) ?? Counts()
        canApply = try c.decodeIfPresent(Bool.self, forKey: .canApply) ?? false
    }
}

struct InboxTask: Decodable, Identifiable {
    let id: String
    let job: String
    let secret: String
    let kind: String
    let title: String
    var url = ""
    var steps = ""
    var prefix = ""
    var message = ""

    enum CodingKeys: String, CodingKey { case id, job, secret, kind, title, url, steps, prefix, message }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        job = try c.decode(String.self, forKey: .job)
        secret = try c.decode(String.self, forKey: .secret)
        kind = try c.decode(String.self, forKey: .kind)
        title = try c.decode(String.self, forKey: .title)
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        steps = try c.decodeIfPresent(String.self, forKey: .steps) ?? ""
        prefix = try c.decodeIfPresent(String.self, forKey: .prefix) ?? ""
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
    }
}

struct Inbox: Decodable {
    let version: Int
    let jobs: [Job]
    let tasks: [InboxTask]

    static let empty = Inbox(version: 1, jobs: [], tasks: [])

    private init(version: Int, jobs: [Job], tasks: [InboxTask]) {
        self.version = version
        self.jobs = jobs
        self.tasks = tasks
    }
}

struct ActionResult: Decodable {
    let ok: Bool
    let message: String
}

// Ids go into a command line, so only ever the characters the contract allows (and never a leading "-", which
// argparse would read as an option).
enum Ids {
    static func validJob(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z0-9._-]+\z"#, options: .regularExpression) != nil && !s.hasPrefix("-")
    }
    static func validTask(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\z"#, options: .regularExpression) != nil && !s.hasPrefix("-")
    }
}

// MARK: - Running the rotor CLI

/// A pasted key as bytes, so it can be overwritten once the process has been handed it. It is handed to one
/// background task and not touched elsewhere meanwhile, hence @unchecked Sendable.
final class SecretBytes: @unchecked Sendable {
    private var bytes: [UInt8]
    init(_ value: String) { bytes = Array(value.utf8) }
    var data: Data { Data(bytes) }
    func wipe() {
        for i in bytes.indices { bytes[i] = 0 }
        bytes.removeAll()
    }
}

struct CLIOutput {
    var launched: Bool
    var status: Int32
    var data: Data
}

enum Rotor {
    /// ROTOR_BIN, else the first rotor found where pipx, Homebrew or a manual install puts it, else `rotor` from the
    /// login shell's PATH.
    static var bin: String {
        if let b = ProcessInfo.processInfo.environment["ROTOR_BIN"], !b.isEmpty { return b }
        for c in [NSHomeDirectory() + "/.local/bin/rotor", "/opt/homebrew/bin/rotor", "/usr/local/bin/rotor"]
        where FileManager.default.isExecutableFile(atPath: c) {
            return c
        }
        return "rotor"
    }

    /// Runs `rotor <args>` through a login zsh so PATH is the user's. The rotor path and every id are separate argv
    /// entries (`exec "$@"`), never spliced into shell text. A secret goes only to the child's stdin.
    static func run(_ args: [String], secret: SecretBytes? = nil, timeout: Double = 120) async -> CLIOutput {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(returning: runBlocking(args, secret, timeout))
            }
        }
    }

    private static func runBlocking(_ args: [String], _ secret: SecretBytes?, _ timeout: Double) -> CLIOutput {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/zsh")
        p.arguments = ["-lc", "exec \"$@\"", "rotorbar", bin] + args
        let out = Pipe(), inp = Pipe()
        p.standardOutput = out
        p.standardInput = inp
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch {
            secret?.wipe()
            return CLIOutput(launched: false, status: -1, data: Data())
        }
        // A hung rotor must not hang the panel for ever.
        let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        if let s = secret {
            try? inp.fileHandleForWriting.write(contentsOf: s.data)
            s.wipe()
        }
        try? inp.fileHandleForWriting.close()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        killer.cancel()
        return CLIOutput(launched: true, status: p.terminationStatus, data: data)
    }

    /// A login shell can print noise (motd, nvm) before rotor's one JSON object; take from the first "{" to the last "}".
    static func jsonBody(_ d: Data) -> Data {
        if (try? JSONSerialization.jsonObject(with: d)) != nil { return d }
        guard let s = String(data: d, encoding: .utf8), let a = s.firstIndex(of: "{"),
              let b = s.lastIndex(of: "}"), a < b else { return d }
        return Data(s[a...b].utf8)
    }
}

// MARK: - State

@MainActor
final class Store: ObservableObject {
    static let shared = Store()

    @Published var inbox = Inbox.empty
    @Published var problem: String?
    @Published var loaded = false
    @Published var results: [String: ActionResult] = [:]
    @Published var busy: Set<String> = []

    private var refreshing = false
    private var ticking = false
    private var lastCount = 0
    private var timer: Timer?

    var taskCount: Int { inbox.tasks.count }

    func start() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { _, _ in }
        refresh()
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refresh()
                self?.tick()
            }
        }
    }

    /// `rotor tick` is what deploys ready keys and notices a retired old key. A deploy can take minutes, so it gets a
    /// long limit; it quietly does nothing if another rotor run holds the lock.
    func tick() {
        if ticking { return }
        ticking = true
        Task {
            _ = await Rotor.run(["tick"], timeout: 3600)
            ticking = false
            await load()
        }
    }

    func refresh() {
        Task { await load() }
    }

    private func load() async {
        if refreshing { return }
        refreshing = true
        defer { refreshing = false }
        let out = await Rotor.run(["inbox", "--json"])
        guard out.launched, out.status == 0 else {
            problem = "Can't run rotor. Check it is installed at \(Rotor.bin), or set ROTOR_BIN."
            return
        }
        guard let parsed = try? JSONDecoder().decode(Inbox.self, from: Rotor.jsonBody(out.data)) else {
            problem = "Rotor answered, but I couldn't read it. Try Refresh in a minute."
            return
        }
        problem = nil
        loaded = true
        inbox = parsed
        if parsed.tasks.count > lastCount { notify(parsed.tasks.count) }
        lastCount = parsed.tasks.count
    }

    private func notify(_ n: Int) {
        let c = UNMutableNotificationContent()
        c.title = n == 1 ? "Rotor: 1 thing needs you" : "Rotor: \(n) things need you"
        c.sound = nil
        // One fixed identifier, so a newer count replaces the older banner
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "rotor-tasks", content: c, trigger: nil))
    }

    // MARK: actions

    func submit(_ t: InboxTask, value: SecretBytes) {
        act(t.id, valid: Ids.validTask(t.id), ["inbox", "submit", t.id], secret: value)
    }
    func submitLatestDownload(_ t: InboxTask) {
        act(t.id, valid: Ids.validTask(t.id), ["inbox", "submit", t.id, "--latest-download"])
    }
    func done(_ t: InboxTask) { act(t.id, valid: Ids.validTask(t.id), ["inbox", "done", t.id]) }
    func skip(_ t: InboxTask) { act(t.id, valid: Ids.validTask(t.id), ["inbox", "skip", t.id]) }
    func apply(_ j: Job) { act(j.id, valid: Ids.validJob(j.id), ["inbox", "apply", j.id]) }

    private func act(_ key: String, valid: Bool, _ args: [String], secret: SecretBytes? = nil) {
        guard valid else {
            secret?.wipe()
            results[key] = ActionResult(ok: false, message: "Rotor sent an id I won't pass on.")
            return
        }
        busy.insert(key)
        Task {
            let out = await Rotor.run(args, secret: secret)
            results[key] = Self.result(out)
            busy.remove(key)
            await load()
        }
    }

    private static func result(_ out: CLIOutput) -> ActionResult {
        guard out.launched else { return ActionResult(ok: false, message: "Can't run rotor.") }
        if let r = try? JSONDecoder().decode(ActionResult.self, from: Rotor.jsonBody(out.data)) { return r }
        return ActionResult(ok: false, message: "Rotor gave an answer I couldn't read.")
    }

    func openPage(_ url: String) {
        guard url.hasPrefix("https://"), let u = URL(string: url) else { return }
        NSWorkspace.shared.open(u)
    }
}

// MARK: - Views

struct ResultLine: View {
    let result: ActionResult?
    var body: some View {
        if let r = result, !r.message.isEmpty {
            Text(r.message)
                .font(.caption)
                .foregroundStyle(r.ok ? Color.green : Color.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct JobRow: View {
    let job: Job
    @ObservedObject var store: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(job.summary).font(.subheadline.weight(.semibold))
            Text(job.status.isEmpty ? job.reason : "\(job.status) · \(job.reason)")
                .font(.caption).foregroundStyle(.secondary)
            if job.canApply {
                Button("Deploy now") { store.apply(job) }
                    .controlSize(.small)
                    .disabled(store.busy.contains(job.id))
            }
            ResultLine(result: store.results[job.id])
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .opacity(job.status == "finished" ? 0.6 : 1)
    }
}

struct TaskCard: View {
    let task: InboxTask
    @ObservedObject var store: Store
    @State private var value: String

    init(task: InboxTask, store: Store, initialValue: String = "") {
        self.task = task
        self.store = store
        _value = State(initialValue: initialValue)  // non-empty only in --render, to show a pasted key
    }

    private var working: Bool { store.busy.contains(task.id) }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(task.title).font(.headline)
            if !task.steps.isEmpty {
                Text(task.steps).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if task.url.hasPrefix("https://") {
                Button("Open page") { store.openPage(task.url) }.controlSize(.small)
            }
            switch task.kind {
            case "value": valueEntry
            case "setup":
                // An admin key, asked for once: the same secure box and the same stdin path as any pasted key
                Label("One-time setup", systemImage: "gearshape")
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                valueEntry
            case "download":
                Button("I've downloaded it") { store.submitLatestDownload(task) }
                    .controlSize(.small).disabled(working)
            case "retire":
                Button("Done") { store.done(task) }.controlSize(.small).disabled(working)
            default: EmptyView()
            }
            Button("Skip") { store.skip(task) }.controlSize(.small).disabled(working)
            if let r = store.results[task.id] {
                ResultLine(result: r)
            } else if !task.message.isEmpty {
                ResultLine(result: ActionResult(ok: false, message: task.message))
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.06)))
    }

    private var valueEntry: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                SecureField(task.kind == "setup" ? "Paste the admin key" : "Paste the new key", text: $value).onSubmit(save)
                // Cmd-V can be missing in a menu bar app with no Edit menu, so offer the clipboard directly
                Button { value = NSPasteboard.general.string(forType: .string) ?? value } label: {
                    Image(systemName: "doc.on.clipboard")
                }
                .help("Paste from the clipboard")
                Button("Save", action: save)
                    .disabled(working || value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .controlSize(.small)
            if !task.prefix.isEmpty {
                Text("Starts with \(task.prefix)").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func save() {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !working else { return }
        let secret = SecretBytes(trimmed)
        // Clear the field and overwrite the string before the answer comes back
        value = String(repeating: "x", count: value.count)
        value = ""
        store.submit(task, value: secret)
    }
}

struct HeightKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

struct PanelView: View {
    @ObservedObject var store: Store
    @State private var contentHeight: CGFloat = 60

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                content
                    .padding(14)
                    .background(GeometryReader { Color.clear.preference(key: HeightKey.self, value: $0.size.height) })
            }
            .frame(height: min(max(contentHeight, 60), 480))
            .onPreferenceChange(HeightKey.self) { contentHeight = $0 }
            Divider()
            HStack {
                Button("Refresh") { store.refresh() }
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
            .padding(10)
        }
        .frame(width: 380)
        .onAppear { store.refresh() }
    }

    private var content: some View { PanelContent(store: store) }
}

struct PanelContent: View {
    @ObservedObject var store: Store
    var pasted: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let p = store.problem {
                Text(p).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if store.loaded || store.problem == nil {
                if store.inbox.jobs.isEmpty && store.inbox.tasks.isEmpty {
                    Text(store.loaded ? "Nothing needs you right now." : "Checking with rotor...")
                        .foregroundStyle(.secondary)
                }
                ForEach(store.inbox.jobs) { JobRow(job: $0, store: store) }
                ForEach(store.inbox.tasks) { TaskCard(task: $0, store: store, initialValue: pasted) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct RotorBarApp: App {
    init() {
        Task { @MainActor in Store.shared.start() }
    }

    var body: some Scene {
        MenuBarExtra {
            PanelView(store: Store.shared)
        } label: {
            MenuLabel(store: Store.shared)
        }
        .menuBarExtraStyle(.window)
    }
}

struct MenuLabel: View {
    @ObservedObject var store: Store
    var body: some View {
        if store.taskCount > 0 {
            HStack(spacing: 2) {
                Image(systemName: "key.fill")
                Text("\(store.taskCount)")
            }
        } else {
            Image(systemName: "key")
        }
    }
}

// MARK: - Entry point

enum Render {
    /// Draws the panel for an inbox file into a PNG, for docs and demo videos. It is drawn in an offscreen window, so
    /// native controls render properly and no screen-recording permission is needed. Nothing is run or changed.
    /// Options: --pasted <dummy text> shows a filled key field; --result <task id>=<message> shows an action result;
    /// --dark uses the dark appearance.
    @MainActor static func run(_ args: [String]) -> Int32 {
        guard args.count >= 2, let data = try? Data(contentsOf: URL(fileURLWithPath: args[0])),
              let inbox = try? JSONDecoder().decode(Inbox.self, from: data) else {
            FileHandle.standardError.write(Data("usage: RotorBar --render <inbox.json> <out.png> [--pasted TEXT] [--result TASK=MESSAGE] [--dark]\n".utf8))
            return 2
        }
        func option(_ name: String) -> String? {
            guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
            return args[i + 1]
        }
        NSApplication.shared.setActivationPolicy(.prohibited)
        let store = Store()
        store.inbox = inbox
        store.loaded = true
        if let r = option("--result"), let eq = r.firstIndex(of: "=") {
            store.results[String(r[..<eq])] = ActionResult(ok: true, message: String(r[r.index(after: eq)...]))
        }
        let view = VStack(spacing: 0) {
            PanelContent(store: store, pasted: option("--pasted") ?? "").padding(14)
            Divider()
            HStack { Button("Refresh") {}; Spacer(); Button("Quit") {} }.padding(10)
        }
        .frame(width: 380)
        .background(Color(nsColor: .windowBackgroundColor))
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: args.contains("--dark") ? .darkAqua : .aqua)
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        // An offscreen window has no screen to take a scale from, so draw at 2x by hand for a sharp image
        let size = host.bounds.size
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2), pixelsHigh: Int(size.height * 2),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return 1 }
        rep.size = size
        host.cacheDisplay(in: host.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else { return 1 }
        do {
            try png.write(to: URL(fileURLWithPath: args[1]))
        } catch {
            FileHandle.standardError.write(Data("render: couldn't write \(args[1])\n".utf8))
            return 1
        }
        print("rendered \(Int(rep.pixelsWide))x\(Int(rep.pixelsHigh)) to \(args[1])")
        return 0
    }
}

enum SelfTest {
    /// Decodes the contract from a file and reports the counts; no UI, prompts or timers.
    static func run(_ path: String) -> Int32 {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            let inbox = try JSONDecoder().decode(Inbox.self, from: data)
            print("jobs=\(inbox.jobs.count) tasks=\(inbox.tasks.count)")
            return 0
        } catch {
            FileHandle.standardError.write(Data("selftest: couldn't decode \(path)\n".utf8))
            return 1
        }
    }
}

@main
enum Launcher {
    static func main() {
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "--selftest") {
            guard i + 1 < args.count else {
                FileHandle.standardError.write(Data("usage: RotorBar --selftest <file>\n".utf8))
                exit(2)
            }
            exit(SelfTest.run(args[i + 1]))
        }
        if let i = args.firstIndex(of: "--render") {
            exit(MainActor.assumeIsolated { Render.run(Array(args[(i + 1)...])) })
        }
        // A closed pipe to rotor must not take the app down
        signal(SIGPIPE, SIG_IGN)
        RotorBarApp.main()
    }
}
