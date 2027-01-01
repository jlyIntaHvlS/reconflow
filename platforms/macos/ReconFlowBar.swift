import AppKit
import Foundation
import ServiceManagement

let REPO = "/Users/jiaming/Documents/GitHub/reconflow"
let PORT = "8848"
let HEALTH_URL = URL(string: "http://127.0.0.1:\(PORT)/api/health")!
let APP_URL = URL(string: "http://127.0.0.1:\(PORT)/")!
let LOG_DIR = ("~/Library/Logs/ReconFlow" as NSString).expandingTildeInPath
let LOG_FILE = LOG_DIR + "/service.log"

final class AppDelegate: NSObject, NSApplicationDelegate {
    var item: NSStatusItem!
    var timer: Timer?
    var running = false
    var child: Process?
    let menu = NSMenu()
    var statusLine: NSMenuItem!
    var startItem: NSMenuItem!
    var stopItem: NSMenuItem!
    var restartItem: NSMenuItem!
    var loginItem: NSMenuItem!

    func applicationDidFinishLaunching(_ n: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = icon(running: false)
        item.menu = menu

        statusLine = NSMenuItem(title: "ReconFlow · checking…", action: nil, keyEquivalent: "")
        menu.addItem(statusLine)
        menu.addItem(.separator())
        menu.addItem(menuItem("Open platform", #selector(openPlatform), "o"))
        menu.addItem(.separator())
        startItem = menuItem("Start service", #selector(startService), "")
        stopItem = menuItem("Stop service", #selector(stopService), "")
        restartItem = menuItem("Restart service", #selector(restartService), "")
        menu.addItem(startItem); menu.addItem(stopItem); menu.addItem(restartItem)
        menu.addItem(.separator())
        menu.addItem(menuItem("Open project folder", #selector(openRepo), ""))
        menu.addItem(menuItem("Open service log", #selector(openLog), ""))
        menu.addItem(.separator())
        loginItem = menuItem("Launch at login", #selector(toggleLogin), "")
        menu.addItem(loginItem)
        menu.addItem(.separator())
        menu.addItem(menuItem("Quit ReconFlow", #selector(quit), "q"))

        refresh()
        if !running { startService() }
        timer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { [weak self] _ in self?.refresh() }
    }

    func menuItem(_ title: String, _ sel: Selector, _ key: String) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: sel, keyEquivalent: key)
        i.target = self
        return i
    }

    func icon(running: Bool) -> NSImage? {
        let name = running ? "dot.radiowaves.left.and.right" : "circle.dashed"
        let img = NSImage(systemSymbolName: name, accessibilityDescription: "ReconFlow")
        img?.isTemplate = true
        return img
    }

    func refresh() {
        var req = URLRequest(url: HEALTH_URL)
        req.timeoutInterval = 1.2
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        URLSession.shared.dataTask(with: req) { _, resp, _ in
            if let h = resp as? HTTPURLResponse, h.statusCode == 200 { ok = true }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 1.5)
        // refresh() runs on the main thread (launch + Timer), so update the UI directly:
        // a DispatchQueue.main.async hop would leave `running` stale for the launch-time check
        // and the app would spawn a second server on 8849.
        if ok != self.running {
            self.running = ok
            self.item.button?.image = self.icon(running: ok)
        }
        self.statusLine.title = self.running ? "ReconFlow · running on \(PORT)" : "ReconFlow · stopped"
        self.startItem.isEnabled = !self.running
        self.stopItem.isEnabled = self.running
        self.restartItem.isEnabled = self.running
        self.updateLoginItem()
    }

    func updateLoginItem() {
        let on = SMAppService.mainApp.status == .enabled
        loginItem.state = on ? .on : .off
        loginItem.title = "Launch at login"
    }

    func appendLog(_ text: String?) {
        let fm = FileManager.default
        try? fm.createDirectory(atPath: LOG_DIR, withIntermediateDirectories: true)
        if !fm.fileExists(atPath: LOG_FILE) { fm.createFile(atPath: LOG_FILE, contents: nil) }
        if let fh = FileHandle(forWritingAtPath: LOG_FILE) {
            fh.seekToEndOfFile()
            fh.write((text ?? "").data(using: .utf8)!)
        }
    }

    @objc func startService() {
        guard !running else { return }
        appendLog("\n--- start \(Date()) ---\n")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = [REPO + "/app/server.py", PORT]
        p.currentDirectoryURL = URL(fileURLWithPath: REPO)
        var env = ProcessInfo.processInfo.environment
        env["RECONFLOW_NO_BROWSER"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        p.environment = env
        try? FileManager.default.createDirectory(atPath: LOG_DIR, withIntermediateDirectories: true)
        if let fh = FileHandle(forWritingAtPath: LOG_FILE) {
            p.standardOutput = fh
            p.standardError = fh
            p.standardInput = FileHandle.nullDevice
        }
        do {
            try p.run()
            child = p
        } catch {
            appendLog("spawn failed: \(error)\n")
        }
    }

    @objc func stopService() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        p.arguments = ["-f", "app/server.py \(PORT)"]
        try? p.run()
        p.waitUntilExit()
        refresh()
    }

    @objc func restartService() {
        stopService()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in self?.startService() }
    }

    @objc func openPlatform() {
        if !running { startService() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { NSWorkspace.shared.open(APP_URL) }
    }

    @objc func openRepo() {
        NSWorkspace.shared.open(URL(fileURLWithPath: REPO))
    }

    @objc func openLog() {
        if !FileManager.default.fileExists(atPath: LOG_FILE) { appendLog("") }
        NSWorkspace.shared.open(URL(fileURLWithPath: LOG_FILE))
    }

    @objc func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            appendLog("login item: \(error)\n")
        }
        updateLoginItem()
    }

    @objc func quit() {
        NSApp.terminate(nil)
    }

    func application(_ app: NSApplication, open urls: [URL]) {
        guard let u = urls.first, u.scheme == "reconflow" else { return }
        switch (u.host ?? "").lowercased() {
        case "start": startService()
        case "stop": stopService()
        case "restart": restartService()
        default: openPlatform()
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
