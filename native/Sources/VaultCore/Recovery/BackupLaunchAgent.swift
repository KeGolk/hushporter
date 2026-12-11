import Foundation

/// Recovery spec section 3, "Running": the job definition for the scheduled backup, as text. `hushporter backup
/// launchagent` prints it for the person to put in `~/Library/LaunchAgents`, and the menu bar app rewrites one that is
/// already there when it starts and the text differs (`refresh`). Nothing installs it unasked.
///
/// The spec has the menu bar app check every 30 minutes with `NSBackgroundActivityScheduler`. A LaunchAgent that runs
/// `hushporter backup --scheduled` does the same job when the menu bar app is not running, and the menu bar app can call
/// the very same entry point, so the two never write differently. The job needs no passphrase, no panel and no Touch ID:
/// it seals to the public key held in `_recovery`.
///
/// Both output streams go to /dev/null. launchd opens `StandardOutPath` itself, follows any link planted at it and appends
/// the job's lines to the file the link names. The job writes its own log, `backup.log` beside the audit log, through
/// `OwnFile` (`log`).
public enum BackupLaunchAgent {
    public static let label = "hushporter.backup"
    /// Every 30 minutes, as the spec says.
    public static let interval = 30 * 60
    public static let logName = "backup.log"
    /// Past this the log starts again: a line every 30 minutes for years would otherwise only grow.
    public static let logCap = 256 * 1024

    static func escape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    /// `executable`: the installed binary, `/usr/local/libexec/hushporter/hushporter`.
    public static func plist(executable: String, interval: Int = interval) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
          <key>Label</key><string>\(label)</string>
          <key>ProgramArguments</key>
          <array>
            <string>\(escape(executable))</string>
            <string>backup</string>
            <string>--scheduled</string>
          </array>
          <key>StartInterval</key><integer>\(interval)</integer>
          <key>RunAtLoad</key><false/>
          <key>ProcessType</key><string>Background</string>
          <key>LowPriorityIO</key><true/>
          <key>Nice</key><integer>10</integer>
          <key>StandardOutPath</key><string>/dev/null</string>
          <key>StandardErrorPath</key><string>/dev/null</string>
        </dict>
        </plist>

        """
    }

    /// Appends the job's lines (counts and reasons; never a value), each after a UTC time, to `backup.log` in `dir`.
    /// False, and nothing written, when the log is a link or not the person's own plain file.
    @discardableResult
    public static func log(_ lines: [String], in dir: URL, now: Date = Date()) -> Bool {
        guard !lines.isEmpty else { return true }
        let fd = OwnFile.open(dir.appendingPathComponent(logName).path)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var st = stat()
        if fstat(fd, &st) == 0, st.st_size > logCap { _ = ftruncate(fd, 0) }
        let f = ISO8601DateFormatter()
        f.timeZone = TimeZone(identifier: "UTC")
        let stamp = f.string(from: now)
        let bytes = Array(lines.map { "\(stamp) \($0)\n" }.joined().utf8)
        guard OwnFile.isOwnPlain(fd) else { return false }
        return bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) } == bytes.count
    }

    /// Rewrites the job definition at `url` when one is there and its text differs from `plist(executable:)`. The new
    /// file replaces the old one by rename, so a link at `url` is replaced, never written through. True when it rewrote:
    /// the caller then reloads the job.
    public static func refresh(at url: URL, executable: String) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        let new = Data(plist(executable: executable).utf8)
        if (st.st_mode & S_IFMT) == S_IFREG, st.st_nlink == 1, (try? Data(contentsOf: url)) == new { return false }
        return (try? new.write(to: url, options: .atomic)) != nil
    }
}
