import Darwin
import Foundation

/// Where this running hushporter really is, for starting itself or a sibling (the import helper, zxcvbn.js) and for
/// any path written somewhere another program will run it (SUDO_ASKPASS, an agent config, a native host manifest).
///
/// Never `CommandLine.arguments[0]`: argv[0] is chosen by whoever execs the binary, so `exec -a /tmp/x/hushporter
/// /usr/local/libexec/hushporter/hushporter ...` would make our own binary start `/tmp/x/hushporter` or a helper
/// planted next to it. The path here comes from the kernel (proc_pidpath), with symlinks resolved. A release build
/// accepts only the installed root-owned path; anywhere else it gives nil and the caller refuses. A debug build
/// accepts the build product it is, since tests and development run it from `.build`.
public enum SelfPath {
    /// The installed binary. install.sh is the only way to put it there.
    public static let installed = "/usr/local/libexec/hushporter/hushporter"
    /// The installed folder: the import helper, hushporter-mcp, hushporter-gate and zxcvbn.js sit here.
    public static let installedFolder = (installed as NSString).deletingLastPathComponent

    /// The one-line refusal a caller prints when `executable` is nil.
    public static let refusal = "hushporter is not running from \(installed), so it will not start itself or its helpers. Run ./install.sh."

    /// The kernel's path for this process, symlinks resolved. Not argv[0].
    public static var running: String? {
        Proc.realPath(getpid()).map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }
    }

    /// This build's own binary: the installed path in release, the running build product in debug; nil otherwise.
    public static var executable: String? {
        #if DEBUG
        return accept(running: running, debug: true)
        #else
        return accept(running: running, debug: false)
        #endif
    }

    /// The folder `executable` is in, for siblings.
    public static var folder: URL? {
        executable.map { URL(fileURLWithPath: $0).deletingLastPathComponent() }
    }

    /// The decision, alone so both branches can be tested from a debug build.
    public static func accept(running: String?, debug: Bool) -> String? {
        guard let running, running.hasPrefix("/") else { return nil }
        if debug { return running }
        let want = URL(fileURLWithPath: installed).resolvingSymlinksInPath().path
        return running == installed || running == want ? installed : nil
    }
}
