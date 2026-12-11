import Foundation

/// A file Hushporter writes in place (appends to) inside its state folder, which an agent running as the same user can
/// also write in. The agent could plant a link there so a write lands in one of the user's other files: a symbolic link
/// (O_NOFOLLOW refuses it) or a hard link, another name for that file, which O_NOFOLLOW cannot see. So the file must be a
/// plain file with exactly one name, owned by this user, when it is opened and again before each write (a name can be
/// added later). Files written whole are written atomically instead (a new file renamed over the path), which a link
/// at the path cannot redirect.
public enum OwnFile {
    /// Opens `path` for appending, made 0600 when missing; `read` also allows reading. -1 when it cannot be opened or is
    /// not a plain file with one name owned by this user (errno EPERM then).
    public static func open(_ path: String, read: Bool = false) -> Int32 {
        let fd = Darwin.open(path, (read ? O_RDWR : O_WRONLY) | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return -1 }
        guard isOwnPlain(fd) else { close(fd); errno = EPERM; return -1 }
        return fd
    }

    /// Whether the open file is a plain file with exactly one name, owned by this user.
    public static func isOwnPlain(_ fd: Int32) -> Bool {
        var st = stat()
        return fstat(fd, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1 && st.st_uid == getuid()
    }
}
