using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

// An administrator approves a specific local file. A replacement or redirected
// path must never turn the boot task into a way to change another file's ACL.
internal sealed record StartupTarget(string TargetPath, uint Volume, ulong FileId)
{
    private const uint ReadControl = 0x20000, WriteDac = 0x40000, OpenReparsePoint = 0x200000;
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    private static SafeFileHandle Open(string path, uint access)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1..3] != @":\" ||
            path[3..].Contains(':') || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFullPath(path) != path || new DriveInfo(path[..3]) is not { DriveFormat: "NTFS", DriveType: DriveType.Fixed })
            throw new InvalidDataException("Startup locking requires a local EXE on a fixed NTFS drive.");

        var handle = CreateFileW(path, access, FileShare.ReadWrite, 0, FileMode.Open, OpenReparsePoint, 0);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        return handle;
    }

    private static StartupTarget Identify(string path, SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (info.Links != 1 || (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidDataException("Choose a regular EXE without hard links or symbolic links.");
        return new(path, info.Volume, ((ulong)info.IndexHigh << 32) | info.IndexLow);
    }

    public static StartupTarget Capture(string path)
    {
        // Zero access also works when Users have already been denied RX.
        using var handle = Open(path, 0);
        return Identify(path, handle);
    }

    public void Relock()
    {
        // Check and modify the same handle. Never launch or read the EXE.
        using var handle = Open(TargetPath, ReadControl | WriteDac);
        if (Identify(TargetPath, handle) != this)
            throw new InvalidDataException("The registered file was replaced. Check it before registering again.");
        using var stream = new FileStream(handle, FileAccess.Read);
        var acl = stream.GetAccessControl();
        const FileSystemRights rx = FileSystemRights.ReadAndExecute;
        static bool Locked(FileSecurity security) =>
            security.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(r => r.IdentityReference.Equals(Users) && r.AccessControlType == AccessControlType.Deny &&
                          (r.FileSystemRights & rx) == rx);
        if (Locked(acl)) return;
        acl.RemoveAccessRule(new FileSystemAccessRule(Users, rx, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(Users, rx, AccessControlType.Deny));
        stream.SetAccessControl(acl);
        if (!Locked(stream.GetAccessControl())) throw new IOException("Windows did not confirm the startup lock.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoByHandle
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share,
        nint security, FileMode mode, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfoByHandle info);
}
