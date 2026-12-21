using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

// An administrator approves a specific local file. A replacement or redirected
// path must never turn the boot task into a way to change another file's ACL.
internal sealed record StartupTarget(string TargetPath, uint Volume, ulong FileId)
{
    private const uint ReadAttributes = 0x80, ReadControl = 0x20000, WriteDac = 0x40000, OpenReparsePoint = 0x200000;
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    private static SafeFileHandle Open(string path, uint access)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1..3] != @":\" ||
            path[3..].Contains(':') || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFullPath(path) != path || new DriveInfo(path[..3]) is not { DriveFormat: "NTFS", DriveType: DriveType.Fixed })
            throw new InvalidDataException("Startup locking requires a local EXE on a fixed NTFS drive.");

        var handle = CreateFileW(path, access, FileShare.ReadWrite, 0, FileMode.Open, OpenReparsePoint, 0);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastWin32Error();
        handle.Dispose();
        if (error == 5 && (access & ~(ReadAttributes | ReadControl | WriteDac)) == 0 && PermissionHelper.IsElevated())
            return OpenLegacyAcl(path, access);
        throw new Win32Exception(error);
    }

    // Pre-0.6 locks denied READ_CONTROL even to a non-owner administrator.
    // Retry only the ACL handle with backup semantics. WRITE_DAC still has
    // to be granted by Windows. Never take ownership or request file data.
    private static SafeFileHandle OpenLegacyAcl(string path, uint access)
    {
        const uint backupSemantics = 0x02000000;
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.AdjustPrivileges | TokenAccessLevels.Query);
        if (!LookupPrivilegeValueW(null, "SeBackupPrivilege", out var privilege))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var enable = new Privileges { Count = 1, Id = privilege, Attributes = 2 };
        if (!AdjustTokenPrivileges(identity.AccessToken, false, ref enable, Marshal.SizeOf<Privileges>(),
                out var previous, out _) || Marshal.GetLastWin32Error() != 0)
            throw new UnauthorizedAccessException("Windows cannot inspect the old lock.");
        try
        {
            var handle = CreateFileW(path, access, FileShare.ReadWrite, 0, FileMode.Open,
                OpenReparsePoint | backupSemantics, 0);
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            return handle;
        }
        finally
        {
            AdjustTokenPrivileges(identity.AccessToken, false, ref previous, Marshal.SizeOf<Privileges>(), out _, out _);
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct Privileges { public uint Count; public long Id; public uint Attributes; }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long value);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
        ref Privileges state, int bytes, out Privileges old, out int returned);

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
        using var handle = Open(path, ReadAttributes);
        return Identify(path, handle);
    }

    public void Relock() => ApplyLock(true);

    internal SafeFileHandle HoldForUpdates()
    {
        var handle = File.OpenHandle(TargetPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (Identify(TargetPath, handle) != this) throw new IOException("The EXE changed before it could be protected.");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    internal void ApplyLock(bool locked)
    {
        // Check and modify the same handle. Never launch or read the EXE.
        using var handle = Open(TargetPath, ReadAttributes | ReadControl | WriteDac);
        if (Identify(TargetPath, handle) != this)
            throw new InvalidDataException("The registered file was replaced. Check it before registering again.");
        using var stream = new FileStream(handle, FileAccess.Read);
        var acl = stream.GetAccessControl();
        UpdateRules(acl, locked, TimedSession.IsValorant(TargetPath));
        stream.SetAccessControl(acl);
        if (Locked(stream.GetAccessControl()) != locked)
            throw new IOException("Windows did not confirm the requested execute permission.");
    }

    private static bool Locked(FileSecurity security) =>
        security.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Any(r => r.IdentityReference.Equals(Users) && r.AccessControlType == AccessControlType.Deny &&
                      r.FileSystemRights.HasFlag(FileSystemRights.ExecuteFile));

    internal static void UpdateRules(FileSecurity acl, bool locked, bool riot)
    {
        // ReadAndExecute also denies READ_CONTROL and attributes, so a user
        // who does not own the EXE can no longer inspect the resulting ACL.
        // Riot Client needs to read its game for verification and repair.
        const FileSystemRights dataAndExecute = FileSystemRights.ReadData | FileSystemRights.ExecuteFile;
        var rx = riot ? FileSystemRights.ExecuteFile : dataAndExecute;
        // icacls RX includes Synchronize. Constructing a new .NET deny rule
        // strips that bit, so remove the actual ACE we found on disk.
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (!rule.IdentityReference.Equals(Users) || rule.AccessControlType != AccessControlType.Deny) continue;
            var rights = rule.FileSystemRights & ~FileSystemRights.Synchronize;
            if (locked && rule.FileSystemRights == rx) continue;
            if (rights is FileSystemRights.ReadAndExecute or dataAndExecute || (riot && rights == FileSystemRights.ExecuteFile))
                acl.RemoveAccessRuleSpecific(rule);
        }
        if (!locked)
        {
            acl.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            return;
        }
        if (!Locked(acl)) acl.AddAccessRule(new FileSystemAccessRule(Users, rx, AccessControlType.Deny));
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
