using System.ComponentModel;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;

internal static class PermissionHelper
{
    // BUILTIN\Users
    private const string UsersSid = "*S-1-5-32-545";

    internal static bool IsElevated() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent())
            .IsInRole(WindowsBuiltInRole.Administrator);

    internal static string GetState(string path)
    {
        try
        {
            if (!File.Exists(path)) return "Unknown (file missing)";
            if (!IsNtfs(path)) return "Unknown (non-NTFS volume; ACL lock unavailable)";
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            bool denied = false, allowed = false;
            foreach (FileSystemAccessRule rule in new FileInfo(path).GetAccessControl()
                         .GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (!users.Equals(rule.IdentityReference)) continue;
                if (!rule.FileSystemRights.HasFlag(FileSystemRights.ExecuteFile)) continue;
                if (rule.AccessControlType == AccessControlType.Deny) denied = true;
                else allowed = true;
            }
            if (denied) return "Locked (execute denied for Users)";
            return allowed
                ? "Allowed (execute granted to Users)"
                : "Default/inherited (no explicit Users execute ACE)";
        }
        catch (Exception ex)
        {
            return "Unknown (" + ex.Message + ")";
        }
    }

    internal static bool Set(string path, bool allowExecute) =>
        Request(path, allowExecute ? "unlock" : "lock");

    internal static bool Release(string path, bool restoreAccess) =>
        restoreAccess ? Request(path, "allow") : !StartupLock.Enrolled(path) || Request(path, "forget");

    // Enroll and change permissions in the same administrator approval.
    internal static bool Request(string path, string mode)
    {
        if (!IsValidInternalMode(mode)) throw new ArgumentException("Unknown permission operation.");
        int exitCode;
        try
        {
            if (mode != "forget" && (!File.Exists(path) || !IsNtfs(path))) return false;
            if (IsElevated())
            {
                exitCode = RunInternal(mode, path);
            }
            else
            {
                string exe = Environment.ProcessPath
                    ?? Process.GetCurrentProcess().MainModule?.FileName
                    ?? throw new InvalidOperationException("Cannot locate own executable for elevation.");
                var startInfo = new ProcessStartInfo(exe)
                {
                    Verb = "runas",
                    UseShellExecute = true
                };
                startInfo.ArgumentList.Add("--internal-acl");
                startInfo.ArgumentList.Add(mode);
                startInfo.ArgumentList.Add(path);
                using var helper = Process.Start(startInfo);
                if (helper == null) return false;
                helper.WaitForExit();
                exitCode = helper.ExitCode;
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException("Windows administrator approval was cancelled.", ex);
        }
        if (exitCode == 5)
            throw new UnauthorizedAccessException($"Windows denied permission to change {Path.GetFileName(path)}. Check whether the administrator account can change permissions on this file. {GetState(path)}");
        if (exitCode == 4)
            throw new InvalidOperationException("Use a regular EXE on a fixed NTFS drive without hard links or symbolic links.");
        if (exitCode == 6)
            throw new InvalidOperationException("Windows could not configure blocked attempts. Check File System failure auditing and the file's auditing permissions.");
        if (exitCode == 7)
            throw new InvalidOperationException("Update protection could not be confirmed. Close Riot Client, finish any repair and use Lock now again. " + GetState(path));
        if (exitCode == 3)
            throw new InvalidOperationException("Startup protection failed. Use a published build and check Task Scheduler, administrator approval and the NTFS file. " + GetState(path));
        if (exitCode != 0) return false;
        if (mode is "monitor-on" or "monitor-off") return AttemptAudit.Configured(path) == (mode == "monitor-on");
        if (mode == "forget") return !StartupLock.Enrolled(path);
        if (mode == "enroll") return StartupLock.Covers(path);
        return GetState(path).StartsWith(mode is "allow" or "unlock" or "timed-game" ? "Allowed" : "Locked", StringComparison.Ordinal);
    }

    // Entry point for the elevated helper child. Refuses to run unelevated so
    // the ACL change can never happen without the Windows admin prompt.
    internal static int RunInternal(string mode, string path)
    {
        if (!IsElevated() || !IsValidInternalMode(mode)) return 2;
        try
        {
            path = Path.GetFullPath(path);
            if (mode == "forget") { StartupLock.Forget(path); return 0; }
            if (!File.Exists(path) || !IsNtfs(path)) return 1;
            if (mode == "timed-game")
            {
                if (!TimedSession.IsValorant(path)) return 2;
                var game = StartupLock.ValidateTarget(path);
                game.Relock();
                StartupLock.Enroll(path);
                try { UpdateGuard.Start(path); }
                catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 7; }
                game.ApplyLock(false);
                return 0;
            }
            if (mode is "monitor-on" or "monitor-off")
            {
                try
                {
                    if (mode == "monitor-on")
                    {
                        if (!StartupLock.MatchesTarget(path)) throw new InvalidOperationException("Use Lock now first.");
                        StartupLock.Enroll(path);
                        AttemptAudit.Enable(path);
                    }
                    else AttemptAudit.Disable(path);
                    return 0;
                }
                catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 6; }
            }
            if (mode is "unlock" or "enroll")
            {
                // Never open an access window until recovery is durable.
                StartupLock.Enroll(path);
                if (mode == "enroll")
                {
                    if (TimedSession.IsValorant(path) && AppAccess.IsLocked(path))
                    {
                        StartupTarget.Capture(path).Relock();
                        UpdateGuard.Start(path);
                    }
                    return 0;
                }
            }
            if (mode is "allow" or "unlock") UpdateGuard.Stop(path);
            if (mode is "allow" or "deny")
            {
                if (RunIcacls(path, mode == "allow") != 0) return 5;
            }
            else StartupLock.ValidateTarget(path).ApplyLock(mode == "lock");
            // A broken scheduler must never prevent a requested lock.
            if (mode == "lock")
            {
                StartupLock.Enroll(path);
                try { UpdateGuard.Start(path); }
                catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 7; }
                if (AttemptAudit.Configured(path) && !AttemptAudit.Active(path)) AttemptAudit.Enable(path);
            }
            if (mode == "allow") StartupLock.Forget(path);
            return 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
        { Console.Error.WriteLine(ex.Message); return 5; }
        catch (InvalidDataException ex) { Console.Error.WriteLine(ex.Message); return 4; }
        catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 3; }
    }

    private static bool IsValidInternalMode(string mode) =>
        mode is "allow" or "deny" or "lock" or "unlock" or "enroll" or "forget" or "monitor-on" or "monitor-off" or "timed-game";

    private static bool IsNtfs(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            return root != null
                && string.Equals(new DriveInfo(root).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    internal static int RunIcacls(string path, bool allowExecute)
    {
        if (allowExecute)
        {
            int remove = RunIcaclsCore(path, "/remove:d", UsersSid);
            if (remove != 0) return remove;
            return RunIcaclsCore(path, "/grant", UsersSid + ":RX");
        }
        return RunIcaclsCore(path, "/deny", UsersSid + ":(RD,X)");
    }

    private static int RunIcaclsCore(string path, params string[] args)
    {
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "icacls.exe"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(path);
        foreach (string arg in args) startInfo.ArgumentList.Add(arg);
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start icacls.exe.");
        process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode;
    }
}
