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

    // Grants (allow) or revokes (deny) ReadAndExecute for Users. When not
    // elevated, relaunches this same EXE hidden (`--internal-acl ...`) via the
    // standard Windows UAC "runas" verb and waits for it. Returns true only
    // when the resulting ACL state matches the requested state.
    internal static bool Set(string path, bool allowExecute)
    {
        try
        {
            if (!File.Exists(path) || !IsNtfs(path)) return false;
            int exitCode;
            if (IsElevated())
            {
                exitCode = RunIcacls(path, allowExecute);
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
                startInfo.ArgumentList.Add(allowExecute ? "allow" : "deny");
                startInfo.ArgumentList.Add(path);
                using var helper = Process.Start(startInfo);
                if (helper == null) return false;
                helper.WaitForExit();
                exitCode = helper.ExitCode;
            }
            if (exitCode != 0) return false;
            string state = GetState(path);
            return allowExecute
                ? state.StartsWith("Allowed", StringComparison.Ordinal)
                : state.StartsWith("Locked", StringComparison.Ordinal);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return false; // User declined the Windows UAC prompt.
        }
        catch
        {
            return false;
        }
    }

    // Entry point for the elevated helper child. Refuses to run unelevated so
    // the ACL change can never happen without the Windows admin prompt.
    internal static int RunInternal(bool allowExecute, string path)
    {
        if (!IsElevated()) return 2;
        try { return RunIcacls(path, allowExecute); }
        catch { return 1; }
    }

    internal static bool IsValidInternalMode(string mode) => mode is "allow" or "deny";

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
        return RunIcaclsCore(path, "/deny", UsersSid + ":(RX)");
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
