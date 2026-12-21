using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

// The SYSTEM task never opens a user's catalog, runs a target, or grants access.
// Only the elevated permission helper can enroll or forget a file.
internal static class StartupLock
{
    internal const string TaskName = "ExeGuard - Lock registered applications at startup";
    internal const string BootArgument = "--relock-on-boot";
    internal const string RegistryPath = @"SOFTWARE\ExeGuard\StartupLocks";
    internal const string TaskAcl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)";
    internal static readonly string Folder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ExeGuard Startup");
    internal static readonly string Worker = Path.Combine(Folder, "ExeGuardStartup.exe");
    internal static string Key(string path) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToUpperInvariant())));

    internal static bool Enrolled(string path)
    {
        using var list = Registry.LocalMachine.OpenSubKey(RegistryPath);
        return list?.GetValue(Key(path)) is string;
    }

    internal static bool MatchesTarget(string path)
    {
        try
        {
            using var list = Registry.LocalMachine.OpenSubKey(RegistryPath);
            if (list?.GetValue(Key(path)) is not string json ||
                JsonSerializer.Deserialize<StartupTarget>(json) is not { } target) return false;
            return StartupTarget.Capture(path) == target;
        }
        catch { return false; }
    }

    internal static bool Covers(string path) => MatchesTarget(path) && TaskReady();

    internal static dynamic Scheduler()
    {
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)!)!;
        service.Connect();
        return service;
    }

    internal static bool TaskReady()
    {
        if (!File.Exists(Worker)) return false;
        try
        {
            var version = System.Diagnostics.FileVersionInfo.GetVersionInfo(Worker).FileVersion;
            if (version != typeof(StartupLock).Assembly.GetName().Version!.ToString()) return false;
            dynamic task = Scheduler().GetFolder(@"\").GetTask(TaskName);
            dynamic definition = task.Definition;
            string user = definition.Principal.UserId;
            return task.Enabled && !definition.Settings.DisallowStartIfOnBatteries &&
                !definition.Settings.StopIfGoingOnBatteries && definition.Triggers.Count == 1 && definition.Triggers[1].Type == 8 &&
                definition.Triggers[1].Enabled && definition.Actions.Count == 1 &&
                definition.Actions[1].Path == Worker && definition.Actions[1].Arguments == BootArgument &&
                (user is "SYSTEM" or "S-1-5-18" or @"NT AUTHORITY\SYSTEM");
        }
        catch { return false; }
    }

    internal static dynamic TaskDefinition(dynamic service, string? guard = null)
    {
        dynamic definition = service.NewTask(0);
        definition.RegistrationInfo.Description = "Restore NTFS read and execute restrictions on EXEs registered in ExeGuard.";
        definition.Settings.DisallowStartIfOnBatteries = false;
        definition.Settings.StopIfGoingOnBatteries = false;
        definition.Settings.StartWhenAvailable = true;
        definition.Settings.ExecutionTimeLimit = guard == null ? "PT5M" : "PT0S";
        if (guard == null) definition.Triggers.Create(8); // TASK_TRIGGER_BOOT
        else
        {
            definition.RegistrationInfo.Description = "Prevent replacement of a locked VALORANT executable until ExeGuard releases it.";
            definition.Settings.RestartInterval = "PT1M";
            definition.Settings.RestartCount = 3;
        }
        dynamic action = definition.Actions.Create(0); // TASK_ACTION_EXEC
        action.Path = Worker;
        action.Arguments = guard ?? BootArgument;
        action.WorkingDirectory = Folder;
        return definition;
    }

    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("SingleFile", "IL3000",
        Justification = "An empty assembly location is required. A development apphost cannot be copied by itself.")]
    private static void Install(bool refresh = false)
    {
        if (!refresh && TaskReady()) return;
        // Never point a privileged task at a portable build, download folder or
        // user-writable config. The published GUI and CLI are self-contained.
        if (typeof(StartupLock).Assembly.GetName().Name is not ("ExeGuard" or "ExeGuardGui") ||
            !string.IsNullOrEmpty(typeof(StartupLock).Assembly.Location) || Environment.ProcessPath is not { } source)
            throw new InvalidOperationException("Use a published single-file build to enable startup locking.");
        var directory = Directory.CreateDirectory(Folder);
        if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("The startup folder must not be a link.");
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
            AccessControlSections.Owner | AccessControlSections.Access);
        directory.SetAccessControl(acl);
        var temp = Path.Combine(Folder, Path.GetRandomFileName());
        try
        {
            // Inherit the protected directory ACL, never a portable EXE's ACL.
            using (var input = File.OpenRead(source))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }
            File.Move(temp, Worker, overwrite: true);
        }
        finally { File.Delete(temp); }

        dynamic service = Scheduler();
        dynamic definition = TaskDefinition(service);
        // Only SYSTEM and administrators may run or change this task.
        service.GetFolder(@"\").RegisterTaskDefinition(TaskName, definition, 6, "SYSTEM", null, 5, TaskAcl);
        if (!TaskReady()) throw new IOException("Could not verify the Windows startup task.");
    }

    internal static StartupTarget ValidateTarget(string path)
    {
        if (string.Equals(path, Worker, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The startup worker cannot be a lock target.");
        return StartupTarget.Capture(path);
    }

    internal static void Enroll(string path)
    {
        var target = ValidateTarget(path);
        Install();
        using var list = Registry.LocalMachine.CreateSubKey(RegistryPath);
        list.SetValue(Key(path), JsonSerializer.Serialize(target));
        list.Flush();
    }

    // Installer upgrades only refresh an existing machine configuration.
    // Never import paths from an elevated installer's user profile.
    internal static int RefreshWorker()
    {
        if (!PermissionHelper.IsElevated()) return 2;
        using var list = Registry.LocalMachine.OpenSubKey(RegistryPath);
        if (list != null) Install(refresh: true);
        return 0;
    }

    internal static void Forget(string path)
    {
        UpdateGuard.Stop(path);
        AttemptAudit.Disable(path);
        using var list = Registry.LocalMachine.OpenSubKey(RegistryPath, writable: true);
        list?.DeleteValue(Key(path), throwOnMissingValue: false);
    }

    internal static int Recover(IEnumerable<string> entries, Action<string> log, ActivityLog? history = null,
        Action<string>? guard = null)
    {
        int failures = 0;
        foreach (string entry in entries)
        {
            StartupTarget? target = null;
            try
            {
                target = JsonSerializer.Deserialize<StartupTarget>(entry) ?? throw new InvalidDataException();
                target.Relock();
                guard?.Invoke(target.TargetPath);
                history?.Write(target.TargetPath, "Startup lock", "Confirmed locked at Windows startup.");
                log($"Locked {target.TargetPath}");
            }
            catch (Exception ex)
            {
                failures++;
                history?.Write(target?.TargetPath ?? "", "Startup lock failed", ex.Message);
                log($"Startup lock failed. {ex.Message}");
            }
        }
        return failures;
    }

    internal static int Run()
    {
        if (!PermissionHelper.IsElevated()) return 2;
        try
        {
            using var list = Registry.LocalMachine.OpenSubKey(RegistryPath);
            if (list == null) return 0;
            var entries = list.GetValueNames().Select(name => list.GetValue(name) as string ?? "");
            return Recover(entries, Console.WriteLine, ActivityLog.Startup, UpdateGuard.Start) == 0 ? 0 : 1;
        }
        catch { return 1; }
    }

    internal static int Uninstall()
    {
        if (!PermissionHelper.IsElevated()) return 2;
        try
        {
            using (var list = Registry.LocalMachine.OpenSubKey(RegistryPath))
                if (list != null)
                    foreach (var name in list.GetValueNames())
                        if (list.GetValue(name) is string json && JsonSerializer.Deserialize<StartupTarget>(json) is { } target)
                            UpdateGuard.Stop(target.TargetPath);
            AttemptAudit.Uninstall();
            try { Scheduler().GetFolder(@"\").DeleteTask(TaskName, 0); }
            catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { }
            Registry.LocalMachine.DeleteSubKey(RegistryPath, throwOnMissingSubKey: false);
            if (Directory.Exists(Folder) && !File.GetAttributes(Folder).HasFlag(FileAttributes.ReparsePoint))
            {
                File.Delete(Worker);
                if (!Directory.EnumerateFileSystemEntries(Folder).Any()) Directory.Delete(Folder);
            }
            return 0;
        }
        catch { return 1; }
    }
}
