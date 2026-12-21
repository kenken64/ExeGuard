using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

// One on-demand worker per locked VALORANT file. The open handle, not a
// directory watcher, excludes ordinary Windows writers and rename/delete.
internal static class UpdateGuard
{
    internal const string Command = "--hold-locked-game";
    private const string Status = @"SOFTWARE\ExeGuard\UpdateGuards";
    private static string Name(string key) => "ExeGuard - Protect locked game " + key;

    internal static bool Active(string path)
    {
        try
        {
            if (!StartupLock.MatchesTarget(path)) return false;
            string key = StartupLock.Key(path);
            using var status = Registry.LocalMachine.OpenSubKey(Status);
            if (status?.GetValue(key) is not string nonce) return false;
            dynamic task = StartupLock.Scheduler().GetFolder(@"\").GetTask(Name(key));
            return task.State == 4 && task.Definition.Actions[1].Path == StartupLock.Worker &&
                task.Definition.Actions[1].Arguments == $"{Command} {key} {nonce}";
        }
        catch { return false; }
    }

    internal static void Start(string path)
    {
        if (!TimedSession.IsValorant(path) || Active(path)) return;
        string key = StartupLock.Key(path);
        string nonce = Guid.NewGuid().ToString("N");
        dynamic service = StartupLock.Scheduler();
        dynamic definition = StartupLock.TaskDefinition(service, $"{Command} {key} {nonce}");
        dynamic task = service.GetFolder(@"\").RegisterTaskDefinition(Name(key), definition, 6, "SYSTEM", null, 5,
            StartupLock.TaskAcl);
        task.Run(null);
        using var status = Registry.LocalMachine.CreateSubKey(Status);
        for (int i = 0; i < 100; i++)
        {
            Thread.Sleep(100);
            if (status.GetValue(key) as string == nonce && Active(path)) return;
            if (i >= 10 && task.State == 3 && task.LastTaskResult == 1) break;
        }
        throw new IOException("Could not prevent updates. Close Riot Client, finish any repair, and use Lock now again.");
    }

    internal static void Stop(string path)
    {
        if (!TimedSession.IsValorant(path)) return;
        string key = StartupLock.Key(path);
        dynamic folder = StartupLock.Scheduler().GetFolder(@"\");
        try
        {
            dynamic task = folder.GetTask(Name(key));
            if (task.Definition.Actions[1].Path != StartupLock.Worker ||
                !((string)task.Definition.Actions[1].Arguments).StartsWith($"{Command} {key} ", StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected update worker.");
            task.Enabled = false;
            task.Stop(0);
            for (int i = 0; i < 50 && task.GetInstances(0).Count > 0; i++) Thread.Sleep(100);
            if (task.GetInstances(0).Count != 0) throw new IOException("The update lock is still busy.");
            folder.DeleteTask(Name(key), 0);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { }
        using var status = Registry.LocalMachine.OpenSubKey(Status, writable: true);
        status?.DeleteValue(key, false);
    }

    internal static int Run(string key, string nonce)
    {
        if (!PermissionHelper.IsElevated() || key.Length != 64 || !key.All(char.IsAsciiHexDigit) ||
            !Guid.TryParseExact(nonce, "N", out _)) return 2;
        try
        {
            using var list = Registry.LocalMachine.OpenSubKey(StartupLock.RegistryPath);
            if (list?.GetValue(key) is not string json ||
                JsonSerializer.Deserialize<StartupTarget>(json) is not { } target ||
                !TimedSession.IsValorant(target.TargetPath) || StartupLock.Key(target.TargetPath) != key) return 2;
            using var handle = target.HoldForUpdates();
            if (!AppAccess.IsLocked(target.TargetPath)) return 1;
            using var status = Registry.LocalMachine.CreateSubKey(Status);
            status.SetValue(key, nonce);
            ActivityLog.Startup.Write(target.TargetPath, "Updates blocked", "The locked EXE is protected from replacement.");
            // Keep the handle alive even if the interactive launcher exits.
            Thread.Sleep(Timeout.Infinite);
            GC.KeepAlive(handle);
            return 0;
        }
        catch (Exception ex)
        {
            ActivityLog.Startup.Write("", "Update protection failed", ex.Message);
            return 1;
        }
    }
}
