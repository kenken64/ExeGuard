using System.Diagnostics;

// Use copies of this test program only. No game, ACL changes, UAC or real
// registration is involved. The test app exits on its own if a check fails.
string self = Environment.ProcessPath!;
const string marker = "EXEGUARD_SMOKE_CHILD";
if (Environment.GetEnvironmentVariable(marker) is string childPidFile)
{
    if (args.Length == 0)
    {
        using var child = Process.Start(self, "child");
        return;
    }
    if (args[0] == "child")
        File.WriteAllText(childPidFile, Environment.ProcessId.ToString());
    await Task.Delay(TimeSpan.FromSeconds(20));
    return;
}

static void Check(bool condition, string label)
{
    if (!condition) throw new Exception(label);
    Console.WriteLine($"PASS {label}");
}

string work = Directory.CreateTempSubdirectory("ExeGuardSmoke-").FullName;
string pidFile = Path.Combine(work, "child.pid");
string game = Path.Combine(work, "VALORANT-Win64-Shipping.exe");
Environment.SetEnvironmentVariable(marker, pidFile);
try
{
    using (var session = TimedSession.Start(self, TimeSpan.FromSeconds(12)))
    using (var independent = Process.Start(self, "independent")!)
    {
        var wait = session.WaitAsync();
        for (int i = 0; i < 100 && !File.Exists(pidFile); ++i) await Task.Delay(50);
        await Task.Delay(300);
        using var child = Process.GetProcessById(int.Parse(File.ReadAllText(pidFile)));
        Check(!wait.IsCompleted && !child.HasExited, "launcher exit preserves child access");
        session.Stop();
        await wait.WaitAsync(TimeSpan.FromSeconds(5));
        Check(child.HasExited && !independent.HasExited, "Stop affects only the launched job");
        independent.Kill();
        await independent.WaitForExitAsync();
    }

    // Copy the app host and its managed files to an isolated game-like path.
    File.Copy(self, game);
    foreach (string path in Directory.GetFiles(AppContext.BaseDirectory, "TimedSessionSmoke.*"))
    {
        if (Path.GetExtension(path) is ".dll" or ".json")
            File.Copy(path, Path.Combine(work, Path.GetFileName(path)));
    }
    using var existing = Process.Start(game, "existing")!;
    await Task.Delay(300);
    using var timed = TimedSession.Start(game, TimeSpan.FromSeconds(3));
    var expiry = timed.WaitAsync();
    await Task.Delay(300);
    Check(timed.UsesRiotClient && !expiry.IsCompleted, "timer waits for external launch");
    using var launched = Process.Start(game, "new")!;
    await expiry.WaitAsync(TimeSpan.FromSeconds(8));
    Check(launched.HasExited && !existing.HasExited, "expiry leaves older games alone");
    existing.Kill();
    await existing.WaitForExitAsync();
}
finally
{
    Environment.SetEnvironmentVariable(marker, null);
    // Windows can briefly keep the image mapped after process exit.
    for (int attempt = 0; ; ++attempt)
    {
        try { File.Delete(game); break; }
        catch (Exception ex) when (attempt < 30 && ex is UnauthorizedAccessException or IOException)
        {
            await Task.Delay(100);
        }
    }
    File.Delete(pidFile);
    foreach (string extension in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
        File.Delete(Path.Combine(work, "TimedSessionSmoke" + extension));
    Directory.Delete(work);
}
