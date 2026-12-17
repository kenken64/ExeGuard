using System.Security.Cryptography;
using System.Text.Json;

static void Check(bool pass, string label)
{
    if (!pass) throw new Exception(label);
    Console.WriteLine($"PASS {label}");
}

static void Reject<T>(Action action, string label) where T : Exception
{
    try { action(); }
    catch (T) { Console.WriteLine($"PASS {label}"); return; }
    throw new Exception($"Expected rejection: {label}");
}

if (args.Length != 1 || !File.Exists(args[0])) throw new ArgumentException("Supply the published HelloWorld.exe.");
var folder = Directory.CreateTempSubdirectory("ExeGuardMultiSmoke-").FullName;
var config = Path.Combine(folder, "config.json");
var store = new AppStore(folder);
var first = Path.Combine(folder, "HelloWorld.exe");
var second = Path.Combine(folder, "HelloWorld2.exe");
var pass = Guid.NewGuid().ToString("N");
var replacement = Guid.NewGuid().ToString("N");
bool decline = false;
bool SetPermission(string path, bool allow)
{
    // Only change ACLs on disposable copies owned by this test account.
    if (path != first && path != second) throw new InvalidOperationException("Unexpected test path.");
    return !decline && PermissionHelper.RunIcacls(path, allow) == 0;
}

AppAccess Open(string password) => new(store, store.Load(), password, setPermission: SetPermission);
try
{
    File.Copy(args[0], first);
    File.Copy(args[0], second);
    var master = AppCatalog.Create(pass, []);
    var legacy = JsonSerializer.Serialize(new
    {
        TargetPath = first, Sha256 = RegisteredApp.HashFile(first),
        master.Salt, master.PasswordHash, master.Iterations
    });
    File.WriteAllText(config, legacy);
    Check(SetPermission(first, false) && AppAccess.IsLocked(first), "lock first copy");
    var initial = store.Load()!;
    Check(initial.Applications.Single().TargetPath == first && File.ReadAllText(config) == legacy,
        "read legacy registration without unlocking or rewriting");
    Reject<UnauthorizedAccessException>(() => Open(replacement).Register(second), "reject wrong master");
    var stale = Open(pass);
    Open(pass).Register(second);
    Check(AppAccess.IsLocked(first) && AppAccess.IsLocked(second) && store.Load()!.Applications.Length == 2,
        "identical binaries at different paths get independent locks");
    Reject<InvalidOperationException>(() => stale.Remove(first), "reject concurrent stale change");
    Reject<InvalidOperationException>(() => Open(pass).Register(second), "reject duplicate path");
    Open(pass).SetAccess(second, true);
    Check(AppAccess.IsLocked(first) && !AppAccess.IsLocked(second), "unlock only second");
    Open(pass).ChangePasscode(replacement);
    Reject<UnauthorizedAccessException>(() => Open(pass).Remove(first), "old passcode cannot remove");
    Check(!File.ReadAllText(config).Contains(replacement), "no plaintext master");
    decline = true;
    Reject<InvalidOperationException>(() => Open(replacement).Remove(first), "failed unlock cannot remove");
    decline = false;

    var run1 = Open(replacement).Run(first, 1);
    var finish1 = run1.FinishAsync(Console.WriteLine);
    try
    {
        Reject<IOException>(() => Open(replacement).Remove(first), "protect running target across windows");
        var run2 = Open(replacement).Run(second, 2);
        var finish2 = run2.FinishAsync(Console.WriteLine);
        try
        {
            Check(!finish1.IsCompleted && !finish2.IsCompleted, "two concurrent sessions");
            run1.Session.Stop();
            await finish1;
            Check(AppAccess.IsLocked(first) && !AppAccess.IsLocked(second) && !finish2.IsCompleted, "stop only one");
        }
        finally
        {
            if (!finish2.IsCompleted) run2.Session.Stop();
            await finish2;
        }
    }
    finally
    {
        if (!finish1.IsCompleted) run1.Session.Stop();
        await finish1;
    }
    Check(store.Load()!.Applications.Select(a => a.Minutes).SequenceEqual([1, 2]), "save both durations");
    Open(replacement).Remove(second);
    Check(AppAccess.IsLocked(first) && !AppAccess.IsLocked(second) &&
        store.Load()!.Applications.Single().TargetPath == first, "remove and restore only second");
    Open(replacement).Remove(first);
    Check(store.Load()!.Applications.Length == 0, "empty list retains master");
    Reject<UnauthorizedAccessException>(() => Open(pass).Register(first), "last removal does not reset credentials");
    File.WriteAllText(config, "{}");
    Reject<InvalidDataException>(() => store.Load(), "reject damaged configuration");
    File.Delete(config);
    var setup = new AppAccess(store, null, pass, firstRegistration: true, setPermission: SetPermission);
    setup.Register(first);
    setup.Register(second);
    Check(store.Load()!.Applications.Length == 2 && AppAccess.IsLocked(first) && AppAccess.IsLocked(second),
        "fresh setup with multiple selections");
    Open(pass).SetAccess(second, true);
    File.Delete(second);
    Reject<FileNotFoundException>(() => Open(pass).Remove(second), "require confirmation before forgetting missing EXE");
    Open(pass).Remove(second, confirmMissing: true);
    Check(store.Load()!.Applications.Single().TargetPath == first, "forget missing EXE without losing other apps");
}
finally
{
    decline = false;
    foreach (var path in new[] { first, second })
    {
        if (!File.Exists(path)) continue;
        SetPermission(path, true);
        File.Delete(path);
    }
    File.Delete(config);
    Directory.Delete(folder);
}
