using System.Text;

internal static class Program
{
    private static readonly AppStore Store = new();

    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args is [StartupLock.BootArgument]) return StartupLock.Run();
            if (args is [UpdateGuard.Command, var key, var nonce]) return UpdateGuard.Run(key, nonce);
            if (args is ["--refresh-startup-lock"]) return StartupLock.RefreshWorker();
            if (args is ["--uninstall-startup-lock"]) return StartupLock.Uninstall();
            if (args is ["--internal-acl", var mode, var file]) return PermissionHelper.RunInternal(mode, file);

            if (args.Length == 0) { Usage(); return 0; }
            var command = args[0].ToLowerInvariant();
            if (command == "--version") { Console.WriteLine(typeof(Program).Assembly.GetName().Version!.ToString(3)); return 0; }
            if (command == "history" && args.Length <= 2)
            {
                PrintHistory(Store.History.History(args.Length == 2 ? Path.GetFullPath(args[1]) : null));
                return 0;
            }
            if (command is "allow" or "deny" && args.Length == 2)
            {
                // Administrator recovery remains available with a missing or damaged catalog.
                bool ok = PermissionHelper.Request(Path.GetFullPath(args[1]), command);
                Store.History.Write(Path.GetFullPath(args[1]), $"Administrator {command}", ok ? "Confirmed" : "Failed");
                Console.WriteLine($"{(ok ? "Confirmed" : "Failed")}: {args[1]} — {PermissionHelper.GetState(args[1])}");
                return ok ? 0 : 1;
            }

            var catalog = Store.Load();
            if (command == "register" && args.Length == 2)
            {
                var pass = catalog == null ? NewPasscode() : ReadSecret("Master passcode: ");
                var access = new AppAccess(Store, catalog, pass, firstRegistration: true);
                access.Register(args[1]);
                Console.WriteLine($"Registered and locked {Path.GetFullPath(args[1])}");
                return 0;
            }
            if (catalog == null) throw new InvalidOperationException("No registration. Use ExeGuard register <path-to-exe>.");
            switch (command)
            {
                case "monitor-on" or "monitor-off" or "attempts" when args.Length <= 2:
                    var monitored = Select(catalog, args.ElementAtOrDefault(1));
                    if (command == "attempts") { PrintHistory(AttemptAudit.Read(monitored.TargetPath)); return 0; }
                    if (command == "monitor-on")
                        Console.WriteLine("Enabling Windows File System failure auditing and a failed-execution audit rule for " + monitored.TargetPath);
                    if (!PermissionHelper.Request(monitored.TargetPath, command))
                        throw new InvalidOperationException("Could not confirm the monitoring change.");
                    var change = command == "monitor-on" ? "Monitoring enabled" : "Monitoring disabled";
                    Store.History.Write(monitored.TargetPath, change);
                    Console.WriteLine(change);
                    return 0;
                case "status" when args.Length <= 2:
                    IEnumerable<RegisteredApp> targets = args.Length == 2 ? [Select(catalog, args[1])] : catalog.Applications;
                    Console.WriteLine($"{catalog.Applications.Length} registered EXE(s).");
                    foreach (var app in targets)
                    {
                        string integrity;
                        try { integrity = app.MatchesFile() ? "OK" : "MISMATCH"; }
                        catch (UnauthorizedAccessException) { integrity = "UNKNOWN (locked)"; }
                        catch (IOException ex) { integrity = "UNKNOWN (" + ex.Message + ")"; }
                        Console.WriteLine($"Target: {app.TargetPath}\nExpected SHA-256: {app.Sha256}\nIntegrity: {integrity}");
                        Console.WriteLine($"Execute permission: {PermissionHelper.GetState(app.TargetPath)}\nDuration: {app.Minutes} minutes");
                        Console.WriteLine($"Lock at Windows startup: {(StartupLock.Covers(app.TargetPath) ? "Enabled" : "Not verified")}");
                        Console.WriteLine($"Blocked attempts: {(AttemptAudit.Configured(app.TargetPath) ? "Configured" : "Off")}");
                        if (TimedSession.IsValorant(app.TargetPath))
                            Console.WriteLine($"Update protection: {(UpdateGuard.Active(app.TargetPath) ? "Active" : "Not verified")}");
                    }
                    return 0;
                case "review-update" when args.Length <= 2:
                    var game = Select(catalog, args.ElementAtOrDefault(1));
                    Authenticate(catalog).ReviewUpdate(game.TargetPath, (before, after) =>
                    {
                        Console.Write($"{game.TargetPath}\nPrevious SHA-256: {before}\nCurrent SHA-256: {after}\nTrust the Riot update and keep it locked? [y/N] ");
                        return string.Equals(Console.ReadLine(), "y", StringComparison.OrdinalIgnoreCase);
                    });
                    return 0;
                case "enable-startup-lock" when args.Length == 1:
                    var failedEnrollment = false;
                    foreach (var app in catalog.Applications)
                    {
                        try
                        {
                            using var lease = Store.Reserve(app.TargetPath);
                            Store.CheckCurrent(catalog);
                            if (!AppAccess.IsLocked(app.TargetPath) && !app.MatchesFile())
                                throw new InvalidDataException("Registered EXE changed. Check the file first.");
                            if (!PermissionHelper.Request(app.TargetPath, "enroll"))
                                throw new InvalidOperationException("Could not verify startup protection.");
                            Console.WriteLine($"Startup lock enabled: {app.TargetPath}");
                        }
                        catch (Exception ex)
                        {
                            failedEnrollment = true;
                            Console.Error.WriteLine($"{app.TargetPath} — {ex.Message}");
                        }
                    }
                    return failedEnrollment ? 1 : 0;
                case "run" when args.Length is 2 or 3:
                    if (!int.TryParse(args[1], out var minutes) || minutes is < 1 or > 1440)
                        throw new ArgumentException("Choose a duration of 1 to 1440 minutes.");
                    var selected = Select(catalog, args.ElementAtOrDefault(2));
                    var running = Authenticate(catalog).Run(selected.TargetPath, minutes);
                    Console.WriteLine($"{minutes}-minute session. {running.Session.StartMessage}");
                    Console.WriteLine(await running.FinishAsync(Console.WriteLine));
                    return 0;
                case "lock" or "unlock" or "remove" when args.Length <= 2:
                    var target = Select(catalog, args.ElementAtOrDefault(1));
                    var access = Authenticate(catalog);
                    if (command == "remove")
                    {
                        bool missing = !File.Exists(target.TargetPath);
                        Console.Write(missing
                            ? $"Cannot find {target.TargetPath}. Forget it without clearing any existing lock? [y/N] "
                            : $"Unlock and remove {target.TargetPath} from the list? [y/N] ");
                        if (!string.Equals(Console.ReadLine(), "y", StringComparison.OrdinalIgnoreCase)) return 1;
                        access.Remove(target.TargetPath, confirmMissing: missing);
                    }
                    else access.SetAccess(target.TargetPath, command == "unlock");
                    Console.WriteLine($"{command} completed for {target.TargetPath}");
                    return 0;
                case "lock-all" or "unlock-all" when args.Length == 1:
                    var batch = Authenticate(catalog);
                    bool failed = false;
                    foreach (var app in catalog.Applications)
                    {
                        try
                        {
                            batch.SetAccess(app.TargetPath, command == "unlock-all");
                            Console.WriteLine($"{app.TargetPath} — {PermissionHelper.GetState(app.TargetPath)}");
                        }
                        catch (Exception ex) { failed = true; Console.Error.WriteLine($"{app.TargetPath} — {ex.Message}"); }
                    }
                    return failed ? 1 : 0;
                case "change-passcode" when args.Length == 1:
                    Authenticate(catalog).ChangePasscode(NewPasscode());
                    Console.WriteLine("Master passcode updated for all registrations.");
                    return 0;
                default: Usage(); return 2;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine("Error: " + ex.Message); return 1; }
    }

    private static void PrintHistory(Activity[] records)
    {
        if (records.Length == 0) Console.WriteLine("No matching activity.");
        foreach (var item in records)
            Console.WriteLine($"{item.Time:O}  {item.Action}  {item.Account}  {item.Path}  {item.Details}");
    }

    private static AppAccess Authenticate(AppCatalog catalog) => new(Store, catalog, ReadSecret("Master passcode: "));

    private static RegisteredApp Select(AppCatalog catalog, string? path)
    {
        if (path != null) return catalog.Find(Path.GetFullPath(path));
        if (catalog.Applications.Length == 1) return catalog.Applications[0];
        throw new ArgumentException("Specify the EXE path. Use ExeGuard status to list registered applications.");
    }

    private static string NewPasscode()
    {
        var pass = ReadSecret("New master passcode (at least 8 characters): ");
        if (pass != ReadSecret("Confirm master passcode: ")) throw new ArgumentException("Passcodes do not match.");
        return pass;
    }

    private static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return sb.ToString(); }
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
    }

    private static void Usage() => Console.WriteLine("""
        ExeGuard — one master passcode per Windows account
          ExeGuard register <path-to-exe>
          ExeGuard status [path-to-exe]
          ExeGuard history [path-to-exe]
          ExeGuard monitor-on|monitor-off [path-to-exe]
          ExeGuard attempts [path-to-exe]  (administrator)
          ExeGuard enable-startup-lock  (enroll existing registrations)
          ExeGuard review-update [path-to-exe]  (verify and lock a VALORANT update)
          ExeGuard run <minutes: 1..1440> [path-to-exe]
          ExeGuard lock|unlock|remove [path-to-exe]
          ExeGuard lock-all|unlock-all
          ExeGuard change-passcode
          ExeGuard allow|deny <path-to-exe>  (administrator recovery)
        Supply a path when more than one EXE is registered.
        File owners and administrators can still change permissions.
        """);
}
