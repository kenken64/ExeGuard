// One authorization per action or bulk operation. The caller discards this
// object after the operation. A running timer never holds the passcode.
internal sealed class AppAccess
{
    private readonly AppStore _store;
    private readonly Func<string, bool, bool> _set;
    private readonly Func<string, bool> _covered;
    private readonly Func<string, bool, bool> _release;
    private AppCatalog? _saved;
    private AppCatalog _catalog;

    public AppAccess(AppStore store, AppCatalog? displayed, string passcode, bool firstRegistration = false,
        Func<string, bool, bool>? setPermission = null, Func<string, bool>? covered = null,
        Func<string, bool, bool>? release = null)
    {
        _store = store;
        _set = setPermission ?? PermissionHelper.Set;
        _covered = covered ?? StartupLock.Covers;
        _release = release ?? PermissionHelper.Release;
        _store.CheckCurrent(displayed);
        _saved = displayed;
        if (displayed == null)
        {
            if (!firstRegistration) throw new InvalidOperationException("Add an EXE to set up your master passcode.");
            _catalog = AppCatalog.Create(passcode, []);
        }
        else
        {
            displayed.Verify(passcode);
            _catalog = displayed;
        }
    }

    private void Save(AppCatalog next)
    {
        _store.Save(_saved, next);
        _saved = _catalog = next;
    }

    public void ChangePasscode(string replacement) =>
        Save(AppCatalog.Create(replacement, _catalog.Applications));

    public static bool IsLocked(string path) =>
        PermissionHelper.GetState(path).StartsWith("Locked", StringComparison.Ordinal);

    private void Set(string path, bool allow)
    {
        if (!_set(path, allow))
            throw new InvalidOperationException($"Windows did not confirm {(allow ? "unlock" : "lock")}. " +
                $"Check the administrator prompt and file permissions. {PermissionHelper.GetState(path)}");
    }

    public void Register(string path)
    {
        path = Path.GetFullPath(path);
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
            throw new ArgumentException("Choose an existing EXE.");
        if (string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("ExeGuard cannot lock its own running executable.");
        if (_catalog.Applications.Any(a => string.Equals(a.TargetPath, path, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Already registered. Select this application in the list.");
        using var lease = _store.Reserve(path);
        StartupLock.ValidateTarget(path); // Reject unsupported targets before writing the catalog or denying access.
        if (IsLocked(path)) throw new InvalidOperationException("This EXE is already locked. Restore access before adding it.");
        var app = new RegisteredApp(path, RegisteredApp.HashFile(path));
        // Save before locking so even an interrupted UAC prompt leaves a
        // recoverable registration. Never overwrite an unrelated EXE.
        Save(_catalog with { Applications = [.. _catalog.Applications, app] });
        try { Set(path, false); }
        catch (Exception ex) { throw new InvalidOperationException("Registered, but the lock was not confirmed. " + ex.Message, ex); }
    }

    private void GrantVerified(RegisteredApp app, bool timed)
    {
        string path = app.TargetPath;
        if (!File.Exists(path)) throw new FileNotFoundException("Registered EXE is missing or inaccessible.");
        bool grant = !PermissionHelper.GetState(path).StartsWith("Allowed", StringComparison.Ordinal);
        if (grant) Set(path, true);
        try
        {
            if (!app.MatchesFile()) throw new InvalidDataException("SHA-256 mismatch. Check for a changed or updated EXE.");
            // Older versions could leave direct access granted without a boot task.
            if (!grant && !_covered(path)) Set(path, true);
        }
        catch (Exception ex)
        {
            if (grant || timed)
            {
                try { Set(path, false); }
                catch (Exception rollback) { throw new InvalidOperationException(ex.Message + " Re-lock failed. " + rollback.Message, ex); }
            }
            throw;
        }
    }

    public void SetAccess(string path, bool allow)
    {
        var app = _catalog.Find(path);
        using var lease = _store.Reserve(app.TargetPath);
        _store.CheckCurrent(_saved);
        if (allow) GrantVerified(app, timed: false);
        else if (!IsLocked(app.TargetPath) || !_covered(app.TargetPath)) Set(app.TargetPath, false);
    }

    public void Remove(string path, bool confirmMissing = false)
    {
        var app = _catalog.Find(path);
        using var lease = _store.Reserve(app.TargetPath);
        _store.CheckCurrent(_saved);
        // An installed update may already be accessible but have a new hash.
        // Removing such a record grants no permissions. If a grant is needed,
        // verify the file and keep the registration on any failure.
        if (!confirmMissing && !File.Exists(app.TargetPath))
            throw new FileNotFoundException("Registered EXE is missing or inaccessible.");
        bool grant = File.Exists(app.TargetPath) &&
            !PermissionHelper.GetState(app.TargetPath).StartsWith("Allowed", StringComparison.Ordinal);
        if (!_release(app.TargetPath, grant))
            throw new InvalidOperationException("Windows did not confirm removal. The EXE is still registered.");
        try
        {
            if (grant && !app.MatchesFile()) throw new InvalidDataException("SHA-256 mismatch. Check for a changed or updated EXE.");
            Save(_catalog with { Applications = _catalog.Applications.Where(a => a != app).ToArray() });
        }
        catch
        {
            if (File.Exists(app.TargetPath)) Set(app.TargetPath, false);
            throw;
        }
    }

    public RunningApp Run(string path, int minutes)
    {
        if (minutes is < 1 or > 1440) throw new ArgumentOutOfRangeException(nameof(minutes));
        var app = _catalog.Find(path);
        var lease = _store.Reserve(app.TargetPath);
        try
        {
            _store.CheckCurrent(_saved);
            GrantVerified(app, timed: true);
            try
            {
                if (app.Minutes != minutes)
                    Save(_catalog with { Applications = _catalog.Applications
                        .Select(a => a == app ? a with { Minutes = minutes } : a).ToArray() });
                var session = TimedSession.Start(app.TargetPath, TimeSpan.FromMinutes(minutes));
                return new RunningApp(app.TargetPath, session, lease, _set);
            }
            catch (Exception ex)
            {
                try { Set(app.TargetPath, false); }
                catch (Exception rollback) { throw new InvalidOperationException(ex.Message + " Re-lock failed. " + rollback.Message, ex); }
                throw;
            }
        }
        catch { lease.Dispose(); throw; }
    }
}

internal sealed class RunningApp(string path, TimedSession session, IDisposable lease, Func<string, bool, bool> setPermission)
{
    public TimedSession Session => session;
    public async Task<string> FinishAsync(Action<string> log)
    {
        using (lease)
        using (session)
        {
            try { log(await session.WaitAsync()); }
            finally
            {
                log("Locking again. Approve the Windows prompt if asked.");
                if (!await Task.Run(() => setPermission(path, false)))
                    throw new InvalidOperationException("Could not confirm the lock. Check the EXE and use Lock now.");
            }
            return "Locked again.";
        }
    }
}
