// One authorization per action or bulk operation. The caller discards this
// object after the operation. A running timer never holds the passcode.
internal sealed class AppAccess
{
    private readonly AppStore _store;
    private readonly Func<string, bool, bool> _set;
    private readonly Func<string, bool> _covered;
    private readonly Func<string, bool, bool> _release;
    private readonly Func<string, bool> _timedGame;
    private AppCatalog? _saved;
    private AppCatalog _catalog;

    public AppAccess(AppStore store, AppCatalog? displayed, string passcode, bool firstRegistration = false,
        Func<string, bool, bool>? setPermission = null, Func<string, bool>? covered = null,
        Func<string, bool, bool>? release = null)
    {
        _store = store;
        _set = setPermission ?? PermissionHelper.Set;
        _timedGame = setPermission == null ? path => PermissionHelper.Request(path, "timed-game")
            : path => setPermission(path, true);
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
        try
        {
            if (!_set(path, allow))
                throw new InvalidOperationException($"Windows did not confirm {(allow ? "unlock" : "lock")}. " +
                    $"Check the administrator prompt and file permissions. {PermissionHelper.GetState(path)}");
            _store.History.Write(path, allow ? "Unlocked" : "Locked");
        }
        catch (Exception ex)
        {
            _store.History.Write(path, allow ? "Unlock failed" : "Lock failed", ex.Message);
            throw;
        }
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
        _store.History.Write(path, "Registered");
        try { Set(path, false); }
        catch (Exception ex) { throw new InvalidOperationException("Registered, but the lock was not confirmed. " + ex.Message, ex); }
    }

    private void GrantVerified(RegisteredApp app, bool timed)
    {
        string path = app.TargetPath;
        if (!File.Exists(path)) throw new FileNotFoundException("Registered EXE is missing or inaccessible.");
        bool grant = !PermissionHelper.GetState(path).StartsWith("Allowed", StringComparison.Ordinal);
        bool game = TimedSession.IsValorant(path);
        if (game)
        {
            // Readable game updates can be rejected before lifting the lock.
            bool changed;
            try { changed = !app.MatchesFile(); }
            catch (UnauthorizedAccessException) { changed = false; } // legacy RX lock
            if (changed)
            {
                Set(path, false);
                _store.History.Write(path, "Update detected", "Kept locked pending review.");
                throw new InvalidDataException("VALORANT changed. Verify the update, then use Review update to approve and lock it.");
            }
        }
        if (game && timed)
        {
            if (!_timedGame(path)) throw new IOException("Windows could not confirm protected timed access.");
            _store.History.Write(path, "Unlocked", "Timed access with updates blocked.");
        }
        else if (grant || (game && UpdateGuard.Active(path))) Set(path, true);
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

    internal void ReviewUpdate(string path, Func<string, string, bool> approve)
    {
        var app = _catalog.Find(path);
        if (!TimedSession.IsValorant(app.TargetPath)) throw new ArgumentException("Choose the registered VALORANT executable.");
        using var lease = _store.Reserve(app.TargetPath);
        _store.CheckCurrent(_saved);
        Set(app.TargetPath, false);
        var identity = StartupTarget.Capture(app.TargetPath);
        using var hold = identity.HoldForUpdates();
        string hash = RegisteredApp.HashFile(app.TargetPath);
        if (!approve(app.Sha256, hash))
        {
            _store.History.Write(app.TargetPath, "Update declined", "File remains locked.");
            return;
        }
        if (StartupTarget.Capture(app.TargetPath) != identity) throw new IOException("The reviewed file changed. Try again.");
        Save(_catalog with { Applications = _catalog.Applications
            .Select(a => a == app ? a with { Sha256 = hash } : a).ToArray() });
        _store.History.Write(app.TargetPath, "Update approved", "Verified registration saved. File remains locked.");
    }

    public void SetAccess(string path, bool allow)
    {
        var app = _catalog.Find(path);
        using var lease = _store.Reserve(app.TargetPath);
        _store.CheckCurrent(_saved);
        if (allow) GrantVerified(app, timed: false);
        else if (!IsLocked(app.TargetPath) || !_covered(app.TargetPath) ||
                 (TimedSession.IsValorant(app.TargetPath) && !UpdateGuard.Active(app.TargetPath)))
            Set(app.TargetPath, false);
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
            _store.History.Write(app.TargetPath, "Removed", grant ? "Restored direct access." : "Registration removed.");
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
                _store.History.Write(app.TargetPath, "Timer started", $"{minutes} min. {session.StartMessage}");
                return new RunningApp(app.TargetPath, session, lease, _set, _store.History);
            }
            catch (Exception ex)
            {
                _store.History.Write(app.TargetPath, "Start failed", ex.Message);
                try { Set(app.TargetPath, false); }
                catch (Exception rollback) { throw new InvalidOperationException(ex.Message + " Re-lock failed. " + rollback.Message, ex); }
                throw;
            }
        }
        catch { lease.Dispose(); throw; }
    }
}

internal sealed class RunningApp(string path, TimedSession session, IDisposable lease,
    Func<string, bool, bool> setPermission, ActivityLog history)
{
    public TimedSession Session => session;
    public async Task<string> FinishAsync(Action<string> log)
    {
        using (lease)
        using (session)
        {
            try
            {
                var outcome = await session.WaitAsync();
                history.Write(path, "Timer ended", outcome);
                log(outcome);
            }
            catch (Exception ex)
            {
                history.Write(path, "Timer failed", ex.Message);
                throw;
            }
            finally
            {
                log("Locking again. Approve the Windows prompt if asked.");
                try
                {
                    if (!await Task.Run(() => setPermission(path, false)))
                        throw new InvalidOperationException("Could not confirm the lock. Check the EXE and use Lock now.");
                    history.Write(path, "Locked", "Timed access ended.");
                }
                catch (Exception ex)
                {
                    history.Write(path, "Lock failed", ex.Message);
                    throw;
                }
            }
            return "Locked again.";
        }
    }
}
