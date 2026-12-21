internal sealed partial class MainForm
{
    private static readonly string ProductVersionText = typeof(MainForm).Assembly.GetName().Version!.ToString(3);
    private readonly AppStore _store;
    private AppCatalog? _catalog;
    private bool _busy, _refreshing, _allowClose;
    private readonly Dictionary<string, ActiveRun> _running = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _durations = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Windows.Forms.Timer _clock = new() { Interval = 250 };
    private readonly DataGridView _apps = new();
    private readonly SkinTextBox _path = new() { ReadOnly = true, Name = "TargetPathTextBox" };
    private readonly NoCopyPasswordTextBox _passcode = new() { Name = "RunPasscodeTextBox" };
    private readonly NumericUpDown _minutes = new()
    {
        Name = "MinutesNumericUpDown", Minimum = 1, Maximum = 1440, Value = 15,
        BackColor = Color.FromArgb(3, 26, 2), ForeColor = Color.FromArgb(157, 255, 87),
        Font = new Font("Consolas", 10F)
    };
    private readonly SkinLabel _summary = new() { Name = "StatusLabel" };
    private readonly SkinLabel _startup = new() { Name = "StartupLockStatusLabel" };
    private readonly SkinLabel _hint = new() { Name = "RunStatusLabel" };
    private readonly Label _empty = new()
    {
        Text = "Click Add EXE to register your first application and set a master passcode.",
        TextAlign = ContentAlignment.MiddleCenter, BackColor = Color.FromArgb(3, 23, 2),
        ForeColor = Color.FromArgb(182, 232, 151)
    };
    private readonly TextBox _log = new()
    {
        Name = "LogTextBox", Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        BackColor = Color.FromArgb(3, 23, 2), ForeColor = Color.FromArgb(164, 246, 115),
        Font = new Font("Consolas", 9F), BorderStyle = BorderStyle.FixedSingle
    };
    private readonly SkinButton _add = new() { Text = "+ Add EXE", Name = "RegisterButton", GlowGreen = true };
    private readonly SkinButton _refresh = new() { Text = "Refresh", Name = "RefreshStatusButton" };
    private readonly SkinButton _change = new() { Text = "Change passcode", Name = "ChangePasscodeButton" };
    private readonly SkinButton _unlockAll = new() { Text = "Unlock All", Name = "UnlockAllButton" };
    private readonly SkinButton _lockAll = new() { Text = "Lock All", Name = "LockAllButton" };
    private readonly SkinButton _run = new() { Text = "Run", Name = "RunButton", GlowGreen = true };
    private readonly SkinButton _stop = new() { Text = "Stop", Name = "StopButton" };
    private readonly SkinButton _unlock = new() { Text = "Unlock", Name = "UnlockButton" };
    private readonly SkinButton _lock = new() { Text = "Lock now", Name = "LockNowButton" };
    private readonly SkinButton _remove = new() { Text = "Remove", Name = "RemoveButton" };
    private readonly SkinButton _review = new() { Text = "Review update", Name = "ReviewUpdateButton" };

    private sealed class ActiveRun(RunningApp app)
    {
        public RunningApp App { get; } = app;
        public Task<bool> Finished { get; set; } = null!;
        public bool Relocking { get; set; }
    }

    private RegisteredApp? Selected => _apps.CurrentRow?.Tag as RegisteredApp;
    private RegisteredApp[] Apps => _catalog?.Applications ?? [];

    public MainForm() : this(new AppStore()) { }

    internal MainForm(AppStore store)
    {
        _store = store;
        Text = $"ExeGuard v{ProductVersionText}";
        Icon = new Icon(typeof(MainForm), "ExeGuard.ico");
        Font = new Font("Segoe UI", 9F);
        FormBorderStyle = FormBorderStyle.None;
        ClientSize = MinimumSize = new Size(700, 680);
        StartPosition = FormStartPosition.CenterScreen;
        DoubleBuffered = true;
        BackColor = Color.FromArgb(32, 34, 37);
        InitializeChrome();
        var lcd = new LcdPanel { Bounds = new Rectangle(18, 52, 664, 604) };
        Controls.Add(lcd);
        void Place(Control item, int x, int y, int width, int height, Control? parent = null)
        {
            item.SetBounds(x, y, width, height);
            (parent ?? lcd).Controls.Add(item);
        }
        var bold = new Font(Font, FontStyle.Bold);
        _summary.Font = bold;
        _summary.ForeColor = Color.FromArgb(240, 255, 201);
        Place(_summary, 14, 12, 279, 21);
        _startup.Font = bold;
        Place(_startup, 298, 12, 354, 21);
        Place(_add, 12, 37, 116, 31);
        Place(_refresh, 136, 37, 90, 31);
        Place(_change, 234, 37, 149, 31);
        Place(_unlockAll, 426, 37, 108, 31);
        Place(_lockAll, 542, 37, 110, 31);
        ConfigureGrid();
        Place(_apps, 12, 78, 640, 192);
        Place(_empty, 18, 113, 628, 150);
        _empty.BringToFront();
        Place(_path, 12, 278, 640, 24);
        var selected = new GroupBox
        {
            Text = "Access controls", BackColor = Color.FromArgb(11, 52, 5),
            ForeColor = Color.FromArgb(201, 255, 157), Font = bold
        };
        Place(selected, 12, 310, 640, 142);
        Place(new SkinLabel { Text = "Master passcode" }, 13, 28, 115, 22, selected);
        Place(_passcode, 133, 26, 215, 24, selected);
        Place(_passcode.VisibilityButton(), 354, 22, 70, 30, selected);
        Place(new SkinLabel { Text = "Minutes" }, 448, 28, 72, 22, selected);
        Place(_minutes, 525, 26, 101, 24, selected);
        Place(_run, 12, 61, 111, 31, selected);
        Place(_stop, 131, 61, 100, 31, selected);
        Place(_unlock, 253, 61, 113, 31, selected);
        Place(_lock, 374, 61, 113, 31, selected);
        Place(_remove, 511, 61, 115, 31, selected);
        _hint.Font = Font;
        Place(_hint, 13, 100, 613, 39, selected);
        Place(_review, 482, 100, 144, 32, selected);
        Place(_log, 12, 462, 640, 94);
        var history = new SkinButton { Text = "History", Name = "HistoryButton" };
        Place(history, 538, 563, 114, 31);
        history.Click += (_, _) =>
        {
            _passcode.Clear();
            var viewer = new HistoryForm(_store.History, Apps.Select(a => a.TargetPath), Selected?.TargetPath);
            history.Enabled = false;
            viewer.FormClosed += (_, _) =>
            {
                history.Enabled = true;
                if (!Disposing && !_busy) Reload();
            };
            viewer.Show(this);
        };
        Place(new SkinLabel
        {
            Text = "Windows may ask for approval. Owners and admins can change permissions.",
            ForeColor = Color.FromArgb(255, 222, 108), Font = Font
        }, 15, 570, 520, 24);

        _add.Click += OnAdd;
        _refresh.Click += (_, _) => { _passcode.Clear(); Reload(); };
        _change.Click += OnChangePasscode;
        _run.Click += async (_, _) => await WithAccessAsync(Command.Run);
        _stop.Click += (_, _) => StopSelected();
        _lock.Click += async (_, _) => await WithAccessAsync(Command.Lock);
        _unlock.Click += async (_, _) => await WithAccessAsync(Command.Unlock);
        _unlockAll.Click += async (_, _) => await WithAccessAsync(Command.UnlockAll);
        _lockAll.Click += async (_, _) => await WithAccessAsync(Command.LockAll);
        _remove.Click += async (_, _) => await WithAccessAsync(Command.Remove);
        _review.Click += async (_, _) => await WithAccessAsync(Command.Review);
        _apps.CurrentCellChanged += (_, _) => { if (!_refreshing) SelectApp(); };
        _minutes.ValueChanged += (_, _) =>
        {
            if (_refreshing || Selected is not { } app) return;
            _durations[app.TargetPath] = (int)_minutes.Value;
            _apps.CurrentRow!.Cells[2].Value = $"{_minutes.Value} min";
        };
        _clock.Tick += (_, _) => UpdateTimers();
        FormClosing += OnFormClosing;
        FormClosed += (_, _) => _clock.Dispose();
        UpdateSkinRegion();
        Reload();
        if (_add.Enabled)
            AppendLog(_catalog == null
                ? "Choose Add EXE to select one or more programs and set your master passcode."
                : "Select an app to manage it. Add EXE uses the same master passcode and keeps your other registrations.");
    }

    private void ConfigureGrid()
    {
        _apps.Name = "ApplicationsGrid";
        _apps.ReadOnly = true;
        _apps.AllowUserToAddRows = _apps.AllowUserToDeleteRows = false;
        _apps.AllowUserToResizeRows = _apps.AllowUserToResizeColumns = false;
        _apps.RowHeadersVisible = _apps.MultiSelect = false;
        _apps.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _apps.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _apps.BackgroundColor = Color.FromArgb(3, 23, 2);
        _apps.BorderStyle = BorderStyle.FixedSingle;
        _apps.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        _apps.GridColor = Color.FromArgb(31, 70, 28);
        _apps.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        _apps.EnableHeadersVisualStyles = false;
        _apps.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _apps.ColumnHeadersHeight = 30;
        _apps.RowTemplate.Height = 32;
        _apps.ScrollBars = ScrollBars.Vertical;
        var header = Color.FromArgb(24, 68, 16);
        _apps.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = header, SelectionBackColor = header, ForeColor = Color.FromArgb(201, 244, 170),
            Font = new Font(Font, FontStyle.Bold), Padding = new Padding(8, 0, 0, 0)
        };
        _apps.DefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = _apps.BackgroundColor, ForeColor = Color.FromArgb(215, 251, 188),
            SelectionBackColor = Color.FromArgb(44, 95, 27), SelectionForeColor = Color.White,
            Padding = new Padding(8, 0, 0, 0), Font = new Font("Segoe UI", 9.5F)
        };
        foreach (var (title, weight) in new[] { ("Application", 45), ("Access", 20), ("Duration", 17), ("Time left", 18) })
            _apps.Columns.Add(new DataGridViewTextBoxColumn
                { HeaderText = title, FillWeight = weight, SortMode = DataGridViewColumnSortMode.NotSortable });
        _apps.Columns[3].DefaultCellStyle.Font = new Font("Consolas", 10F, FontStyle.Bold);
    }

    private void Reload(string? selectedPath = null)
    {
        selectedPath ??= Selected?.TargetPath;
        _refreshing = true;
        try
        {
            _catalog = _store.Load();
            _empty.Text = _catalog == null
                ? "Click Add EXE to register your first application and set a master passcode."
                : "No registered applications. Add an EXE using your existing master passcode.";
            _add.Enabled = true;
        }
        catch (Exception ex)
        {
            _catalog = null;
            _add.Enabled = false;
            _empty.Text = ex.Message;
            AppendLog(ex.Message);
        }
        _apps.Rows.Clear();
        bool ready = Apps.Length > 0 && StartupLock.TaskReady();
        int protectedCount = 0;
        int selection = 0;
        foreach (var app in Apps)
        {
            string path = app.TargetPath;
            var duration = _durations.GetValueOrDefault(path, app.Minutes);
            int index = _apps.Rows.Add(app.Name, "", $"{duration} min", "—");
            var row = _apps.Rows[index];
            row.Tag = app;
            bool covered = ready && StartupLock.MatchesTarget(path);
            if (covered) protectedCount++;
            row.Cells[0].ToolTipText = path + Environment.NewLine +
                (covered ? "Locks at Windows startup." : "Startup lock unverified. Check this file and use Lock now.");
            row.Cells[2].ToolTipText = "Choose the number of minutes for the next timed run.";
            if (string.Equals(path, selectedPath, StringComparison.OrdinalIgnoreCase)) selection = index;
            UpdateAccess(row);
        }
        _startup.Text = Apps.Length == 0 ? "" : protectedCount == Apps.Length
            ? "All apps lock at Windows startup"
            : $"Startup lock {protectedCount}/{Apps.Length} verified. Check files, then use Lock All.";
        _startup.ForeColor = protectedCount == Apps.Length ? Color.FromArgb(189, 235, 155) : Color.FromArgb(255, 222, 108);
        _empty.Visible = Apps.Length == 0;
        if (Apps.Length != 0) _apps.CurrentCell = _apps.Rows[selection].Cells[0];
        _refreshing = false;
        SelectApp();
        UpdateTimers();
    }

    private void SelectApp()
    {
        _refreshing = true;
        var app = Selected;
        _path.Text = app?.TargetPath ?? "";
        _path.SelectionStart = _path.TextLength;
        _path.ScrollToCaret();
        _minutes.Value = app == null ? 15 : _durations.GetValueOrDefault(app.TargetPath, app.Minutes);
        _refreshing = false;
        UpdateControls();
    }

    private void UpdateControls()
    {
        var selected = Selected;
        ActiveRun? run = selected == null ? null : _running.GetValueOrDefault(selected.TargetPath);
        bool idle = !_busy && selected != null && run == null;
        bool game = selected != null && TimedSession.IsValorant(selected.TargetPath);
        _review.Visible = game;
        _review.Enabled = game && idle;
        _hint.Width = game ? 460 : 613;
        _apps.Enabled = _refresh.Enabled = !_busy;
        _change.Enabled = _passcode.Enabled = !_busy && _catalog != null;
        _lockAll.Enabled = _unlockAll.Enabled = !_busy && Apps.Length != 0;
        _minutes.Enabled = _run.Enabled = _remove.Enabled = _unlock.Enabled = idle;
        _stop.Enabled = !_busy && run != null && !run.Relocking && !run.App.Session.StopRequested;
        _lock.Enabled = idle || _stop.Enabled;
        _hint.Text = selected == null ? "Add an EXE to get started."
            : run?.Relocking == true ? "Restoring the lock. Approve the Windows prompt if asked."
            : run?.App.Session.UsesRiotClient == true ? "Click Play in Riot Client. Keep ExeGuard open until the timer ends."
            : run != null ? "This timer is active. Select another application to start a separate timer."
            : game && UpdateGuard.Active(selected.TargetPath) ? "Updates blocked. Unlock for a Riot patch, then choose Review update to lock the repaired EXE."
            : game && StartupLock.Enrolled(selected.TargetPath) && !StartupLock.MatchesTarget(selected.TargetPath)
                ? "File changed or inaccessible. Close Riot Client and review the update. Protection is unconfirmed."
            : game ? "Updates are not blocked. Use Lock now to protect the EXE or Review update after patching."
            : "Run starts a timer. Unlock lasts until you lock the EXE or Windows restarts.";
    }

    private void UpdateAccess(DataGridViewRow row)
    {
        var app = (RegisteredApp)row.Tag!;
        string state = PermissionHelper.GetState(app.TargetPath);
        var cell = row.Cells[1];
        cell.ToolTipText = state;
        string label = _running.TryGetValue(app.TargetPath, out var run) ? (run.Relocking ? "Locking…" : "Timed")
            : state.StartsWith("Locked", StringComparison.Ordinal) ? "Locked"
            : state.StartsWith("Allowed", StringComparison.Ordinal) ? "Unlocked"
            : state.StartsWith("Default", StringComparison.Ordinal) ? "Inherited"
            : state.Contains("file missing") ? "Missing" : "Unknown";
        cell.Value = label;
        cell.Style.ForeColor = cell.Style.SelectionForeColor = label switch
        {
            "Locked" => Color.FromArgb(189, 235, 155),
            "Timed" => Color.FromArgb(119, 235, 255),
            "Unlocked" => Color.FromArgb(255, 220, 103),
            _ => Color.FromArgb(255, 175, 151)
        };
        if (run == null) row.Cells[3].Value = "—";
    }

    private void UpdateTimers()
    {
        var summary = $"{Apps.Length} registered   /   {_running.Count} active timers";
        if (_summary.Text != summary) _summary.Text = summary;
        foreach (DataGridViewRow row in _apps.Rows)
        {
            if (!_running.TryGetValue(((RegisteredApp)row.Tag!).TargetPath, out var run)) continue;
            int seconds = Math.Max(0, (int)Math.Ceiling(run.App.Session.Remaining.TotalSeconds));
            string time = run.Relocking ? "—" : run.App.Session.StopRequested ? "Stopping" :
                seconds >= 3600 ? $"{seconds/3600}:{seconds/60%60:00}:{seconds%60:00}" : $"{seconds/60:00}:{seconds%60:00}";
            if (!Equals(row.Cells[3].Value, time)) row.Cells[3].Value = time;
        }
        _clock.Enabled = _running.Count > 0;
    }

    private void AppendLog(string message)
    {
        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
        _log.SelectionStart = _log.TextLength;
        _log.ScrollToCaret();
    }

    private void ShowError(string message)
    {
        AppendLog("Error: " + message);
        MessageBox.Show(this, message, "ExeGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private enum Command { Register, Change, Remove, Lock, Unlock, LockAll, UnlockAll, Run, Review }

    private async void OnAdd(object? sender, EventArgs e)
    {
        using var picker = new OpenFileDialog
        {
            Title = "Select one or more EXEs to register and lock",
            Filter = "Windows applications (*.exe)|*.exe", Multiselect = true, CheckFileExists = true
        };
        if (picker.ShowDialog(this) == DialogResult.OK)
            await WithAccessAsync(Command.Register, picker.FileNames);
        else _passcode.Clear();
    }

    private async void OnChangePasscode(object? sender, EventArgs e) => await WithAccessAsync(Command.Change);

    private async Task WithAccessAsync(Command command, string[]? additions = null)
    {
        if (_busy) return;
        var selected = Selected;
        if (command == Command.Lock && selected != null && _running.ContainsKey(selected.TargetPath))
        {
            StopSelected();
            return;
        }

        var displayed = _catalog;
        string passcode = _passcode.Text;
        _passcode.Clear();
        bool setup = displayed == null && command == Command.Register;
        string? replacement = null;
        if (setup || command == Command.Change || passcode.Length == 0)
        {
            string title = setup ? "Set up ExeGuard" : command == Command.Change ? "Change master passcode"
                : command == Command.Register ? $"Add and lock {additions!.Length} EXE(s)" : "Enter master passcode";
            using var prompt = new PasscodeDialog(title, !setup && passcode.Length == 0, setup || command == Command.Change);
            if (prompt.ShowDialog(this) != DialogResult.OK) return;
            if (setup) passcode = prompt.Replacement;
            else if (passcode.Length == 0) passcode = prompt.Current;
            if (command == Command.Change) replacement = prompt.Replacement;
            prompt.ClearFields();
        }

        string? selectAfter = selected?.TargetPath;
        _busy = true;
        _add.Enabled = false;
        UpdateControls();
        try
        {
            var access = await Task.Run(() => new AppAccess(_store, displayed, passcode, setup));
            passcode = "";
            switch (command)
            {
                case Command.Register:
                    selectAfter = additions![0];
                    await ForEachAsync(additions, async path =>
                    {
                        await Task.Run(() => access.Register(path));
                        AppendLog($"{Path.GetFileName(path)} registered and locked.");
                    });
                    break;
                case Command.Change:
                    await Task.Run(() => access.ChangePasscode(replacement!));
                    AppendLog("Master passcode updated for all applications.");
                    break;
                case Command.Review:
                    string game = selected!.TargetPath;
                    AppendLog("Locking the game before checking the update. Approve the Windows prompt.");
                    bool accepted = false;
                    await Task.Run(() => access.ReviewUpdate(game, (before, after) =>
                        (bool)Invoke(() => accepted = MessageBox.Show(this,
                            $"Only approve a patch you installed through Riot Client.\n\n{game}\n\nPrevious SHA-256\n{before}\n\nCurrent SHA-256\n{after}\n\nTrust this version and keep it locked?",
                            "Review VALORANT update", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                            MessageBoxDefaultButton.Button2) == DialogResult.Yes)));
                    AppendLog(accepted ? "Updated registration saved. VALORANT is locked." : "Update declined. VALORANT stays locked.");
                    break;
                case Command.Remove:
                    string path = selected!.TargetPath;
                    bool missing = !File.Exists(path);
                    string question = missing
                        ? "The EXE is missing or inaccessible. Removing its entry cannot clear a lock on a disconnected file. Forget this entry anyway?"
                        : "Unlock this EXE and remove its registration? The file will stay on disk.";
                    if (MessageBox.Show(this, $"{question}{Environment.NewLine}{path}",
                            "Remove registration", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        break;
                    await Task.Run(() => access.Remove(path, confirmMissing: missing));
                    _durations.Remove(path);
                    AppendLog($"{selected.Name} removed from the list.");
                    break;
                case Command.Run:
                    int minutes = (int)_minutes.Value;
                    AppendLog($"{selected!.Name} — granting access and checking SHA-256...");
                    var running = await Task.Run(() => access.Run(selected.TargetPath, minutes));
                    var entry = new ActiveRun(running);
                    _running.Add(selected.TargetPath, entry);
                    _durations.Remove(selected.TargetPath);
                    AppendLog($"{selected.Name} — {running.Session.StartMessage}");
                    entry.Finished = ObserveAsync(selected, entry);
                    break;
                case Command.LockAll:
                case Command.UnlockAll:
                    bool unlock = command == Command.UnlockAll;
                    var active = _running.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
                    if (unlock && active.Count != 0)
                        AppendLog("Apps with active timers keep their deadlines.");
                    if (!unlock) await StopAllAsync();
                    await ForEachAsync(displayed!.Applications.Select(a => a.TargetPath).Where(p => !active.Contains(p)),
                        path => SetAccessAsync(access, path, unlock));
                    break;
                default:
                    await SetAccessAsync(access, selected!.TargetPath, command == Command.Unlock);
                    break;
            }
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally
        {
            _busy = false;
            Reload(selectAfter);
        }
    }

    private async Task SetAccessAsync(AppAccess access, string path, bool allow)
    {
        await Task.Run(() => access.SetAccess(path, allow));
        AppendLog($"{Path.GetFileName(path)} — {(allow ? "unlocked until the next lock or Windows startup" : "locked")}.");
    }

    private async Task ForEachAsync(IEnumerable<string> paths, Func<string, Task> action)
    {
        int done = 0, failed = 0;
        string? error = null;
        foreach (string path in paths)
        {
            try { await action(path); done++; }
            catch (Exception ex)
            {
                failed++;
                error = $"{path} — {ex.Message}";
                AppendLog(error);
            }
        }
        if (failed != 0) throw new InvalidOperationException(failed == 1 && done == 0
            ? error : $"{done} completed, {failed} failed. Check the log for each file.");
    }

    private async Task<bool> ObserveAsync(RegisteredApp app, ActiveRun entry)
    {
        await Task.Yield();
        try
        {
            string result = await entry.App.FinishAsync(message =>
            {
                entry.Relocking = true;
                RefreshRow(app.TargetPath);
                AppendLog($"{app.Name} — {message}");
            });
            AppendLog($"{app.Name} — {result}");
            return true;
        }
        catch (Exception ex)
        {
            ShowError($"{app.Name} — {ex.Message}");
            return false;
        }
        finally
        {
            _running.Remove(app.TargetPath);
            RefreshRow(app.TargetPath);
        }
    }

    private void RefreshRow(string path)
    {
        foreach (DataGridViewRow row in _apps.Rows)
            if (string.Equals(((RegisteredApp)row.Tag!).TargetPath, path, StringComparison.OrdinalIgnoreCase))
                UpdateAccess(row);
        UpdateControls();
        UpdateTimers();
    }

    private void StopSelected()
    {
        _passcode.Clear();
        if (Selected == null || !_running.TryGetValue(Selected.TargetPath, out var run)) return;
        try
        {
            run.App.Session.Stop();
            UpdateControls();
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private async Task<bool> StopAllAsync()
    {
        var waiting = new List<Task<bool>>();
        bool ok = true;
        foreach (var run in _running.Values.ToArray())
        {
            try
            {
                if (!run.Relocking) run.App.Session.Stop();
                waiting.Add(run.Finished);
            }
            catch (Exception ex) { ok = false; ShowError(ex.Message); }
        }
        var results = await Task.WhenAll(waiting);
        return ok && results.All(result => result);
    }

    private async void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        _passcode.Clear();
        if (_allowClose) return;
        if (e.CloseReason != CloseReason.UserClosing)
        {
            foreach (var run in _running.Values)
                try { run.App.Session.Stop(); } catch (Exception) { /* Windows shutdown is best effort. */ }
            return;
        }
        if (_busy)
        {
            e.Cancel = true;
            AppendLog("Please wait for the permission operation to finish before closing.");
            return;
        }
        if (_running.Count == 0) return;
        e.Cancel = true;
        _busy = true;
        _add.Enabled = false;
        UpdateControls();
        _allowClose = await StopAllAsync();
        _busy = false;
        if (_allowClose) BeginInvoke(Close);
        else Reload();
    }
}
