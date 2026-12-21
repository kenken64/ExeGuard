using System.ComponentModel;
using System.Diagnostics;

// Only the read-only attempts view needs access to the Windows Security log.
internal sealed class HistoryForm : Form
{
    private readonly ActivityLog? _log;
    private readonly ComboBox _filter = new() { Name = "HistoryFilter", DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly SkinButton _monitor = new() { Name = "MonitorButton", Text = "Enable monitoring" };
    private readonly SkinButton _attempts = new() { Name = "AttemptsButton", Text = "Blocked attempts" };
    private readonly SkinButton _refresh = new() { Name = "RefreshHistoryButton", Text = "Refresh" };
    private readonly Label _status = new() { Name = "HistoryStatus", TextAlign = ContentAlignment.MiddleLeft };
    private readonly DataGridView _rows = new() { Name = "HistoryGrid" };
    private string? CurrentPath => _log != null && _filter.SelectedIndex == 0 ? null : _filter.SelectedItem as string;

    public HistoryForm(ActivityLog? log, IEnumerable<string> paths, string? selected)
    {
        _log = log;
        Text = log == null ? "ExeGuard · Blocked attempts" : "ExeGuard · Activity history";
        Icon = new Icon(typeof(MainForm), "ExeGuard.ico");
        Font = new Font("Segoe UI", 9F);
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(970, 480);
        MinimumSize = new Size(880, 380);
        BackColor = Color.FromArgb(15, 37, 22);
        ForeColor = Color.FromArgb(202, 247, 177);
        const AnchorStyles horizontal = AnchorStyles.Left | AnchorStyles.Right;
        _filter.SetBounds(14, 19, log == null ? 826 : 506, 28);
        _filter.Anchor = horizontal | AnchorStyles.Top;
        if (log != null) _filter.Items.Add("All applications");
        foreach (var path in paths) _filter.Items.Add(path);
        _filter.SelectedIndex = Math.Max(0, selected == null ? 0 : _filter.Items.IndexOf(selected));
        _monitor.SetBounds(530, 13, 152, 34);
        _attempts.SetBounds(690, 13, 152, 34);
        _refresh.SetBounds(850, 13, 106, 34);
        _monitor.Anchor = _attempts.Anchor = _refresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _attempts.Visible = _monitor.Visible = log != null;
        _rows.SetBounds(14, 60, 942, 362);
        _rows.Anchor = horizontal | AnchorStyles.Top | AnchorStyles.Bottom;
        _rows.AllowUserToAddRows = _rows.AllowUserToDeleteRows = _rows.RowHeadersVisible = false;
        _rows.ReadOnly = true;
        _rows.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _rows.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _rows.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        _rows.EnableHeadersVisualStyles = false;
        _rows.BackgroundColor = Color.FromArgb(4, 22, 13);
        _rows.GridColor = Color.FromArgb(43, 79, 52);
        _rows.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
            { BackColor = Color.FromArgb(38, 76, 45), ForeColor = ForeColor };
        _rows.DefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = _rows.BackgroundColor, ForeColor = ForeColor, WrapMode = DataGridViewTriState.True,
            SelectionBackColor = Color.FromArgb(40, 89, 55), SelectionForeColor = Color.White, Padding = new Padding(4)
        };
        foreach (var (name, width) in new[] { ("Local time", 18), ("Application", 18), ("Activity", 16), ("Account", 16), ("Details", 32) })
            _rows.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = name, FillWeight = width,
                SortMode = DataGridViewColumnSortMode.NotSortable });
        _status.SetBounds(16, 425, 938, 48);
        _status.Anchor = horizontal | AnchorStyles.Bottom;
        Controls.AddRange([_filter, _monitor, _attempts, _refresh, _rows, _status]);
        _monitor.Click += async (_, _) => await ToggleMonitoring();
        _attempts.Click += (_, _) => OpenAttempts();
        _refresh.Click += async (_, _) => await LoadHistory();
        _filter.SelectedIndexChanged += async (_, _) => await LoadHistory();
        Shown += async (_, _) => await LoadHistory();
    }

    private async Task LoadHistory()
    {
        string? path = CurrentPath;
        _filter.Enabled = _refresh.Enabled = _attempts.Enabled = _monitor.Enabled = false;
        _status.Text = "Reading activity…";
        _rows.Rows.Clear();
        try
        {
            var data = await Task.Run(() => _log?.History(path) ?? AttemptAudit.Read(path!));
            if (IsDisposed) return;
            _rows.SuspendLayout();
            foreach (var item in data)
            {
                int index = _rows.Rows.Add(item.Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    Path.GetFileName(item.Path), item.Action, item.Account, item.Details);
                _rows.Rows[index].Cells[1].ToolTipText = item.Path;
            }
            _rows.ResumeLayout();
            string note;
            if (_log == null)
                note = (AttemptAudit.Active(path!) ? "Auditing active." : "Auditing inactive.") +
                    " Showing denied execute requests from the latest 10,000 Windows 4656 failures. Apps can also request execution.";
            else if (path == null)
                note = "Choose an application to manage monitoring or view blocked attempts.";
            else
            {
                bool configured = AttemptAudit.Configured(path);
                _monitor.Text = configured ? "Stop monitoring" : "Enable monitoring";
                _monitor.Enabled = configured || StartupLock.MatchesTarget(path);
                _attempts.Enabled = StartupLock.Enrolled(path);
                note = configured ? "Monitoring configured. Choose Blocked attempts to read Windows Security events."
                    : _monitor.Enabled ? "Enable monitoring to log denied execute requests while ExeGuard is closed."
                    : "Check this EXE and use Lock now to enable startup protection first.";
            }
            _status.Text = _log?.LastError ?? $"{data.Length} records shown. {note}";
        }
        catch (Exception ex) { _status.Text = "Could not read history. " + ex.Message; }
        finally { if (!IsDisposed) _filter.Enabled = _refresh.Enabled = true; }
    }

    private async Task ToggleMonitoring()
    {
        if (CurrentPath is not string path || _log == null) return;
        bool enable = !AttemptAudit.Configured(path);
        string message = enable
            ? "Enable Windows File System failure auditing on this PC and audit denied execute requests for this EXE? Other files with existing audit rules may also generate Windows events."
            : "Remove ExeGuard's audit rule for this EXE? Existing records and Windows audit policy will stay in place.";
        if (MessageBox.Show(this, message + "\n\n" + path, "Blocked attempts", MessageBoxButtons.YesNo,
            MessageBoxIcon.Information) != DialogResult.Yes) return;
        _filter.Enabled = _refresh.Enabled = _monitor.Enabled = _attempts.Enabled = false;
        try
        {
            if (!await Task.Run(() => PermissionHelper.Request(path, enable ? "monitor-on" : "monitor-off")))
                throw new InvalidOperationException("Windows did not confirm the monitoring change.");
            _log.Write(path, enable ? "Monitoring enabled" : "Monitoring disabled");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Monitoring"); }
        if (!IsDisposed) await LoadHistory();
    }

    private void OpenAttempts()
    {
        if (CurrentPath is not string path) return;
        try
        {
            using var viewer = Process.Start(new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute = true, Verb = "runas", ArgumentList = { "--attempts", path }
            });
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) { _status.Text = "Administrator approval cancelled."; }
        catch (Exception ex) { _status.Text = ex.Message; }
    }
}
