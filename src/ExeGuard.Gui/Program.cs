using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;

// GUI counterpart of the ExeGuard console launcher. Uses the exact same
// %LocalAppData%\ExeGuard\config.json format, so configurations registered
// here show up in `ExeGuard status` and vice versa.
// MVP limitation (same as the CLI): this does NOT block direct EXE launches.
internal sealed class Configuration
{
    public string TargetPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Salt { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public int Iterations { get; set; } = 600_000;
}

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm());
    }
}

internal sealed class MainForm : Form
{
    private static readonly string DataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ExeGuard");
    private static readonly string ConfigFile = Path.Combine(DataDirectory, "config.json");

    private readonly TextBox _targetPath = new();
    private readonly Button _browseButton = new() { Text = "Browse..." };
    private readonly Label _statusLabel = new();
    private readonly TextBox _newPasscode = new() { PasswordChar = '*' };
    private readonly TextBox _confirmPasscode = new() { PasswordChar = '*' };
    private readonly Button _registerButton = new() { Text = "Register" };
    private readonly Button _refreshButton = new() { Text = "Refresh status" };
    private readonly NumericUpDown _minutes = new() { Minimum = 1, Maximum = 1440, Value = 15 };
    private readonly TextBox _runPasscode = new() { PasswordChar = '*' };
    private readonly Button _runButton = new() { Text = "Run" };
    private readonly Button _stopButton = new() { Text = "Stop / Terminate now", Enabled = false };
    private readonly Label _runStatusLabel = new();
    private readonly TextBox _log = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true
    };
    private readonly System.Windows.Forms.Timer _countdownTimer = new() { Interval = 250 };
    private Process? _runningProcess;
    private DateTime _expiryUtc;

    public MainForm()
    {
        Text = "ExeGuard MVP (launcher-only)";
        Font = new Font("Segoe UI", 9F);
        ClientSize = new Size(660, 560);
        MinimumSize = new Size(676, 599);
        StartPosition = FormStartPosition.CenterScreen;

        _targetPath.Name = "TargetPathTextBox";
        _browseButton.Name = "BrowseButton";
        _statusLabel.Name = "StatusLabel";
        _newPasscode.Name = "NewPasscodeTextBox";
        _confirmPasscode.Name = "ConfirmPasscodeTextBox";
        _registerButton.Name = "RegisterButton";
        _refreshButton.Name = "RefreshStatusButton";
        _minutes.Name = "MinutesNumericUpDown";
        _runPasscode.Name = "RunPasscodeTextBox";
        _runButton.Name = "RunButton";
        _stopButton.Name = "StopButton";
        _runStatusLabel.Name = "RunStatusLabel";
        _log.Name = "LogTextBox";

        var warning = new Label
        {
            Text = "WARNING: Direct EXE execution is not blocked; this is NOT an administrator-resistant lock.",
            ForeColor = Color.Firebrick,
            Font = new Font("Segoe UI", 9F, FontStyle.Bold),
            Location = new Point(12, 10),
            Size = new Size(636, 36)
        };
        Controls.Add(warning);

        var targetLabel = new Label { Text = "Target EXE:", Location = new Point(12, 54), AutoSize = true };
        Controls.Add(targetLabel);

        _targetPath.Location = new Point(12, 74);
        _targetPath.Size = new Size(500, 23);
        Controls.Add(_targetPath);

        _browseButton.Location = new Point(520, 72);
        _browseButton.Size = new Size(128, 27);
        _browseButton.Click += OnBrowseClick;
        Controls.Add(_browseButton);

        _statusLabel.Location = new Point(12, 106);
        _statusLabel.Size = new Size(636, 54);
        _statusLabel.BorderStyle = BorderStyle.FixedSingle;
        Controls.Add(_statusLabel);

        var registerGroup = new GroupBox
        {
            Text = "Register (sets passcode + SHA-256 fingerprint)",
            Location = new Point(12, 170),
            Size = new Size(636, 110)
        };
        registerGroup.Controls.Add(new Label { Text = "New passcode:", Location = new Point(12, 26), AutoSize = true });
        _newPasscode.Location = new Point(120, 24);
        _newPasscode.Size = new Size(300, 23);
        registerGroup.Controls.Add(_newPasscode);
        registerGroup.Controls.Add(new Label { Text = "Confirm:", Location = new Point(12, 56), AutoSize = true });
        _confirmPasscode.Location = new Point(120, 54);
        _confirmPasscode.Size = new Size(300, 23);
        registerGroup.Controls.Add(_confirmPasscode);
        _registerButton.Location = new Point(432, 24);
        _registerButton.Size = new Size(180, 27);
        _registerButton.Click += OnRegisterClick;
        registerGroup.Controls.Add(_registerButton);
        _refreshButton.Location = new Point(432, 58);
        _refreshButton.Size = new Size(180, 27);
        _refreshButton.Click += (_, _) => RefreshStatus();
        registerGroup.Controls.Add(_refreshButton);
        Controls.Add(registerGroup);

        var runGroup = new GroupBox
        {
            Text = "Run (verify passcode + hash, then launch)",
            Location = new Point(12, 290),
            Size = new Size(636, 110)
        };
        runGroup.Controls.Add(new Label { Text = "Minutes (1-1440):", Location = new Point(12, 26), AutoSize = true });
        _minutes.Location = new Point(120, 24);
        _minutes.Size = new Size(80, 23);
        runGroup.Controls.Add(_minutes);
        runGroup.Controls.Add(new Label { Text = "Passcode:", Location = new Point(12, 56), AutoSize = true });
        _runPasscode.Location = new Point(120, 54);
        _runPasscode.Size = new Size(300, 23);
        runGroup.Controls.Add(_runPasscode);
        _runButton.Location = new Point(432, 24);
        _runButton.Size = new Size(180, 27);
        _runButton.Click += OnRunClick;
        runGroup.Controls.Add(_runButton);
        _stopButton.Location = new Point(432, 58);
        _stopButton.Size = new Size(180, 27);
        _stopButton.Click += OnStopClick;
        runGroup.Controls.Add(_stopButton);
        Controls.Add(runGroup);

        _runStatusLabel.Location = new Point(12, 406);
        _runStatusLabel.Size = new Size(636, 23);
        _runStatusLabel.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
        Controls.Add(_runStatusLabel);

        _log.Location = new Point(12, 432);
        _log.Size = new Size(636, 116);
        _log.Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Right | AnchorStyles.Bottom;
        Controls.Add(_log);

        _countdownTimer.Tick += OnCountdownTick;
        FormClosing += OnFormClosing;

        RefreshStatus();
        AppendLog("Ready. Browse to an .exe, set a passcode, and click Register — or just Run if already registered.");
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

    private void SetRunningUi(bool running)
    {
        _targetPath.Enabled = !running;
        _browseButton.Enabled = !running;
        _newPasscode.Enabled = !running;
        _confirmPasscode.Enabled = !running;
        _registerButton.Enabled = !running;
        _refreshButton.Enabled = !running;
        _minutes.Enabled = !running;
        _runPasscode.Enabled = !running;
        _runButton.Enabled = !running;
        _stopButton.Enabled = running;
    }

    private void RefreshStatus()
    {
        try
        {
            var config = LoadConfiguration();
            _targetPath.Text = config.TargetPath;
            string integrity = VerifyFile(config) ? "OK" : "MISMATCH / MISSING";
            _statusLabel.Text =
                $"Target: {config.TargetPath}{Environment.NewLine}" +
                $"Expected SHA-256: {config.Sha256}{Environment.NewLine}" +
                $"Integrity: {integrity}{Environment.NewLine}" +
                "Enforcement: launcher-only; direct execution is not blocked.";
        }
        catch (FileNotFoundException)
        {
            _statusLabel.Text = "No registered executable. Browse to an .exe and use Register.";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "Status error: " + ex.Message;
        }
    }

    private void OnBrowseClick(object? sender, EventArgs e)
    {
        using var dialog = new OpenFileDialog
        {
            Title = "Select the executable to register",
            Filter = "Executable (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _targetPath.Text = dialog.FileName;
            AppendLog("Selected: " + dialog.FileName + " — click Register to save it.");
        }
    }

    private async void OnRegisterClick(object? sender, EventArgs e)
    {
        try
        {
            string path = _targetPath.Text.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Select an existing .exe file first (use Browse...).");
            if (_newPasscode.Text.Length < 8)
                throw new ArgumentException("New passcode must be at least 8 characters.");
            if (_newPasscode.Text != _confirmPasscode.Text)
                throw new ArgumentException("Passcodes do not match.");

            SetRunningUi(running: true);
            string passcode = _newPasscode.Text;
            await Task.Run(() =>
            {
                var fullPath = Path.GetFullPath(path);
                if (!File.Exists(fullPath))
                    throw new ArgumentException("Select an existing .exe file.");
                var salt = RandomNumberGenerator.GetBytes(32);
                var config = new Configuration
                {
                    TargetPath = fullPath,
                    Sha256 = HashFile(fullPath),
                    Salt = Convert.ToBase64String(salt),
                    PasswordHash = Convert.ToBase64String(
                        Rfc2898DeriveBytes.Pbkdf2(passcode, salt, 600_000, HashAlgorithmName.SHA256, 32))
                };
                Directory.CreateDirectory(DataDirectory);
                File.WriteAllText(ConfigFile,
                    JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
            });

            _newPasscode.Clear();
            _confirmPasscode.Clear();
            AppendLog("Registered. IMPORTANT: this MVP does not prevent launching the target EXE directly.");
            RefreshStatus();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            if (_runningProcess == null) SetRunningUi(running: false);
        }
    }

    private async void OnRunClick(object? sender, EventArgs e)
    {
        if (_runningProcess != null) return;
        try
        {
            var config = LoadConfiguration();
            string passcode = _runPasscode.Text;
            if (passcode.Length == 0)
                throw new ArgumentException("Enter the passcode to run.");
            int minutes = (int)_minutes.Value;

            SetRunningUi(running: true);
            byte[] candidate = await Task.Run(() =>
                Rfc2898DeriveBytes.Pbkdf2(passcode, Convert.FromBase64String(config.Salt),
                    config.Iterations, HashAlgorithmName.SHA256, 32));
            if (!CryptographicOperations.FixedTimeEquals(candidate,
                    Convert.FromBase64String(config.PasswordHash)))
                throw new UnauthorizedAccessException("Incorrect passcode.");

            bool verified = await Task.Run(() => VerifyFile(config));
            if (!verified)
                throw new InvalidOperationException("Executable hash mismatch or file missing. Refusing launch.");

            var startInfo = new ProcessStartInfo(config.TargetPath)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(config.TargetPath)!
            };
            _runningProcess = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Process failed to start.");
            _expiryUtc = DateTime.UtcNow.AddMinutes(minutes);
            _countdownTimer.Start();
            OnCountdownTick(this, EventArgs.Empty);
            AppendLog($"Started PID {_runningProcess.Id}. Expiry in {minutes} minute(s). Keep this window open.");

            var exited = _runningProcess.WaitForExitAsync();
            var expired = Task.Delay(TimeSpan.FromMinutes(minutes));
            if (await Task.WhenAny(exited, expired) == expired)
            {
                try { if (!_runningProcess.HasExited) _runningProcess.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                AppendLog("Unlock expired. Termination requested.");
                try { await exited.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch (TimeoutException) { AppendLog("Process did not exit within 10 seconds of termination request."); }
            }
            else
            {
                AppendLog("Target exited before expiry.");
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            _countdownTimer.Stop();
            _runStatusLabel.Text = "";
            _runningProcess?.Dispose();
            _runningProcess = null;
            _runPasscode.Clear();
            SetRunningUi(running: false);
            RefreshStatus();
        }
    }

    private void OnStopClick(object? sender, EventArgs e)
    {
        if (_runningProcess != null && !_runningProcess.HasExited)
        {
            try
            {
                _runningProcess.Kill(entireProcessTree: true);
                AppendLog("Termination requested (Stop).");
            }
            catch (InvalidOperationException) { }
        }
    }

    private void OnCountdownTick(object? sender, EventArgs e)
    {
        if (_runningProcess == null) return;
        var remaining = _expiryUtc - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            _runStatusLabel.Text = $"Running PID {_runningProcess.Id} — expiring...";
            return;
        }
        int totalSeconds = (int)Math.Ceiling(remaining.TotalSeconds);
        _runStatusLabel.Text =
            $"Running PID {_runningProcess.Id} — expires in {totalSeconds / 60:00}:{totalSeconds % 60:00}. Keep this window open.";
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        _countdownTimer.Stop();
        if (_runningProcess != null && !_runningProcess.HasExited)
        {
            try { _runningProcess.Kill(entireProcessTree: true); }
            catch (Exception) { /* best effort on close */ }
        }
        _runningProcess?.Dispose();
        _runningProcess = null;
    }

    private static Configuration LoadConfiguration() => File.Exists(ConfigFile)
        ? JsonSerializer.Deserialize<Configuration>(File.ReadAllText(ConfigFile))
            ?? throw new InvalidDataException("Invalid configuration.")
        : throw new FileNotFoundException("No registered executable. Browse to an .exe and click Register first.");

    private static bool VerifyFile(Configuration c) =>
        File.Exists(c.TargetPath) &&
        string.Equals(HashFile(c.TargetPath), c.Sha256, StringComparison.OrdinalIgnoreCase);

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }
}
