using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;

// GUI counterpart of the ExeGuard console launcher. Uses the exact same
// %LocalAppData%\ExeGuard\config.json format, so configurations registered
// here show up in `ExeGuard status` and vice versa.
// Permission lock: Register revokes ReadAndExecute for Users; Run (after
// passcode + SHA-256 checks) grants it back; session end (expiry/stop)
// revokes it again. Every ACL change is made by a hidden elevated helper
// relaunched through the standard Windows UAC "runas" verb - Windows itself
// prompts for admin credentials/consent; ExeGuard never sees the password.
// Limitations: owners/admins can still change ACLs themselves, copies of the
// EXE elsewhere are unaffected, and this needs NTFS.
internal sealed class Configuration
{
    public string TargetPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Salt { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public int Iterations { get; set; } = 600_000;
}

internal static class PermissionHelper
{
    // BUILTIN\Users
    private const string UsersSid = "*S-1-5-32-545";

    internal static bool IsElevated() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent())
            .IsInRole(WindowsBuiltInRole.Administrator);

    internal static string GetState(string path)
    {
        try
        {
            if (!File.Exists(path)) return "Unknown (file missing)";
            if (!IsNtfs(path)) return "Unknown (non-NTFS volume; ACL lock unavailable)";
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            bool denied = false, allowed = false;
            foreach (FileSystemAccessRule rule in new FileInfo(path).GetAccessControl()
                         .GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (!users.Equals(rule.IdentityReference)) continue;
                if (!rule.FileSystemRights.HasFlag(FileSystemRights.ExecuteFile)) continue;
                if (rule.AccessControlType == AccessControlType.Deny) denied = true;
                else allowed = true;
            }
            if (denied) return "Locked (execute denied for Users)";
            return allowed
                ? "Allowed (execute granted to Users)"
                : "Default/inherited (no explicit Users execute ACE)";
        }
        catch (Exception ex)
        {
            return "Unknown (" + ex.Message + ")";
        }
    }

    // Grants (allow) or revokes (deny) ReadAndExecute for Users. When not
    // elevated, relaunches this same EXE hidden (`--internal-acl ...`) via the
    // standard Windows UAC "runas" verb and waits for it. Returns true only
    // when the resulting ACL state matches the requested state.
    internal static bool Set(string path, bool allowExecute)
    {
        try
        {
            if (!File.Exists(path) || !IsNtfs(path)) return false;
            int exitCode;
            if (IsElevated())
            {
                exitCode = RunIcacls(path, allowExecute);
            }
            else
            {
                string exe = Environment.ProcessPath
                    ?? Process.GetCurrentProcess().MainModule?.FileName
                    ?? throw new InvalidOperationException("Cannot locate own executable for elevation.");
                var startInfo = new ProcessStartInfo(exe)
                {
                    Verb = "runas",
                    UseShellExecute = true
                };
                startInfo.ArgumentList.Add("--internal-acl");
                startInfo.ArgumentList.Add(allowExecute ? "allow" : "deny");
                startInfo.ArgumentList.Add(path);
                using var helper = Process.Start(startInfo);
                if (helper == null) return false;
                helper.WaitForExit();
                exitCode = helper.ExitCode;
            }
            if (exitCode != 0) return false;
            string state = GetState(path);
            return allowExecute
                ? !state.StartsWith("Locked", StringComparison.Ordinal)
                : state.StartsWith("Locked", StringComparison.Ordinal);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return false; // User declined the Windows UAC prompt.
        }
        catch
        {
            return false;
        }
    }

    // Entry point for the elevated helper child. Refuses to run unelevated so
    // the ACL change can never happen without the Windows admin prompt.
    internal static int RunInternal(bool allowExecute, string path)
    {
        if (!IsElevated()) return 2;
        try { return RunIcacls(path, allowExecute); }
        catch { return 1; }
    }

    internal static bool IsValidInternalMode(string mode) => mode is "allow" or "deny";

    private static bool IsNtfs(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            return root != null
                && string.Equals(new DriveInfo(root).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private static int RunIcacls(string path, bool allowExecute)
    {
        if (allowExecute)
        {
            int remove = RunIcaclsCore(path, "/remove:d", UsersSid);
            if (remove != 0) return remove;
            return RunIcaclsCore(path, "/grant", UsersSid + ":RX");
        }
        return RunIcaclsCore(path, "/deny", UsersSid + ":(RX)");
    }

    private static int RunIcaclsCore(string path, params string[] args)
    {
        var startInfo = new ProcessStartInfo("icacls.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(path);
        foreach (string arg in args) startInfo.ArgumentList.Add(arg);
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start icacls.exe.");
        process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode;
    }
}

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        // Hidden elevated-helper mode (see PermissionHelper.Set).
        if (args.Length >= 3 && args[0] == "--internal-acl")
        {
            if (!PermissionHelper.IsValidInternalMode(args[1])) { Environment.ExitCode = 2; return; }
            Environment.ExitCode = PermissionHelper.RunInternal(args[1] == "allow", args[2]);
            return;
        }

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
    private readonly Button _lockButton = new() { Text = "Lock now (revoke execute)" };
    private readonly Label _runStatusLabel = new();
    private readonly TextBox _log = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true
    };
    private readonly System.Windows.Forms.Timer _countdownTimer = new() { Interval = 250 };
    private Process? _runningProcess;
    private DateTime _expiryUtc;
    private bool _sessionGranted;
    private string _sessionTargetPath = "";

    public MainForm()
    {
        Text = "ExeGuard MVP (launcher-only)";
        Font = new Font("Segoe UI", 9F);
        ClientSize = new Size(660, 620);
        MinimumSize = new Size(676, 659);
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
        _lockButton.Name = "LockNowButton";
        _runStatusLabel.Name = "RunStatusLabel";
        _log.Name = "LogTextBox";

        var warning = new Label
        {
            Text = "WARNING: While locked, standard Users cannot execute the target. Owners/admins can still change its ACLs; copies elsewhere are unaffected.",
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
        _statusLabel.Size = new Size(636, 80);
        _statusLabel.BorderStyle = BorderStyle.FixedSingle;
        Controls.Add(_statusLabel);

        var registerGroup = new GroupBox
        {
            Text = "Register (sets passcode + SHA-256, then locks execute permission)",
            Location = new Point(12, 196),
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
            Text = "Run / Lock (passcode + hash checked; permission changes need Windows admin approval)",
            Location = new Point(12, 316),
            Size = new Size(636, 140)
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
        _lockButton.Location = new Point(432, 92);
        _lockButton.Size = new Size(180, 27);
        _lockButton.Click += OnLockNowClick;
        runGroup.Controls.Add(_lockButton);
        Controls.Add(runGroup);

        _runStatusLabel.Location = new Point(12, 466);
        _runStatusLabel.Size = new Size(636, 23);
        _runStatusLabel.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
        Controls.Add(_runStatusLabel);

        _log.Location = new Point(12, 492);
        _log.Size = new Size(636, 116);
        _log.Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Right | AnchorStyles.Bottom;
        Controls.Add(_log);

        _countdownTimer.Tick += OnCountdownTick;
        FormClosing += OnFormClosing;

        RefreshStatus();
        AppendLog("Ready. Browse to an .exe, set a passcode, and click Register (ExeGuard then locks its execute permission - approve the Windows admin prompt) — or click Run if already registered.");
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

    private void SetBusy(bool busy) => SetBusy(busy, sessionRunning: false);

    private void SetBusy(bool busy, bool sessionRunning)
    {
        _targetPath.Enabled = !busy;
        _browseButton.Enabled = !busy;
        _newPasscode.Enabled = !busy;
        _confirmPasscode.Enabled = !busy;
        _registerButton.Enabled = !busy;
        _refreshButton.Enabled = !busy;
        _minutes.Enabled = !busy;
        _runPasscode.Enabled = !busy;
        _runButton.Enabled = !busy;
        _stopButton.Enabled = sessionRunning;
        _lockButton.Enabled = !busy || sessionRunning;
    }

    private void RefreshStatus()
    {
        try
        {
            var config = LoadConfiguration();
            _targetPath.Text = config.TargetPath;
            string integrity;
            try { integrity = VerifyFile(config) ? "OK" : "MISMATCH / MISSING"; }
            catch (UnauthorizedAccessException) { integrity = "UNKNOWN (locked: cannot read file to hash it; ExeGuard verifies after granting access at Run)"; }
            catch (Exception ex) { integrity = "UNKNOWN (" + ex.Message + ")"; }
            _statusLabel.Text =
                $"Target: {config.TargetPath}{Environment.NewLine}" +
                $"Expected SHA-256: {config.Sha256}{Environment.NewLine}" +
                $"Integrity: {integrity}{Environment.NewLine}" +
                $"Execute permission: {PermissionHelper.GetState(config.TargetPath)}{Environment.NewLine}" +
                "Enforcement: launcher + Users execute-permission lock (owners/admins can still change ACLs).";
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
            AppendLog("Selected: " + dialog.FileName + " — click Register to save and lock it.");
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
            if (PermissionHelper.GetState(path).StartsWith("Locked", StringComparison.Ordinal))
                throw new InvalidOperationException("Target is currently locked (read/execute denied for Users), so ExeGuard cannot read it to hash it. Unlock first with Run using the existing passcode, or an administrator can run 'ExeGuard allow \"<path>\"' from the CLI (Windows admin prompt).");

            SetBusy(busy: true);
            string passcode = _newPasscode.Text;
            string fullPath = await Task.Run(() =>
            {
                var resolved = Path.GetFullPath(path);
                if (!File.Exists(resolved))
                    throw new ArgumentException("Select an existing .exe file.");
                var salt = RandomNumberGenerator.GetBytes(32);
                var config = new Configuration
                {
                    TargetPath = resolved,
                    Sha256 = HashFile(resolved),
                    Salt = Convert.ToBase64String(salt),
                    PasswordHash = Convert.ToBase64String(
                        Rfc2898DeriveBytes.Pbkdf2(passcode, salt, 600_000, HashAlgorithmName.SHA256, 32))
                };
                Directory.CreateDirectory(DataDirectory);
                File.WriteAllText(ConfigFile,
                    JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
                return resolved;
            });

            _newPasscode.Clear();
            _confirmPasscode.Clear();
            AppendLog("Registered. Revoking execute permission for Users (approve the Windows admin prompt)...");
            bool locked = await Task.Run(() => PermissionHelper.Set(fullPath, allowExecute: false));
            AppendLog(locked
                ? $"Locked: execute permission revoked. State: {PermissionHelper.GetState(fullPath)}"
                : $"WARNING: Registered, but execute permission was NOT revoked (Windows admin elevation declined/failed) - the target can still be run directly. State: {PermissionHelper.GetState(fullPath)}");
            RefreshStatus();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            if (_runningProcess == null) SetBusy(busy: false);
        }
    }

    private static async Task<bool> VerifyPasscodeAsync(Configuration config, string passcode) =>
        await Task.Run(() =>
        {
            byte[] candidate = Rfc2898DeriveBytes.Pbkdf2(passcode, Convert.FromBase64String(config.Salt),
                config.Iterations, HashAlgorithmName.SHA256, 32);
            return CryptographicOperations.FixedTimeEquals(candidate,
                Convert.FromBase64String(config.PasswordHash));
        });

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

            SetBusy(busy: true);
            if (!await VerifyPasscodeAsync(config, passcode))
                throw new UnauthorizedAccessException("Incorrect passcode.");

            // Grant after the passcode check but before hashing: while locked,
            // Users have no read access either, so SHA-256 can only be
            // verified after granting. The finally block revokes again.
            AppendLog("Passcode OK. Granting execute permission (approve the Windows admin prompt)...");
            bool granted = await Task.Run(() => PermissionHelper.Set(config.TargetPath, allowExecute: true));
            if (!granted)
                throw new InvalidOperationException("Could not grant execute permission (Windows admin elevation declined/failed). Refusing to launch.");
            _sessionGranted = true;
            _sessionTargetPath = config.TargetPath;

            bool verified = await Task.Run(() => VerifyFile(config));
            if (!verified)
                throw new InvalidOperationException("Executable hash mismatch or file missing. Refusing launch.");
            AppendLog("Hash OK. Launching...");

            var startInfo = new ProcessStartInfo(config.TargetPath)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(config.TargetPath)!
            };
            _runningProcess = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Process failed to start.");
            _expiryUtc = DateTime.UtcNow.AddMinutes(minutes);
            _countdownTimer.Start();
            SetBusy(busy: true, sessionRunning: true);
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
            if (_sessionGranted)
            {
                _sessionGranted = false;
                string target = _sessionTargetPath;
                AppendLog("Revoking execute permission (approve the Windows admin prompt)...");
                bool revoked = await Task.Run(() => PermissionHelper.Set(target, allowExecute: false));
                AppendLog(revoked
                    ? "Locked again: execute permission revoked for Users."
                    : $"WARNING: could NOT revoke execute permission (Windows admin elevation declined/failed) - the target is still allowed. State: {PermissionHelper.GetState(target)} Use Lock now after approving elevation.");
            }
            _runPasscode.Clear();
            SetBusy(busy: false);
            RefreshStatus();
        }
    }

    private async void OnLockNowClick(object? sender, EventArgs e)
    {
        try
        {
            if (_runningProcess != null)
            {
                // Session was already passcode-authenticated at Run; ending it
                // makes the Run handler revoke the permission (with prompt).
                OnStopClick(this, EventArgs.Empty);
                AppendLog("Lock requested: terminating the session; execute permission will be revoked when it ends.");
                return;
            }

            var config = LoadConfiguration();
            if (_runPasscode.Text.Length == 0)
                throw new ArgumentException("Enter the run passcode first, then click Lock now.");
            SetBusy(busy: true);
            if (!await VerifyPasscodeAsync(config, _runPasscode.Text))
                throw new UnauthorizedAccessException("Incorrect passcode.");

            AppendLog("Revoking execute permission (approve the Windows admin prompt)...");
            bool locked = await Task.Run(() => PermissionHelper.Set(config.TargetPath, allowExecute: false));
            AppendLog(locked
                ? "Locked: execute permission revoked for Users."
                : $"WARNING: could NOT revoke execute permission (Windows admin elevation declined/failed). State: {PermissionHelper.GetState(config.TargetPath)}");
            _runPasscode.Clear();
            RefreshStatus();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            if (_runningProcess == null) SetBusy(busy: false);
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
        // Best effort only: closing the GUI kills the session process, but the
        // revoke step needs an interactive UAC approval, so it is not retried here.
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
