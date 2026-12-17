using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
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
// Register revokes ReadAndExecute for Users. Run and Unlock check the
// passcode, grant access and verify SHA-256. Only Run starts a timed
// session and revokes access at its end. ACL changes use an elevated helper
// relaunched through the standard Windows UAC "runas" verb - Windows itself
// prompts for admin credentials/consent; ExeGuard never sees the password.
// Limitations: owners/admins can still change ACLs themselves, copies of the
// EXE elsewhere are unaffected, and this needs NTFS.
internal sealed class Configuration
{
    public const int PasscodeIterations = 600_000;
    public string TargetPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Salt { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public int Iterations { get; set; } = PasscodeIterations;

    // Validate the registration before asking Windows to change permissions.
    internal bool IsValid() =>
        !string.IsNullOrWhiteSpace(TargetPath) && Path.IsPathFullyQualified(TargetPath) &&
        TargetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        Sha256 is { Length: 64 } && Sha256.All(char.IsAsciiHexDigit) &&
        Iterations == PasscodeIterations && IsEncodedKey(Salt) && IsEncodedKey(PasswordHash);

    private static bool IsEncodedKey(string value) =>
        value != null && Convert.TryFromBase64String(value, stackalloc byte[32], out int size) && size == 32;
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
                ? state.StartsWith("Allowed", StringComparison.Ordinal)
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
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "icacls.exe"))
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

// --- Sonique-style skin controls (late-90s hardware MP3 player look) ---

internal static class SkinPaint
{
    internal static GraphicsPath RoundedRect(Rectangle rect, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(rect.X, rect.Y, d, d, 180, 90);
        path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
        path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
        path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    // Fills a control's full rectangle with whatever its parent surface looks
    // like there (LCD gradient + scanlines / form metal / solid group colour).
    // Rounded skin buttons paint this first so their corners show the parent
    // surface seamlessly instead of a black/default background.
    internal static void PaintParentBackground(Graphics g, Control control)
    {
        if (control.Parent is LcdPanel)
        {
            Size parentSize = control.Parent.ClientSize;
            var state = g.Save();
            g.TranslateTransform(-control.Left, -control.Top);
            using (var brush = new LinearGradientBrush(control.Parent.ClientRectangle,
                Color.FromArgb(82, 178, 26), Color.FromArgb(10, 42, 3), LinearGradientMode.Vertical))
                g.FillRectangle(brush, control.Parent.ClientRectangle);
            using (var glow = new SolidBrush(Color.FromArgb(26, 190, 255, 90)))
            {
                var glowRect = new Rectangle(parentSize.Width / 4, -parentSize.Height / 3,
                    parentSize.Width / 2, parentSize.Height * 2 / 3);
                g.FillEllipse(glow, glowRect);
            }
            g.Restore(state);
            using var scan = new Pen(Color.FromArgb(36, 0, 0, 0));
            for (int parentY = (control.Top / 3 + 1) * 3; parentY < control.Top + control.Height; parentY += 3)
                g.DrawLine(scan, 0, parentY - control.Top, control.Width, parentY - control.Top);
            return;
        }
        if (control.Parent is Form)
        {
            var state = g.Save();
            g.TranslateTransform(-control.Left, -control.Top);
            using (var brush = new LinearGradientBrush(control.Parent.ClientRectangle,
                Color.FromArgb(112, 118, 124), Color.FromArgb(22, 24, 27), LinearGradientMode.Vertical))
                g.FillRectangle(brush, control.Parent.ClientRectangle);
            g.Restore(state);
            return;
        }
        using (var brush = new SolidBrush(control.Parent?.BackColor ?? control.BackColor))
            g.FillRectangle(brush, control.ClientRectangle);
    }
}

// Dark-green LCD readout label with a soft glow. Its background replicates
// the parent surface locally (LCD gradient + scanlines, form metal gradient,
// or the GroupBox's solid colour) so changing text erases cleanly without
// ever recursing into the parent's paint.
internal sealed class SkinLabel : Label
{
    public SkinLabel()
    {
        ForeColor = Color.FromArgb(170, 255, 110);
        BackColor = Color.FromArgb(13, 61, 5);
        TabStop = false;
    }

    protected override void OnParentChanged(EventArgs e)
    {
        base.OnParentChanged(e);
        if (Parent is GroupBox)
            BackColor = Parent.BackColor; // seamless over the group's solid panel
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        var g = e.Graphics;
        if (Parent is LcdPanel)
        {
            Size parentSize = Parent.ClientSize;
            using (var state = new GraphicsStateScope(g))
            {
                g.TranslateTransform(-Left, -Top);
                using var brush = new LinearGradientBrush(Parent.ClientRectangle,
                    Color.FromArgb(82, 178, 26), Color.FromArgb(10, 42, 3), LinearGradientMode.Vertical);
                g.FillRectangle(brush, Parent.ClientRectangle);
                using var glow = new SolidBrush(Color.FromArgb(26, 190, 255, 90));
                var glowRect = new Rectangle(parentSize.Width / 4, -parentSize.Height / 3,
                    parentSize.Width / 2, parentSize.Height * 2 / 3);
                g.FillEllipse(glow, glowRect);
            }
            using var scan = new Pen(Color.FromArgb(36, 0, 0, 0));
            for (int parentY = (Top / 3 + 1) * 3; parentY < Top + Height; parentY += 3)
                g.DrawLine(scan, 0, parentY - Top, Width, parentY - Top);
            return;
        }
        if (Parent is Form)
        {
            using (var state = new GraphicsStateScope(g))
            {
                g.TranslateTransform(-Left, -Top);
                using var brush = new LinearGradientBrush(Parent.ClientRectangle,
                    Color.FromArgb(112, 118, 124), Color.FromArgb(22, 24, 27), LinearGradientMode.Vertical);
                g.FillRectangle(brush, Parent.ClientRectangle);
            }
            return;
        }
        base.OnPaintBackground(e);
    }

    // Small RAII helper for Graphics state save/restore.
    private sealed class GraphicsStateScope : IDisposable
    {
        private readonly Graphics _graphics;
        private readonly GraphicsState _state;
        public GraphicsStateScope(Graphics graphics) { _graphics = graphics; _state = graphics.Save(); }
        public void Dispose() => _graphics.Restore(_state);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var flags = TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.WordBreak | TextFormatFlags.EndEllipsis;
        TextRenderer.DrawText(e.Graphics, Text, Font, new Point(1, 1), Color.FromArgb(120, 0, 0, 0), flags);
        TextRenderer.DrawText(e.Graphics, Text, Font, Point.Empty, ForeColor, flags);
    }
}

// Glowing green LCD screen: vertical gradient, centre glow, scanlines, bevel.
internal sealed class LcdPanel : Panel
{
    public LcdPanel()
    {
        DoubleBuffered = true;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        Rectangle rect = ClientRectangle;
        using (var brush = new LinearGradientBrush(rect, Color.FromArgb(82, 178, 26), Color.FromArgb(10, 42, 3), LinearGradientMode.Vertical))
            g.FillRectangle(brush, rect);
        using (var glow = new SolidBrush(Color.FromArgb(26, 190, 255, 90)))
        {
            var glowRect = new Rectangle(rect.Width / 4, -rect.Height / 3, rect.Width / 2, rect.Height * 2 / 3);
            g.FillEllipse(glow, glowRect);
        }
        using (var scan = new Pen(Color.FromArgb(36, 0, 0, 0)))
        {
            for (int y = 0; y < rect.Height; y += 3)
                g.DrawLine(scan, 0, y, rect.Width, y);
        }
        using (var edge = new Pen(Color.Black, 2))
            g.DrawRectangle(edge, 1, 1, rect.Width - 3, rect.Height - 3);
        using (var hi = new Pen(Color.FromArgb(90, 230, 255, 180)))
        {
            g.DrawLine(hi, 3, 3, rect.Width - 4, 3);
            g.DrawLine(hi, 3, 3, 3, rect.Height - 4);
        }
        using (var sh = new Pen(Color.FromArgb(110, 0, 0, 0)))
        {
            g.DrawLine(sh, 3, rect.Height - 4, rect.Width - 4, rect.Height - 4);
            g.DrawLine(sh, rect.Width - 4, 3, rect.Width - 4, rect.Height - 4);
        }
    }
}

// Glossy hardware button: green-glow (primary) or dark metal, with highlight.
internal sealed class SkinButton : Button
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool GlowGreen { get; set; }
    private bool _hover;
    private bool _pressed;
    private bool _focused;

    public SkinButton()
    {
        FlatStyle = FlatStyle.Flat;
        ForeColor = Color.FromArgb(222, 255, 190);
        Font = new Font("Segoe UI", 9F, FontStyle.Bold);
        DoubleBuffered = true;
    }

    protected override void OnPaintBackground(PaintEventArgs e) =>
        SkinPaint.PaintParentBackground(e.Graphics, this);

    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { _pressed = true; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }
    protected override void OnGotFocus(EventArgs e) { _focused = true; Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { _focused = false; Invalidate(); base.OnLostFocus(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        Rectangle rect = ClientRectangle;
        rect.Inflate(-1, -1);
        Color top, bottom;
        if (GlowGreen)
        {
            top = _pressed ? Color.FromArgb(110, 205, 40) : _hover ? Color.FromArgb(150, 230, 70) : Color.FromArgb(122, 214, 43);
            bottom = Color.FromArgb(30, 92, 6);
        }
        else
        {
            top = _pressed ? Color.FromArgb(70, 74, 80) : _hover ? Color.FromArgb(118, 124, 131) : Color.FromArgb(96, 101, 108);
            bottom = Color.FromArgb(24, 26, 29);
        }
        if (!Enabled)
        {
            top = Color.FromArgb(66, 68, 66);
            bottom = Color.FromArgb(32, 34, 32);
        }
        SkinPaint.PaintParentBackground(g, this); // seamless corners, no black box
        using (var path = SkinPaint.RoundedRect(rect, Math.Min(13, rect.Height / 2)))
        {
            using (var brush = new LinearGradientBrush(rect, top, bottom, LinearGradientMode.Vertical))
                g.FillPath(brush, path);
            var hl = new Rectangle(rect.X + 3, rect.Y + 2, rect.Width - 6, rect.Height / 2);
            using (var hlPath = SkinPaint.RoundedRect(hl, 8))
            using (var hlBrush = new LinearGradientBrush(hl,
                Color.FromArgb(75, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), LinearGradientMode.Vertical))
                g.FillPath(hlBrush, hlPath);
            using (var pen = new Pen(_focused ? Color.FromArgb(255, 240, 170) : Color.FromArgb(190, 0, 0, 0), _focused ? 2f : 1f))
                g.DrawPath(pen, path);
        }
        var textRect = new Rectangle(rect.X, rect.Y + (_pressed ? 1 : 0), rect.Width, rect.Height);
        TextRenderer.DrawText(g, Text, Font, textRect, Enabled ? ForeColor : Color.FromArgb(148, 153, 148),
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }
}

// Round hardware button for the window chrome (close / minimize).
internal sealed class SkinRoundButton : Button
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Danger { get; set; }
    private bool _hover;
    private bool _pressed;

    public SkinRoundButton()
    {
        FlatStyle = FlatStyle.Flat;
        ForeColor = Color.White;
        Font = new Font("Segoe UI", 10F, FontStyle.Bold);
        DoubleBuffered = true;
    }

    protected override void OnPaintBackground(PaintEventArgs e) =>
        SkinPaint.PaintParentBackground(e.Graphics, this);

    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { _pressed = true; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        Rectangle rect = ClientRectangle;
        rect.Inflate(-1, -1);
        Color top = Danger
            ? (_hover ? Color.FromArgb(255, 150, 130) : Color.FromArgb(232, 96, 74))
            : (_hover ? Color.FromArgb(255, 225, 140) : Color.FromArgb(240, 196, 70));
        Color bottom = Danger ? Color.FromArgb(140, 18, 4) : Color.FromArgb(146, 96, 6);
        SkinPaint.PaintParentBackground(g, this); // seamless corners, no black box
        using (var brush = new LinearGradientBrush(rect, top, bottom, LinearGradientMode.Vertical))
            g.FillEllipse(brush, rect);
        var hl = new Rectangle(rect.X + rect.Width / 5, rect.Y + rect.Height / 10, rect.Width / 3, rect.Height / 4);
        using (var hlBrush = new SolidBrush(Color.FromArgb(90, 255, 255, 255)))
            g.FillEllipse(hlBrush, hl);
        using (var pen = new Pen(Color.FromArgb(200, 0, 0, 0)))
            g.DrawEllipse(pen, rect);
        var textRect = new Rectangle(rect.X, rect.Y + (_pressed ? 1 : 0), rect.Width, rect.Height);
        TextRenderer.DrawText(g, Text, Font, textRect, ForeColor,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
    }
}

// Dark-green LCD text entry (lime Consolas text on near-black green).
internal class SkinTextBox : TextBox
{
    public SkinTextBox()
    {
        BackColor = Color.FromArgb(3, 26, 2);
        ForeColor = Color.FromArgb(157, 255, 87);
        Font = new Font("Consolas", 9.5F);
        BorderStyle = BorderStyle.FixedSingle;
    }
}

// Password box that never puts its contents on the clipboard: WM_COPY and
// WM_CUT (Ctrl+C / Ctrl+X, context-menu copy/cut) are swallowed, so a typed
// passcode cannot be copied out of ExeGuard. Pasting *in* (Ctrl+V) still works
// so the user can enter a passcode normally.
internal sealed class NoCopyPasswordTextBox : SkinTextBox
{
    private const int WM_CUT = 0x0300;
    private const int WM_COPY = 0x0301;

    public NoCopyPasswordTextBox()
    {
        PasswordChar = '*';
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg is WM_COPY or WM_CUT)
        {
            m.Result = IntPtr.Zero;
            return;
        }
        base.WndProc(ref m);
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData is (Keys.Control | Keys.C) or (Keys.Control | Keys.X))
            return true; // handled (swallowed): no clipboard write
        return base.ProcessCmdKey(ref msg, keyData);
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

    private readonly SkinTextBox _targetPath = new();
    private readonly SkinButton _browseButton = new() { Text = "Browse..." };
    private readonly Label _statusLabel = new();
    private readonly NoCopyPasswordTextBox _newPasscode = new();
    private readonly NoCopyPasswordTextBox _confirmPasscode = new();
    private readonly SkinButton _registerButton = new() { Text = "Register", GlowGreen = true };
    private readonly SkinButton _refreshButton = new() { Text = "Refresh status" };
    private readonly NumericUpDown _minutes = new()
    {
        Minimum = 1, Maximum = 1440, Value = 15,
        BackColor = Color.FromArgb(3, 26, 2), ForeColor = Color.FromArgb(157, 255, 87),
        Font = new Font("Consolas", 9.5F)
    };
    private readonly NoCopyPasswordTextBox _runPasscode = new();
    private readonly SkinButton _runButton = new() { Text = "Run", GlowGreen = true };
    private readonly SkinButton _stopButton = new() { Text = "Stop / Terminate now", Enabled = false };
    private readonly SkinButton _unlockButton = new() { Text = "Unlock" };
    private readonly SkinButton _lockButton = new() { Text = "Lock now" };
    private readonly SkinLabel _runHint = new();
    private readonly SkinLabel _runStatusLabel = new();
    private readonly TextBox _log = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true,
        BackColor = Color.FromArgb(3, 23, 2), ForeColor = Color.FromArgb(141, 255, 74),
        Font = new Font("Consolas", 8.5F), BorderStyle = BorderStyle.FixedSingle
    };
    private readonly System.Windows.Forms.Timer _countdownTimer = new() { Interval = 250 };
    private TimedSession? _session;
    private bool _closeAfterSession;
    private Point _dragStart;
    private bool _dragging;

    public MainForm()
    {
        Text = "ExeGuard (launcher-only)";
        Icon = new Icon(typeof(MainForm), "ExeGuard.ico");
        Font = new Font("Segoe UI", 9F);
        ClientSize = new Size(700, 680);
        MinimumSize = new Size(700, 680);
        StartPosition = FormStartPosition.CenterScreen;
        // Sonique-style hardware skin: borderless brushed-metal bezel (painted
        // in OnPaint), custom drag + round window buttons, green LCD screen.
        FormBorderStyle = FormBorderStyle.None;
        DoubleBuffered = true;
        BackColor = Color.FromArgb(32, 34, 37);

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
        _unlockButton.Name = "UnlockButton";
        _lockButton.Name = "LockNowButton";
        _runStatusLabel.Name = "RunStatusLabel";
        _log.Name = "LogTextBox";

        // --- Window chrome (on the metal bezel, above the LCD) ---
        var logo = new SkinLabel
        {
            Text = "ExeGuard",
            Font = new Font("Segoe UI", 17F, FontStyle.Bold | FontStyle.Italic),
            ForeColor = Color.FromArgb(217, 255, 112),
            Location = new Point(74, 4),
            Size = new Size(260, 28)
        };
        logo.MouseDown += OnTitleMouseDown;
        logo.MouseMove += OnTitleMouseMove;
        logo.MouseUp += OnTitleMouseUp;
        Controls.Add(logo);

        var subtitle = new SkinLabel
        {
            Text = "permission console",
            Font = new Font("Segoe UI", 8F),
            ForeColor = Color.FromArgb(157, 255, 87),
            Location = new Point(75, 32),
            Size = new Size(260, 16)
        };
        subtitle.MouseDown += OnTitleMouseDown;
        subtitle.MouseMove += OnTitleMouseMove;
        subtitle.MouseUp += OnTitleMouseUp;
        Controls.Add(subtitle);

        var minimizeButton = new SkinRoundButton
        {
            Text = "-",
            Name = "MinimizeButton",
            Location = new Point(618, 10),
            Size = new Size(28, 28)
        };
        minimizeButton.Click += (_, _) => WindowState = FormWindowState.Minimized;
        Controls.Add(minimizeButton);

        var closeButton = new SkinRoundButton
        {
            Text = "X",
            Danger = true,
            Name = "CloseButton",
            Location = new Point(652, 10),
            Size = new Size(28, 28)
        };
        closeButton.Click += (_, _) => Close();
        Controls.Add(closeButton);

        MouseDown += OnTitleMouseDown;
        MouseMove += OnTitleMouseMove;
        MouseUp += OnTitleMouseUp;

        // --- Glowing green LCD screen holding every functional control ---
        var lcd = new LcdPanel
        {
            Location = new Point(18, 52),
            Size = new Size(664, 604),
            Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Right | AnchorStyles.Bottom
        };
        Controls.Add(lcd);

        var warning = new SkinLabel
        {
            Text = "WARNING: While locked, standard Users cannot execute the target. Owners/admins can still change its ACLs.",
            ForeColor = Color.FromArgb(255, 217, 77),
            Font = new Font("Segoe UI", 9F, FontStyle.Bold),
            Location = new Point(12, 10),
            Size = new Size(636, 36)
        };
        lcd.Controls.Add(warning);

        var targetLabel = new SkinLabel { Text = "Target EXE:", Location = new Point(12, 54), AutoSize = true };
        lcd.Controls.Add(targetLabel);

        _targetPath.Location = new Point(12, 74);
        _targetPath.Size = new Size(500, 23);
        lcd.Controls.Add(_targetPath);

        _browseButton.Location = new Point(520, 72);
        _browseButton.Size = new Size(128, 27);
        _browseButton.Click += OnBrowseClick;
        lcd.Controls.Add(_browseButton);

        _statusLabel.Location = new Point(12, 106);
        _statusLabel.Size = new Size(636, 80);
        _statusLabel.BorderStyle = BorderStyle.FixedSingle;
        _statusLabel.BackColor = Color.FromArgb(3, 23, 2);
        _statusLabel.ForeColor = Color.FromArgb(157, 255, 87);
        _statusLabel.Font = new Font("Consolas", 8.5F);
        lcd.Controls.Add(_statusLabel);

        var registerGroup = new GroupBox
        {
            Text = "Register (sets passcode + SHA-256, then locks execute permission)",
            Location = new Point(12, 196),
            Size = new Size(636, 110),
            BackColor = Color.FromArgb(11, 52, 5),
            ForeColor = Color.FromArgb(201, 255, 157),
            Font = new Font("Segoe UI", 9F, FontStyle.Bold)
        };
        registerGroup.Controls.Add(new SkinLabel { Text = "New passcode:", Location = new Point(12, 26), AutoSize = true });
        _newPasscode.Location = new Point(120, 24);
        _newPasscode.Size = new Size(300, 23);
        registerGroup.Controls.Add(_newPasscode);
        registerGroup.Controls.Add(new SkinLabel { Text = "Confirm:", Location = new Point(12, 56), AutoSize = true });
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
        lcd.Controls.Add(registerGroup);

        var runGroup = new GroupBox
        {
            Text = "Registered EXE (Windows may ask for administrator approval)",
            Location = new Point(12, 316),
            Size = new Size(636, 140),
            BackColor = Color.FromArgb(11, 52, 5),
            ForeColor = Color.FromArgb(201, 255, 157),
            Font = new Font("Segoe UI", 9F, FontStyle.Bold)
        };
        runGroup.Controls.Add(new SkinLabel { Text = "Passcode:", Location = new Point(12, 28), AutoSize = true });
        _runPasscode.Location = new Point(90, 26);
        _runPasscode.Size = new Size(306, 23);
        runGroup.Controls.Add(_runPasscode);
        runGroup.Controls.Add(new SkinLabel { Text = "Minutes for Run:", Location = new Point(420, 28), AutoSize = true });
        _minutes.Location = new Point(534, 26);
        _minutes.Size = new Size(90, 23);
        runGroup.Controls.Add(_minutes);

        _unlockButton.Location = new Point(12, 62);
        _unlockButton.Size = new Size(144, 30);
        _unlockButton.Click += async (_, _) => await GrantAccessAsync(launch: false);
        runGroup.Controls.Add(_unlockButton);
        _lockButton.Location = new Point(164, 62);
        _lockButton.Size = new Size(144, 30);
        _lockButton.Click += OnLockNowClick;
        runGroup.Controls.Add(_lockButton);
        _runButton.Location = new Point(328, 62);
        _runButton.Size = new Size(108, 30);
        _runButton.Click += async (_, _) => await GrantAccessAsync(launch: true);
        runGroup.Controls.Add(_runButton);
        _stopButton.Location = new Point(444, 62);
        _stopButton.Size = new Size(180, 30);
        _stopButton.Click += OnStopClick;
        runGroup.Controls.Add(_stopButton);
        runGroup.Controls.Add(new SkinLabel
        {
            Text = "Unlock allows direct access until you lock again.",
            Location = new Point(12, 102), Size = new Size(300, 24), Font = Font
        });
        _runHint.Location = new Point(328, 102);
        _runHint.Size = new Size(296, 34);
        _runHint.Font = Font;
        runGroup.Controls.Add(_runHint);
        lcd.Controls.Add(runGroup);

        _runStatusLabel.Location = new Point(12, 466);
        _runStatusLabel.Size = new Size(636, 23);
        _runStatusLabel.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
        lcd.Controls.Add(_runStatusLabel);

        _log.Location = new Point(12, 492);
        _log.Size = new Size(636, 100);
        _log.Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Right | AnchorStyles.Bottom;
        lcd.Controls.Add(_log);

        _countdownTimer.Tick += OnCountdownTick;
        FormClosing += OnFormClosing;

        UpdateSkinRegion();
        RefreshStatus();
        AppendLog("Already registered? Enter your existing passcode below the Register section. Choose Unlock for direct access or Run for a timed session.");
    }

    // --- Sonique-style brushed-metal bezel ---
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        Rectangle rect = ClientRectangle;
        using (var bg = new LinearGradientBrush(rect, Color.FromArgb(112, 118, 124), Color.FromArgb(22, 24, 27), LinearGradientMode.Vertical))
            g.FillRectangle(bg, rect);
        using (var sheen = new SolidBrush(Color.FromArgb(30, 255, 255, 255)))
        {
            var pts = new[]
            {
                new Point(rect.Width / 3, 0), new Point(rect.Width / 2, 0),
                new Point(rect.Width / 3, rect.Height), new Point(rect.Width / 6, rect.Height)
            };
            g.FillPolygon(sheen, pts);
        }
        var rnd = new Random(1234);
        using (var penW = new Pen(Color.FromArgb(26, 255, 255, 255)))
        using (var penB = new Pen(Color.FromArgb(34, 0, 0, 0)))
        {
            for (int i = 0; i < 160; i++)
            {
                int y = rnd.Next(rect.Height);
                int x = rnd.Next(rect.Width);
                int len = rnd.Next(24, 170);
                g.DrawLine(rnd.Next(2) == 0 ? penW : penB, x, y, Math.Min(rect.Width, x + len), y);
            }
        }
        // Grip ridges on the right-hand bezel strip, like the reference skin.
        using (var grooveDark = new Pen(Color.FromArgb(150, 0, 0, 0)))
        using (var grooveLight = new Pen(Color.FromArgb(110, 255, 255, 255)))
        {
            for (int x = rect.Width - 14; x < rect.Width - 4; x += 4)
            {
                g.DrawLine(grooveDark, x, 190, x, 430);
                g.DrawLine(grooveLight, x + 1, 190, x + 1, 430);
            }
        }
        if (Icon != null) g.DrawIcon(Icon, new Rectangle(34, 10, 32, 32));
        DrawScrew(g, new Point(18, 18));
        DrawScrew(g, new Point(rect.Width - 18, 18));
        DrawScrew(g, new Point(18, rect.Height - 18));
        DrawScrew(g, new Point(rect.Width - 18, rect.Height - 18));
        using (var path = SkinPaint.RoundedRect(new Rectangle(1, 1, rect.Width - 2, rect.Height - 2), 33))
        using (var pen = new Pen(Color.FromArgb(90, 255, 255, 255)))
            g.DrawPath(pen, path);
        using (var path2 = SkinPaint.RoundedRect(new Rectangle(3, 3, rect.Width - 6, rect.Height - 6), 31))
        using (var pen2 = new Pen(Color.FromArgb(160, 0, 0, 0)))
            g.DrawPath(pen2, path2);
    }

    private static void DrawScrew(Graphics g, Point c)
    {
        var r = new Rectangle(c.X - 7, c.Y - 7, 14, 14);
        using (var b = new LinearGradientBrush(r, Color.FromArgb(205, 210, 215), Color.FromArgb(85, 90, 96), 45f))
            g.FillEllipse(b, r);
        using (var p = new Pen(Color.FromArgb(180, 0, 0, 0)))
            g.DrawEllipse(p, r);
        using (var slot = new Pen(Color.FromArgb(170, 20, 20, 20), 2))
            g.DrawLine(slot, c.X - 4, c.Y - 1, c.X + 4, c.Y + 1);
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        UpdateSkinRegion();
    }

    private void UpdateSkinRegion()
    {
        if (WindowState != FormWindowState.Normal || ClientSize.Width < 80 || ClientSize.Height < 80) return;
        var old = Region;
        using var path = SkinPaint.RoundedRect(ClientRectangle, 34);
        Region = new Region(path);
        old?.Dispose();
    }

    private void OnTitleMouseDown(object? sender, MouseEventArgs e)
    {
        if (e.Button == MouseButtons.Left) { _dragging = true; _dragStart = e.Location; }
    }

    private void OnTitleMouseMove(object? sender, MouseEventArgs e)
    {
        if (_dragging && e.Button == MouseButtons.Left)
            Location = new Point(Location.X + e.X - _dragStart.X, Location.Y + e.Y - _dragStart.Y);
    }

    private void OnTitleMouseUp(object? sender, MouseEventArgs e)
    {
        _dragging = false;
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

    // Never leave a typed passcode sitting in a box: cleared right after a
    // successful verification, when a session stops/terminates/expires, and
    // after any failed register/run/unlock/lock attempt.
    private void ClearPasscodes()
    {
        _runPasscode.Clear();
        _newPasscode.Clear();
        _confirmPasscode.Clear();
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
        _unlockButton.Enabled = !busy;
        _lockButton.Enabled = !busy || sessionRunning;
    }

    private void RefreshStatus()
    {
        _runHint.Text = "Run locks the EXE when the session ends.";
        _stopButton.Text = "Stop / Terminate now";
        try
        {
            var config = LoadConfiguration();
            _targetPath.Text = config.TargetPath;
            if (TimedSession.IsValorant(config.TargetPath))
            {
                _runHint.Text = "Run starts the timer. Click Play in Riot Client.";
                _stopButton.Text = "Stop and lock";
            }
            string integrity;
            try { integrity = VerifyFile(config) ? "OK" : "MISMATCH / MISSING"; }
            catch (UnauthorizedAccessException) { integrity = "UNKNOWN (locked)"; }
            catch (Exception ex) { integrity = "UNKNOWN (" + ex.Message + ")"; }
            ShowTargetStatus(config, integrity);
        }
        catch (FileNotFoundException)
        {
            _statusLabel.Text = "No registered executable. Browse to an .exe and use Register." + Environment.NewLine +
                "Already locked? Check your Windows account or restore your ExeGuard config.json backup.";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "Status error: " + ex.Message;
        }
    }

    private void ShowTargetStatus(Configuration config, string integrity)
    {
        _statusLabel.Text =
            $"Execute permission: {PermissionHelper.GetState(config.TargetPath)}{Environment.NewLine}" +
            $"Integrity: {integrity}{Environment.NewLine}" +
            $"Target: {config.TargetPath}{Environment.NewLine}" +
            $"Expected SHA-256: {config.Sha256}";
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
                throw new InvalidOperationException("This EXE is locked. If it is already registered, enter the existing passcode in the Registered EXE section and click Unlock before registering again.");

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
                        Rfc2898DeriveBytes.Pbkdf2(passcode, salt, Configuration.PasscodeIterations, HashAlgorithmName.SHA256, 32))
                };
                Directory.CreateDirectory(DataDirectory);
                File.WriteAllText(ConfigFile,
                    JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
                return resolved;
            });

            ClearPasscodes();
            AppendLog("Registered. Revoking execute permission for Users (approve the Windows admin prompt)...");
            bool locked = await Task.Run(() => PermissionHelper.Set(fullPath, allowExecute: false));
            AppendLog(locked
                ? $"Locked: execute permission revoked. State: {PermissionHelper.GetState(fullPath)}"
                : $"WARNING: Registered, but execute permission was NOT revoked (Windows admin elevation declined/failed) - the target can still be run directly. State: {PermissionHelper.GetState(fullPath)}");
            RefreshStatus();
        }
        catch (Exception ex)
        {
            ClearPasscodes(); // clear before the modal dialog, not after it
            ShowError(ex.Message);
        }
        finally
        {
            ClearPasscodes();
            if (_session == null) SetBusy(busy: false);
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

    private async Task<Configuration> AuthenticateAsync()
    {
        var config = LoadConfiguration();
        if (!string.Equals(_targetPath.Text.Trim().Trim('"'), config.TargetPath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The selected EXE differs from the registered EXE. Click Refresh status to show the registered file first.");
        string passcode = _runPasscode.Text;
        ClearPasscodes();
        if (passcode.Length == 0)
            throw new ArgumentException("Enter the passcode for the registered EXE.");
        if (!await VerifyPasscodeAsync(config, passcode))
            throw new UnauthorizedAccessException("Incorrect passcode.");
        return config;
    }

    private async Task GrantAccessAsync(bool launch)
    {
        if (_session != null) return;
        string? relockTarget = null;
        string? error = null;
        SetBusy(busy: true);
        try
        {
            var config = await AuthenticateAsync();
            if (!File.Exists(config.TargetPath))
                throw new FileNotFoundException("The registered EXE is missing or inaccessible. Check the file path.");
            if (!launch && PermissionHelper.GetState(config.TargetPath).StartsWith("Allowed", StringComparison.Ordinal))
            {
                AppendLog("Already unlocked. No permissions changed.");
                return;
            }

            // A locked EXE cannot be read to check SHA-256. Keep the rollback
            // pending until a manual unlock has passed the integrity check.
            AppendLog("Passcode OK. Granting execute permission (approve the Windows admin prompt)...");
            bool granted = await Task.Run(() => PermissionHelper.Set(config.TargetPath, allowExecute: true));
            if (!granted)
                throw new InvalidOperationException("Could not confirm access. Check the file permissions and approve the Windows administrator prompt when retrying.");
            relockTarget = config.TargetPath;

            AppendLog("Access granted. Checking the registered EXE's SHA-256...");
            bool verified = await Task.Run(() => VerifyFile(config));
            if (!verified)
                throw new InvalidOperationException("The EXE is missing or its SHA-256 differs from the registered file. Check the permission status before continuing.");
            if (!launch)
            {
                relockTarget = null;
                AppendLog("Unlocked. You can open the EXE directly, even after closing ExeGuard. Use Lock now to restrict access again.");
                return;
            }

            int minutes = (int)_minutes.Value;
            ShowTargetStatus(config, "OK");
            AppendLog($"Hash OK. Starting a {minutes}-minute session...");

            var session = TimedSession.Start(config.TargetPath, TimeSpan.FromMinutes(minutes));
            _session = session;
            _countdownTimer.Start();
            SetBusy(busy: true, sessionRunning: true);
            OnCountdownTick(this, EventArgs.Empty);
            AppendLog(session.StartMessage);
            AppendLog(await session.WaitAsync());
        }
        catch (Exception ex)
        {
            // Do not wait for a dialog to be dismissed before rolling back.
            error = ex.Message;
        }
        finally
        {
            // Session stopped/terminated/expired (or failed): clear passcodes
            // BEFORE the revoke step below can raise a Windows prompt.
            ClearPasscodes();
            _countdownTimer.Stop();
            _runStatusLabel.Text = "";
            _session?.Dispose();
            _session = null;
            if (relockTarget != null)
            {
                SetBusy(busy: true);
                AppendLog("Revoking execute permission (approve the Windows admin prompt)...");
                bool revoked = await Task.Run(() => PermissionHelper.Set(relockTarget, allowExecute: false));
                if (revoked)
                    AppendLog("Locked again: execute permission revoked for Users.");
                else
                    error = (error == null ? "" : error + Environment.NewLine) +
                        "Could not confirm the EXE was locked again. It may still be accessible. Use Lock now and approve the Windows administrator prompt.";
            }
            SetBusy(busy: false);
            RefreshStatus();
        }
        bool close = _closeAfterSession;
        _closeAfterSession = false;
        if (error != null) ShowError(error);
        else if (close) Close();
    }

    private async void OnLockNowClick(object? sender, EventArgs e)
    {
        try
        {
            if (_session != null)
            {
                // Session was already passcode-authenticated at Run; ending it
                // makes the Run handler revoke the permission (with prompt).
                OnStopClick(this, EventArgs.Empty);
                return;
            }

            SetBusy(busy: true);
            var config = await AuthenticateAsync();

            AppendLog("Revoking execute permission (approve the Windows admin prompt)...");
            bool locked = await Task.Run(() => PermissionHelper.Set(config.TargetPath, allowExecute: false));
            AppendLog(locked
                ? "Locked: execute permission revoked for Users."
                : $"WARNING: could NOT revoke execute permission (Windows admin elevation declined/failed). State: {PermissionHelper.GetState(config.TargetPath)}");
            ClearPasscodes();
            RefreshStatus();
        }
        catch (Exception ex)
        {
            ClearPasscodes(); // clear before the modal dialog, not after it
            ShowError(ex.Message);
        }
        finally
        {
            ClearPasscodes();
            if (_session == null) SetBusy(busy: false);
        }
    }

    private void OnStopClick(object? sender, EventArgs e)
    {
        ClearPasscodes(); // stopped/terminated: never leave a passcode in the box
        if (_session != null)
        {
            try
            {
                _session.Stop();
                SetBusy(busy: true);
                AppendLog("Stopping the session...");
            }
            catch (Win32Exception ex)
            {
                _closeAfterSession = false;
                ShowError(ex.Message);
            }
        }
    }

    private void OnCountdownTick(object? sender, EventArgs e)
    {
        if (_session == null) return;
        var remaining = _session.Remaining;
        if (_session.StopRequested)
        {
            _runStatusLabel.Text = "Stopping session...";
            return;
        }
        if (remaining <= TimeSpan.Zero)
        {
            _runStatusLabel.Text = "Session expiring...";
            return;
        }
        int totalSeconds = (int)Math.Ceiling(remaining.TotalSeconds);
        string countdown = $"{totalSeconds / 60:00}:{totalSeconds % 60:00}";
        _runStatusLabel.Text = _session.UsesRiotClient
            ? $"VALORANT access — {countdown} left. Click Play in Riot Client. Keep ExeGuard open."
            : $"Session running — expires in {countdown}. Keep this window open.";
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        ClearPasscodes();
        // Keep the message loop alive until the timed session has completed
        // its usual stop and permission rollback, including any UAC prompt.
        if (e.CloseReason == CloseReason.UserClosing && !_runButton.Enabled)
        {
            e.Cancel = true;
            if (_session != null)
            {
                _closeAfterSession = true;
                OnStopClick(this, EventArgs.Empty);
            }
            else AppendLog("Please wait for the permission operation to finish before closing.");
            return;
        }
        _countdownTimer.Stop();
        // Windows shutdown may interrupt interactive permission changes.
        if (_session != null)
        {
            try { _session.Stop(); }
            catch (Exception) { /* best effort on close */ }
        }
        _session?.Dispose();
        _session = null;
    }

    private static Configuration LoadConfiguration()
    {
        if (!File.Exists(ConfigFile))
            throw new FileNotFoundException("No registration found for this Windows account. If the EXE is locked, sign in with the original account or restore its ExeGuard config.json backup.");

        const string invalid = "The ExeGuard registration is damaged or unsupported. Restore a valid backup of %LOCALAPPDATA%\\ExeGuard\\config.json or contact a Windows administrator.";
        try
        {
            var config = JsonSerializer.Deserialize<Configuration>(File.ReadAllText(ConfigFile));
            return config != null && config.IsValid() ? config : throw new InvalidDataException(invalid);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(invalid, ex);
        }
    }

    private static bool VerifyFile(Configuration c) =>
        File.Exists(c.TargetPath) &&
        string.Equals(HashFile(c.TargetPath), c.Sha256, StringComparison.OrdinalIgnoreCase);

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }
}
