using System.ComponentModel;
using System.Drawing.Drawing2D;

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

    public SkinButton VisibilityButton()
    {
        var button = new SkinButton { Name = Name + "VisibilityButton" };
        void SetVisible(bool visible)
        {
            int caret = SelectionStart, length = SelectionLength;
            PasswordChar = visible ? '\0' : '*';
            Select(caret, length);
            button.Text = visible ? "Hide" : "Show";
            button.AccessibleName = button.Text + " passcode";
        }
        SetVisible(false);
        button.Click += (_, _) => { SetVisible(PasswordChar != '\0'); Focus(); };
        TextChanged += (_, _) => { if (TextLength == 0) SetVisible(false); };
        EnabledChanged += (_, _) => { button.Enabled = Enabled; if (!Enabled) SetVisible(false); };
        if (FindForm() is { } form) form.Deactivate += (_, _) => SetVisible(false);
        return button;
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
        if (args is [StartupLock.BootArgument]) { Environment.ExitCode = StartupLock.Run(); return; }
        if (args is [UpdateGuard.Command, var key, var nonce]) { Environment.ExitCode = UpdateGuard.Run(key, nonce); return; }
        if (args is ["--internal-acl", var mode, var file])
        {
            Environment.ExitCode = PermissionHelper.RunInternal(mode, file);
            return;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if (args is ["--attempts", var target])
        {
            if (!PermissionHelper.IsElevated() || !StartupLock.Enrolled(target)) { Environment.ExitCode = 2; return; }
            Application.Run(new HistoryForm(null, [target], target));
            return;
        }
        Application.Run(new MainForm());
    }
}

internal sealed partial class MainForm : Form
{
    private Point _dragStart;
    private bool _dragging;

    private void InitializeChrome()
    {
        // --- Window chrome (on the metal bezel, above the LCD) ---
        var logo = new SkinLabel
        {
            Name = "ProductVersionLabel",
            Text = $"ExeGuard  v{ProductVersionText}",
            Font = new Font("Segoe UI", 17F, FontStyle.Bold | FontStyle.Italic),
            ForeColor = Color.FromArgb(217, 255, 112),
            Location = new Point(74, 4),
            Size = new Size(350, 29)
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
}
