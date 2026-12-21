internal sealed class PasscodeDialog : Form
{
    private readonly NoCopyPasswordTextBox _current = new() { Name = "CurrentPasscodeTextBox" };
    private readonly NoCopyPasswordTextBox _replacement = new() { Name = "NewPasscodeTextBox" };
    private readonly NoCopyPasswordTextBox _confirmation = new() { Name = "ConfirmPasscodeTextBox" };

    public string Current => _current.Text;
    public string Replacement => _replacement.Text;

    public PasscodeDialog(string title, bool current, bool create)
    {
        Text = title;
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        ShowInTaskbar = MinimizeBox = MaximizeBox = false;
        Font = new Font("Segoe UI", 9F);
        BackColor = Color.FromArgb(11, 52, 5);
        ForeColor = Color.FromArgb(207, 255, 161);
        int y = 16;
        void Field(string label, NoCopyPasswordTextBox box)
        {
            Controls.Add(new Label { Text = label, AutoSize = true, Location = new Point(16, y + 2) });
            box.SetBounds(158, y, 224, 24);
            Controls.Add(box);
            var visibility = box.VisibilityButton();
            visibility.SetBounds(390, y - 4, 72, 30);
            Controls.Add(visibility);
            y += 36;
        }
        if (current) Field("Master passcode", _current);
        if (create)
        {
            Field("New master passcode", _replacement);
            Field("Confirm passcode", _confirmation);
            Controls.Add(new Label { Text = "Use at least 8 characters. One passcode covers all apps.", AutoSize = true,
                Location = new Point(16, y) });
            y += 33;
        }
        var cancel = new SkinButton { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var ok = new SkinButton { Text = "Continue", GlowGreen = true, Name = "ContinueButton" };
        cancel.SetBounds(234, y, 108, 32);
        ok.SetBounds(350, y, 112, 32);
        ok.Click += (_, _) =>
        {
            if (current && Current.Length == 0 || create && (Replacement.Length < 8 || Replacement != _confirmation.Text))
            {
                ClearFields();
                MessageBox.Show(this, "Fill in the required fields. New passcodes must match and have at least 8 characters.", Text);
                return;
            }
            DialogResult = DialogResult.OK;
        };
        Controls.AddRange([cancel, ok]);
        CancelButton = cancel;
        AcceptButton = ok;
        ClientSize = new Size(480, y + 48);
    }

    public void ClearFields()
    {
        _current.Clear();
        _replacement.Clear();
        _confirmation.Clear();
    }
}
