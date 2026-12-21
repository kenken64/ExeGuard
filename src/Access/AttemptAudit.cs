using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Win32;

// Windows Security records denied execution even when ExeGuard is closed.
// Never subscribe to successful file reads, process arguments or keystrokes.
internal static class AttemptAudit
{
    private const string RegistryPath = @"SOFTWARE\ExeGuard\AttemptAudit";
    private static readonly Guid FileSystem = new("0cce921d-69ae-11d9-bed3-505054503030");
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly FileSystemAuditRule Rule = new(Users, FileSystemRights.ExecuteFile, AuditFlags.Failure);
    private sealed record Monitor(StartupTarget Target, bool AddedRule);

    internal static bool Configured(string path)
    {
        using var settings = Registry.LocalMachine.OpenSubKey(RegistryPath);
        return settings?.GetValue(StartupLock.Key(path)) is string;
    }

    private static bool HasRule(FileSecurity acl) => acl.GetAuditRules(true, true, typeof(SecurityIdentifier))
        .Cast<FileSystemAuditRule>().Any(r => r.IdentityReference.Equals(Users) &&
            r.AuditFlags.HasFlag(AuditFlags.Failure) && r.FileSystemRights.HasFlag(FileSystemRights.ExecuteFile));

    private static bool FailurePolicy()
    {
        var category = FileSystem;
        if (!AuditQuerySystemPolicy(ref category, 1, out var buffer))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return (Marshal.ReadInt32(buffer, Marshal.SizeOf<Guid>()) & 2) != 0; }
        finally { AuditFree(buffer); }
    }

    internal static bool Active(string path) => StartupLock.MatchesTarget(path) && FailurePolicy() &&
        HasRule(new FileInfo(path).GetAccessControl(AccessControlSections.Audit));

    internal static void Enable(string path)
    {
        if (!PermissionHelper.IsElevated() || !StartupLock.MatchesTarget(path))
            throw new UnauthorizedAccessException("Lock and verify the registered file before enabling monitoring.");
        var target = StartupTarget.Capture(path);
        var file = new FileInfo(path);
        var acl = file.GetAccessControl(AccessControlSections.Audit);
        if (!FailurePolicy())
        {
            var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "auditpol.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true,
                ArgumentList = { "/set", $"/subcategory:{FileSystem:B}", "/failure:enable" }
            };
            using var change = Process.Start(info) ?? throw new IOException("Windows auditing is unavailable.");
            change.WaitForExit();
            if (change.ExitCode != 0 || !FailurePolicy())
                throw new InvalidOperationException("Windows did not enable File System failure auditing.");
        }
        using var settings = Registry.LocalMachine.CreateSubKey(RegistryPath);
        string key = StartupLock.Key(path);
        var current = settings.GetValue(key) as string;
        var saved = current == null ? null : JsonSerializer.Deserialize<Monitor>(current);
        bool add = !HasRule(acl);
        if (add)
        {
            acl.AddAuditRule(Rule);
            file.SetAccessControl(acl);
        }
        if (!Active(path)) throw new IOException("Windows did not confirm the audit rule.");
        settings.SetValue(key, JsonSerializer.Serialize(new Monitor(target,
            add || (saved?.Target == target && saved.AddedRule))));
    }

    internal static void Disable(string path)
    {
        using var settings = Registry.LocalMachine.OpenSubKey(RegistryPath, writable: true);
        string key = StartupLock.Key(path);
        if (settings?.GetValue(key) is not string value) return;
        var saved = JsonSerializer.Deserialize<Monitor>(value);
        // Leave pre-existing rules and the machine audit policy intact.
        if (saved is { AddedRule: true } && File.Exists(path) && StartupTarget.Capture(path) == saved.Target)
        {
            var file = new FileInfo(path);
            var acl = file.GetAccessControl(AccessControlSections.Audit);
            if (acl.RemoveAuditRule(Rule)) file.SetAccessControl(acl);
        }
        settings.DeleteValue(key, false);
    }

    internal static void Uninstall()
    {
        using var settings = Registry.LocalMachine.OpenSubKey(RegistryPath);
        if (settings == null) return;
        foreach (var key in settings.GetValueNames())
            if (settings.GetValue(key) is string value && JsonSerializer.Deserialize<Monitor>(value) is { } saved)
                Disable(saved.Target.TargetPath);
        Registry.LocalMachine.DeleteSubKey(RegistryPath, false);
    }

    internal static Activity? ParseDenied(string xml, string path)
    {
        var root = XElement.Parse(xml);
        var ns = root.Name.Namespace;
        var system = root.Element(ns + "System");
        var fields = root.Element(ns + "EventData")?.Elements(ns + "Data");
        string? Field(string key) => fields?.FirstOrDefault(f => (string?)f.Attribute("Name") == key)?.Value;
        static ulong Mask(string? text) => text?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true &&
            ulong.TryParse(text.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var number) ? number : 0;
        if (system?.Element(ns + "EventID")?.Value != "4656" ||
            (Mask(system.Element(ns + "Keywords")?.Value) & 0x10000000000000) == 0 ||
            Field("ObjectType") != "File" || (Mask(Field("AccessMask")) & 0x20) == 0 ||
            !string.Equals(Field("ObjectName"), path, StringComparison.OrdinalIgnoreCase) ||
            !DateTimeOffset.TryParse((string?)system.Element(ns + "TimeCreated")?.Attribute("SystemTime"),
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) return null;
        string account = $@"{Field("SubjectDomainName")}\{Field("SubjectUserName")}".Trim('\\');
        string source = Path.GetFileName(Field("ProcessName")) ?? "Unknown process";
        return new Activity(time, path, "Execution denied", account,
            $"{source} · Security 4656 · Record {system.Element(ns + "EventRecordID")?.Value}");
    }

    internal static Activity[] Read(string path)
    {
        if (!PermissionHelper.IsElevated() || !StartupLock.Enrolled(path))
            throw new UnauthorizedAccessException("An administrator must open blocked attempts for an enrolled EXE.");
        const string filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4656 and band(Keywords,4503599627370496)]]";
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, filter) { ReverseDirection = true });
        var records = new List<Activity>();
        for (int scanned = 0; scanned < 10000 && records.Count < 500; scanned++)
        {
            using var record = reader.ReadEvent();
            if (record == null) break;
            if (ParseDenied(record.ToXml(), path) is { } entry) records.Add(entry);
        }
        return records.ToArray();
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out nint buffer);
    [DllImport("advapi32.dll")]
    private static extern void AuditFree(nint buffer);
}
