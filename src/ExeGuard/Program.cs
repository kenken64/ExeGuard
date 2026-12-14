using System.ComponentModel;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

// MVP: guarded launcher + NTFS execute-permission lock. Direct EXE launches are
// blocked for standard Users only while the target is locked (explicit Deny RX
// ACE); owners/admins can still change ACLs, and copies of the file elsewhere
// are unaffected. Permission changes require Windows elevation (UAC): if this
// process is not elevated, a hidden elevated helper is relaunched and Windows
// itself prompts for the admin credentials/consent - the password is never
// seen, collected, or stored by ExeGuard.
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
    private static readonly string DataDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ExeGuard");
    private static readonly string ConfigFile = Path.Combine(DataDirectory, "config.json");

    private static async Task<int> Main(string[] args)
    {
        try
        {
            // Hidden elevated-helper mode (see PermissionHelper.Set).
            if (args.Length >= 3 && args[0] == "--internal-acl")
            {
                if (!PermissionHelper.IsValidInternalMode(args[1])) return 2;
                return PermissionHelper.RunInternal(args[1] == "allow", args[2]);
            }

            if (args.Length == 0) { Usage(); return 0; }
            switch (args[0].ToLowerInvariant())
            {
                case "register":
                    if (args.Length != 2) throw new ArgumentException("Usage: ExeGuard register <path-to-exe>");
                    Register(args[1]); return 0;
                case "status":
                    var status = Load();
                    string integrity;
                    try { integrity = VerifyFile(status) ? "OK" : "MISMATCH / MISSING"; }
                    catch (UnauthorizedAccessException) { integrity = "UNKNOWN (locked: cannot read file to hash it; ExeGuard verifies after granting access at Run)"; }
                    catch (Exception ex) { integrity = "UNKNOWN (" + ex.Message + ")"; }
                    Console.WriteLine($"Target: {status.TargetPath}\nExpected SHA-256: {status.Sha256}\nIntegrity: {integrity}");
                    Console.WriteLine($"Execute permission: {PermissionHelper.GetState(status.TargetPath)}");
                    Console.WriteLine("Enforcement: passcode+hash checked by ExeGuard; execute permission locked for Users while not in an ExeGuard session. Owners/admins can still change ACLs."); return 0;
                case "run":
                    if (args.Length != 2 || !int.TryParse(args[1], out int minutes) || minutes is < 1 or > 1440)
                        throw new ArgumentException("Usage: ExeGuard run <minutes: 1..1440>");
                    return await RunAsync(minutes);
                case "allow":
                    if (args.Length != 2) throw new ArgumentException("Usage: ExeGuard allow <path-to-exe>  (grants execute to Users; Windows admin prompt required)");
                    bool allowedOk = PermissionHelper.Set(args[1], allowExecute: true);
                    Console.WriteLine(allowedOk
                        ? $"Execute permission granted for Users: {args[1]}"
                        : $"FAILED to grant execute permission (elevation declined/failed). State: {PermissionHelper.GetState(args[1])}");
                    return allowedOk ? 0 : 1;
                case "deny":
                    if (args.Length != 2) throw new ArgumentException("Usage: ExeGuard deny <path-to-exe>  (revokes execute for Users; Windows admin prompt required)");
                    bool deniedOk = PermissionHelper.Set(args[1], allowExecute: false);
                    Console.WriteLine(deniedOk
                        ? $"Execute permission revoked for Users (locked): {args[1]}"
                        : $"FAILED to revoke execute permission (elevation declined/failed). State: {PermissionHelper.GetState(args[1])}");
                    return deniedOk ? 0 : 1;
                default: Usage(); return 2;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine("Error: " + ex.Message); return 1; }
    }

    private static void Register(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath) || !fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Select an existing .exe file.");
        if (PermissionHelper.GetState(fullPath).StartsWith("Locked", StringComparison.Ordinal))
            throw new InvalidOperationException("Target is currently locked (read/execute denied for Users), so ExeGuard cannot read it to hash it. Unlock first with 'ExeGuard run <minutes>' using the existing passcode, or an administrator can run 'ExeGuard allow \"<path>\"' (Windows admin prompt).");
        Console.Write("New passcode (at least 8 characters): ");
        string pass = ReadSecret();
        if (pass.Length < 8) throw new ArgumentException("Passcode must be at least 8 characters.");
        Console.Write("Confirm passcode: ");
        if (pass != ReadSecret()) throw new ArgumentException("Passcodes do not match.");
        var salt = RandomNumberGenerator.GetBytes(32);
        var config = new Configuration
        {
            TargetPath = fullPath,
            Sha256 = HashFile(fullPath),
            Salt = Convert.ToBase64String(salt),
            PasswordHash = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(pass, salt, 600_000, HashAlgorithmName.SHA256, 32))
        };
        Directory.CreateDirectory(DataDirectory);
        File.WriteAllText(ConfigFile, JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("Registered. Now revoking execute permission for Users (Windows admin prompt may appear)...");
        bool locked = PermissionHelper.Set(fullPath, allowExecute: false);
        Console.WriteLine(locked
            ? $"Locked: execute permission revoked. State: {PermissionHelper.GetState(fullPath)}"
            : $"WARNING: Registered, but execute permission was NOT revoked (elevation declined/failed). The target can still be run directly. State: {PermissionHelper.GetState(fullPath)}");
        Console.WriteLine("IMPORTANT: owners/admins can still change ACLs, and a copy of the EXE elsewhere is unaffected.");
    }

    private static async Task<int> RunAsync(int minutes)
    {
        var config = Load();
        Console.Write("Passcode: ");
        string pass = ReadSecret();
        byte[] candidate = Rfc2898DeriveBytes.Pbkdf2(pass, Convert.FromBase64String(config.Salt), config.Iterations, HashAlgorithmName.SHA256, 32);
        if (!CryptographicOperations.FixedTimeEquals(candidate, Convert.FromBase64String(config.PasswordHash)))
            throw new UnauthorizedAccessException("Incorrect passcode.");
        // Grant first (after passcode check): while locked, Users have no read
        // access either, so the SHA-256 check can only run after granting.
        Console.WriteLine("Granting execute permission (Windows admin prompt may appear)...");
        if (!PermissionHelper.Set(config.TargetPath, allowExecute: true))
            throw new InvalidOperationException("Could not grant execute permission (Windows admin elevation declined/failed). Refusing launch.");

        try
        {
            if (!VerifyFile(config)) throw new InvalidOperationException("Executable hash mismatch or file missing. Refusing launch.");
            var startInfo = new ProcessStartInfo(config.TargetPath) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(config.TargetPath)! };
            using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Process failed to start.");
            Console.WriteLine($"Started PID {process.Id}. Expiry in {minutes} minute(s). Keep this console open.");
            var exited = process.WaitForExitAsync();
            var expired = Task.Delay(TimeSpan.FromMinutes(minutes));
            if (await Task.WhenAny(exited, expired) == expired)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                Console.WriteLine("Unlock expired. Termination requested.");
            }
            else Console.WriteLine("Target exited before expiry.");
        }
        finally
        {
            Console.WriteLine("Revoking execute permission (Windows admin prompt may appear)...");
            bool revoked = PermissionHelper.Set(config.TargetPath, allowExecute: false);
            Console.WriteLine(revoked
                ? "Locked again: execute permission revoked for Users."
                : $"WARNING: could NOT revoke execute permission (elevation declined/failed) - target is still allowed. State: {PermissionHelper.GetState(config.TargetPath)} Run: ExeGuard deny \"{config.TargetPath}\"");
        }
        return 0;
    }

    private static Configuration Load() => File.Exists(ConfigFile)
        ? JsonSerializer.Deserialize<Configuration>(File.ReadAllText(ConfigFile)) ?? throw new InvalidDataException("Invalid configuration.")
        : throw new FileNotFoundException("No registered executable. Run: ExeGuard register <path-to-exe>");
    private static bool VerifyFile(Configuration c) => File.Exists(c.TargetPath) && string.Equals(HashFile(c.TargetPath), c.Sha256, StringComparison.OrdinalIgnoreCase);
    private static string HashFile(string path) { using var stream = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(stream)); }
    private static string ReadSecret()
    {
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return sb.ToString(); }
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
    }
    private static void Usage() => Console.WriteLine("ExeGuard MVP (passcode + hash + NTFS execute-permission lock)\n  ExeGuard register <path-to-exe>\n  ExeGuard status\n  ExeGuard run <minutes: 1..1440>\n  ExeGuard allow <path-to-exe>   (grant execute to Users; Windows admin prompt)\n  ExeGuard deny <path-to-exe>    (revoke execute for Users; Windows admin prompt)\nWARNING: While locked, standard Users cannot execute the target; owners/admins can still change ACLs. This is NOT an administrator-resistant lock.");
}
