using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// MVP: guarded launcher only. Direct EXE launches are NOT blocked.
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
    private static readonly string DataDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ExeGuard");
    private static readonly string ConfigFile = Path.Combine(DataDirectory, "config.json");

    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Length == 0) { Usage(); return 0; }
            switch (args[0].ToLowerInvariant())
            {
                case "register":
                    if (args.Length != 2) throw new ArgumentException("Usage: ExeGuard register <path-to-exe>");
                    Register(args[1]); return 0;
                case "status":
                    var status = Load();
                    Console.WriteLine($"Target: {status.TargetPath}\nExpected SHA-256: {status.Sha256}\nIntegrity: {(VerifyFile(status) ? "OK" : "MISMATCH / MISSING")}");
                    Console.WriteLine("Enforcement: launcher-only; direct execution is not blocked."); return 0;
                case "run":
                    if (args.Length != 2 || !int.TryParse(args[1], out int minutes) || minutes is < 1 or > 1440)
                        throw new ArgumentException("Usage: ExeGuard run <minutes: 1..1440>");
                    return await RunAsync(minutes);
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
        Console.WriteLine("Registered. IMPORTANT: this MVP does not prevent launching the target EXE directly.");
    }

    private static async Task<int> RunAsync(int minutes)
    {
        var config = Load();
        Console.Write("Passcode: ");
        string pass = ReadSecret();
        byte[] candidate = Rfc2898DeriveBytes.Pbkdf2(pass, Convert.FromBase64String(config.Salt), config.Iterations, HashAlgorithmName.SHA256, 32);
        if (!CryptographicOperations.FixedTimeEquals(candidate, Convert.FromBase64String(config.PasswordHash)))
            throw new UnauthorizedAccessException("Incorrect passcode.");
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
    private static void Usage() => Console.WriteLine("ExeGuard MVP (launcher-only)\n  ExeGuard register <path-to-exe>\n  ExeGuard status\n  ExeGuard run <minutes>\nWARNING: Direct EXE execution is not blocked; this is NOT an administrator-resistant lock.");
}
