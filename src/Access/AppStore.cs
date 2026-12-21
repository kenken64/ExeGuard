using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed record RegisteredApp(string TargetPath, string Sha256, int Minutes = 15)
{
    [JsonIgnore]
    public string Name => Path.GetFileName(TargetPath);

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(TargetPath) && Path.IsPathFullyQualified(TargetPath) &&
        TargetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        TargetPath.IndexOfAny(['*', '?', '"', '\0']) < 0 &&
        string.Equals(Path.GetFullPath(TargetPath), TargetPath, StringComparison.OrdinalIgnoreCase) &&
        Sha256 is { Length: 64 } && Sha256.All(char.IsAsciiHexDigit) && Minutes is >= 1 and <= 1440;

    public static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    public bool MatchesFile() => string.Equals(HashFile(TargetPath), Sha256, StringComparison.OrdinalIgnoreCase);
}

internal sealed record AppCatalog(int Version, string Salt, string PasswordHash, int Iterations, RegisteredApp[] Applications)
{
    private const int Rounds = 600_000;

    internal static AppCatalog Create(string passcode, RegisteredApp[] apps)
    {
        if (passcode.Length < 8) throw new ArgumentException("Use at least 8 characters for the master passcode.");
        var salt = RandomNumberGenerator.GetBytes(32);
        var hash = Rfc2898DeriveBytes.Pbkdf2(passcode, salt, Rounds, HashAlgorithmName.SHA256, 32);
        return new(2, Convert.ToBase64String(salt), Convert.ToBase64String(hash), Rounds, apps);
    }

    internal void Verify(string passcode)
    {
        var candidate = Rfc2898DeriveBytes.Pbkdf2(passcode, Convert.FromBase64String(Salt),
            Iterations, HashAlgorithmName.SHA256, 32);
        if (!CryptographicOperations.FixedTimeEquals(candidate, Convert.FromBase64String(PasswordHash)))
            throw new UnauthorizedAccessException("Incorrect master passcode.");
    }

    private static bool ValidKey(string? key) =>
        key != null && Convert.TryFromBase64String(key, stackalloc byte[32], out int used) && used == 32;

    internal bool IsValid() =>
        Version == 2 && Iterations == Rounds && ValidKey(Salt) && ValidKey(PasswordHash) &&
        Applications != null && Applications.All(app => app != null && app.IsValid()) &&
        Applications.Select(app => app.TargetPath).Distinct(StringComparer.OrdinalIgnoreCase).Count() == Applications.Length;

    internal RegisteredApp Find(string path) =>
        Applications.SingleOrDefault(a => string.Equals(a.TargetPath, path, StringComparison.OrdinalIgnoreCase))
        ?? throw new InvalidOperationException("This EXE is not registered. Refresh the application list.");
}

internal sealed class AppStore
{
    internal ActivityLog History { get; }
    private readonly string _folder;
    private readonly string _file;
    private const string Damaged = "The ExeGuard configuration is damaged or unsupported. Restore a valid config.json backup.";
    private const string Changed = "The registration list changed in another window. Refresh and try again.";

    public AppStore(string? folder = null)
    {
        _folder = folder ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ExeGuard");
        _file = Path.Combine(_folder, "config.json");
        History = new ActivityLog(Path.Combine(_folder, "activity.jsonl"));
    }

    public AppCatalog? Load()
    {
        try
        {
            using var stream = new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            using var json = JsonDocument.Parse(stream);
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException(Damaged);
            var catalog = root.Deserialize<AppCatalog>() ?? throw new InvalidDataException(Damaged);
            // v0.4.5 stored one EXE at the root. Keep its credentials and hash
            // without reading the locked EXE or rewriting anything on startup.
            if (!root.TryGetProperty("Version", out _) && !root.TryGetProperty("Applications", out _))
            {
                var existing = root.Deserialize<RegisteredApp>() ?? throw new InvalidDataException(Damaged);
                catalog = catalog with { Version = 2, Applications = [existing] };
            }
            if (!catalog.IsValid()) throw new InvalidDataException(Damaged);
            return catalog;
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        catch (JsonException ex) { throw new InvalidDataException(Damaged, ex); }
    }

    internal void CheckCurrent(AppCatalog? expected)
    {
        var current = Load();
        if (current == null && expected == null) return;
        if (current == null || expected == null || current.Salt != expected.Salt ||
            current.PasswordHash != expected.PasswordHash ||
            !current.Applications.SequenceEqual(expected.Applications))
            throw new InvalidOperationException(Changed);
    }

    internal void Save(AppCatalog? expected, AppCatalog updated)
    {
        if (!updated.IsValid()) throw new InvalidDataException(Damaged);
        Directory.CreateDirectory(_folder);
        // Serialize writers across the GUI and CLI, then replace the file atomically.
        using var writer = new FileStream(_file + ".lock", FileMode.OpenOrCreate,
            FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        CheckCurrent(expected);
        var temp = Path.Combine(_folder, Path.GetRandomFileName());
        try
        {
            File.WriteAllText(temp, JsonSerializer.Serialize(updated, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, _file, overwrite: true);
        }
        finally { File.Delete(temp); }
    }

    // Keep this handle until the target is locked again. A second GUI or
    // console must not end a different window's timer for the same path.
    internal FileStream Reserve(string target)
    {
        Directory.CreateDirectory(_folder);
        string id = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(target.ToUpperInvariant())));
        try
        {
            return new FileStream(Path.Combine(_folder, id + ".session"), FileMode.OpenOrCreate,
                FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (IOException ex)
        {
            throw new IOException($"{Path.GetFileName(target)} is busy. Finish its session in the other window first.", ex);
        }
    }
}
