using System.Security.Principal;
using System.Text.Json;

internal sealed record Activity(DateTimeOffset Time, string Path, string Action, string Account, string Details);

// Keep user actions in the user's own profile. The boot worker only writes
// inside its protected folder. Logging must never prevent a lock or timer.
internal sealed class ActivityLog(string file)
{
    internal static readonly ActivityLog Startup = new(Path.Combine(StartupLock.Folder, "startup.jsonl"));
    internal string? LastError { get; private set; }
    private const int MaxBytes = 1024 * 1024;

    internal void Write(string path, string action, string details = "")
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var record = new Activity(DateTimeOffset.UtcNow, path, action, identity.Name, details);
            byte[] line = JsonSerializer.SerializeToUtf8Bytes(record);
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    using var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read | FileShare.Delete);
                    if (stream.Length >= MaxBytes)
                    {
                        File.Move(file, file + ".1", overwrite: true);
                        continue;
                    }
                    stream.Write(line);
                    stream.WriteByte((byte)'\n');
                    LastError = null;
                    return;
                }
                catch (IOException) when (attempt < 4) { Thread.Sleep(15); }
            }
        }
        catch (Exception ex)
        {
            LastError = "Could not save activity history. " + ex.Message;
            Console.Error.WriteLine(LastError);
        }
    }

    internal IEnumerable<Activity> Read(string? path = null)
    {
        foreach (string name in new[] { file + ".1", file })
        {
            if (!File.Exists(name)) continue;
            using var reader = new StreamReader(new FileStream(name, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete));
            while (reader.ReadLine() is string line)
            {
                Activity? item;
                try { item = JsonSerializer.Deserialize<Activity>(line); }
                catch (JsonException) { continue; } // Truncated last record after power loss.
                if (item?.Path != null && (path == null || string.Equals(item.Path, path, StringComparison.OrdinalIgnoreCase)))
                    yield return item;
            }
        }
    }

    internal Activity[] History(string? path = null) => Read(path).Concat(Startup.Read(path))
        .OrderByDescending(item => item.Time).Take(1000).ToArray();
}
