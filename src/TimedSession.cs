using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Ordinary launches use a private job so a short-lived launcher can hand off
// to its children. VALORANT is started separately by Riot Client.
internal sealed class TimedSession : IDisposable
{
    private readonly SafeFileHandle? _job;
    private readonly string? _riotTarget;
    private readonly DateTime _startUtc = DateTime.UtcNow;
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();
    private readonly TimeSpan _duration;
    private readonly int _initialPid;
    public TimeSpan Remaining => _duration - _elapsed.Elapsed;
    public bool StopRequested { get; private set; }
    public bool UsesRiotClient => _riotTarget != null;
    public string StartMessage => UsesRiotClient
        ? "Timed access started. Open VALORANT through Riot Client and click Play. Keep ExeGuard open."
        : $"Started PID {_initialPid}. Tracking this session and its child processes. Keep ExeGuard open.";

    public static bool IsValorant(string path) =>
        string.Equals(Path.GetFileName(path), "VALORANT-Win64-Shipping.exe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Path.GetFileName(path), "VALORANT.exe", StringComparison.OrdinalIgnoreCase);

    private TimedSession(TimeSpan duration, string? riotTarget = null, SafeFileHandle? job = null, int pid = 0)
    {
        _riotTarget = riotTarget;
        _job = job;
        _initialPid = pid;
        _duration = duration;
    }

    public static TimedSession Start(string path, TimeSpan duration)
    {
        // The existing Riot Client may already be running. Its lifetime is
        // unrelated to the user's access window. Never launch the game binary.
        if (IsValorant(path)) return new TimedSession(duration, riotTarget: path);

        var job = CreateJobObjectW(0, null);
        if (job.IsInvalid) throw WindowsError("create a timed session");
        try
        {
            return new TimedSession(duration, job: job, pid: Launch(path, job));
        }
        catch
        {
            job.Dispose();
            throw;
        }
    }

    public async Task<string> WaitAsync()
    {
        if (_riotTarget != null)
        {
            while (!StopRequested && Remaining > TimeSpan.Zero)
                await Task.Delay(200);
            string reason = StopRequested ? "Timed access stopped." : "Timed access expired.";
            return reason + " " + await StopNewGameAsync(_riotTarget);
        }

        while (HasProcesses())
        {
            if (StopRequested || Remaining <= TimeSpan.Zero)
            {
                bool expired = !StopRequested;
                if (expired) Stop();
                var wait = Stopwatch.StartNew();
                while (HasProcesses())
                {
                    if (wait.Elapsed >= TimeSpan.FromSeconds(10))
                        throw new TimeoutException("The session did not stop within 10 seconds. Check the running application.");
                    await Task.Delay(100);
                }
                return expired ? "Timed session expired. Session processes stopped." : "Session stopped.";
            }
            await Task.Delay(200);
        }
        return StopRequested ? "Session stopped." : "All session processes exited before expiry.";
    }

    public void Stop()
    {
        if (StopRequested) return;
        if (_job != null && !TerminateJobObject(_job, 1)) throw WindowsError("stop the timed session");
        StopRequested = true;
    }

    // Only the registered game started in this Windows session during this
    // access window is eligible. Leave Riot Client, Vanguard and older games
    // alone. Failure to inspect or stop a game must not prevent re-locking.
    private async Task<string> StopNewGameAsync(string path)
    {
        using var current = Process.GetCurrentProcess();
        bool stopped = false, uncertain = false;
        foreach (var game in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)))
        {
            using (game)
            {
                try
                {
                    if (game.SessionId != current.SessionId || game.StartTime.ToUniversalTime() < _startUtc)
                        continue;
                    var image = game.MainModule?.FileName;
                    if (image == null) { uncertain = true; continue; }
                    if (!string.Equals(image, path, StringComparison.OrdinalIgnoreCase)) continue;
                    game.Kill();
                    await game.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));
                    stopped = true;
                }
                catch (InvalidOperationException) when (game.HasExited) { }
                catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or TimeoutException)
                {
                    uncertain = true;
                }
            }
        }
        if (uncertain) return "WARNING: Windows could not confirm VALORANT closed. Close it manually. Re-locking only blocks new launches.";
        return stopped ? "VALORANT stopped." : "No new matching game process found.";
    }

    public void Dispose() => _job?.Dispose();

    private bool HasProcesses()
    {
        const int JobObjectBasicAccountingInformation = 1;
        if (!QueryInformationJobObject(_job!, JobObjectBasicAccountingInformation,
                out var info, Marshal.SizeOf<JobAccounting>(), 0))
            throw WindowsError("check the running application");
        return info.ActiveProcesses != 0;
    }

    private static int Launch(string path, SafeFileHandle job)
    {
        const int ExtendedStartupInfoPresent = 0x00080000;
        const int ProcThreadAttributeJobList = 0x0002000D;
        nint size = 0;
        // The first call measures the required native buffer.
        InitializeProcThreadAttributeList(0, 1, 0, ref size);
        if (size == 0) throw WindowsError("prepare process tracking");
        nint attributes = Marshal.AllocHGlobal(size);
        nint handleSlot = 0;
        bool initialized = false;
        try
        {
            initialized = InitializeProcThreadAttributeList(attributes, 1, 0, ref size);
            if (!initialized) throw WindowsError("initialize process tracking");
            handleSlot = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(handleSlot, job.DangerousGetHandle());
            if (!UpdateProcThreadAttribute(attributes, 0, ProcThreadAttributeJobList,
                    handleSlot, IntPtr.Size, 0, 0))
                throw WindowsError("attach the session to the application");

            var startup = new StartupInfoEx { Size = Marshal.SizeOf<StartupInfoEx>(), Attributes = attributes };
            var commandLine = new StringBuilder($"\"{path}\"");
            if (!CreateProcessW(path, commandLine, 0, 0, false, ExtendedStartupInfoPresent,
                    0, Path.GetDirectoryName(path), ref startup, out var process))
                throw WindowsError($"start {path}");

            // Monitoring and termination use the job. The original process
            // and thread handles are unnecessary once creation succeeds.
            CloseHandle(process.Thread);
            CloseHandle(process.Process);
            return process.ProcessId;
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(attributes);
            Marshal.FreeHGlobal(handleSlot);
            Marshal.FreeHGlobal(attributes);
            GC.KeepAlive(job);
        }
    }

    private static Win32Exception WindowsError(string operation)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, $"Could not {operation} (Windows error {code}). {new Win32Exception(code).Message}");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public int Size;
        public nint Reserved, Desktop, Title;
        public int X, Y, Width, Height, CharsX, CharsY, Fill, Flags;
        public short ShowWindow, ReservedSize;
        public nint ReservedData, Input, Output, Error, Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public nint Process, Thread;
        public int ProcessId, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobAccounting
    {
        public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
        public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern SafeFileHandle CreateJobObjectW(nint attributes, string? name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int kind, out JobAccounting info, int size, nint written);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(nint list, int count, int flags, ref nint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(nint list, int flags, nint attribute, nint value, nint size, nint previous, nint written);
    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(nint list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool CreateProcessW(string executable, StringBuilder commandLine, nint processAttributes,
        nint threadAttributes, bool inheritHandles, int flags, nint environment, string? directory,
        ref StartupInfoEx startupInfo, out ProcessInfo process);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(nint handle);
}
