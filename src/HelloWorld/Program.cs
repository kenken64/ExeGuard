// Test target for ExeGuard: register this EXE, then `ExeGuard run <minutes>`.
// It stays alive (printing a tick every 5 seconds) until ExeGuard terminates
// the process tree at expiry, or you close its console window.
internal static class Program
{
    private static async Task<int> Main()
    {
        Console.WriteLine("Hello, World!");
        Console.WriteLine($"HelloWorld test process running (PID {Environment.ProcessId}).");
        Console.WriteLine("Close this window, or let ExeGuard terminate it at expiry.");
        Console.Out.Flush();
        for (int tick = 1; ; tick++)
        {
            await Task.Delay(TimeSpan.FromSeconds(5));
            Console.WriteLine($"Hello, World! tick {tick} at {DateTime.Now:HH:mm:ss} (PID {Environment.ProcessId})");
            Console.Out.Flush();
        }
    }
}
