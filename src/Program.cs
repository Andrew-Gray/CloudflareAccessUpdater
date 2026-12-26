namespace CloudflareAccessUpdater;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("CloudflareAccessUpdater [--env PATH] [--dry-run]\nReads .env from the working directory. --dry-run performs one read-only check.");
            return 0;
        }

        using var shutdown = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; shutdown.Cancel(); };
        using var term = OperatingSystem.IsLinux()
            ? System.Runtime.InteropServices.PosixSignalRegistration.Create(
                System.Runtime.InteropServices.PosixSignal.SIGTERM, ctx => { ctx.Cancel = true; shutdown.Cancel(); })
            : null;
        try
        {
            var options = CommandLineOptions.Parse(args);
            var config = Config.Load(options.EnvPath);
            var runOnce = options.DryRun || config.IntervalSeconds == 0;

            using var discovery = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
                { Timeout = TimeSpan.FromSeconds(12) };
            using var api = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
                { Timeout = TimeSpan.FromSeconds(30) };

            do
            {
                try
                {
                    await Updater.RunAsync(config, discovery, api, options.DryRun, Log, shutdown.Token);
                }
                catch (Exception ex) when (!shutdown.IsCancellationRequested)
                {
                    Log("ERROR: " + SafeMessage(ex, config.Token));
                    if (runOnce) return 1;
                }
                if (runOnce) break;
                await Task.Delay(TimeSpan.FromSeconds(config.IntervalSeconds), shutdown.Token);
            } while (!shutdown.IsCancellationRequested);
            return 0;
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { return 0; }
        catch (Exception ex)
        {
            Log("ERROR: " + (ex is InvalidOperationException ? ex.Message : ex.GetType().Name));
            return 1;
        }
    }

    private static string SafeMessage(Exception e, string token) =>
        (e is InvalidOperationException or HttpRequestException ? e.Message : e.GetType().Name)
            .Replace(token, "[REDACTED]", StringComparison.Ordinal);

    private static void Log(string message) => Console.WriteLine($"[{DateTimeOffset.UtcNow:O}] {message}");
}
