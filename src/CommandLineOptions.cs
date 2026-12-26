namespace CloudflareAccessUpdater;

internal sealed record CommandLineOptions(string EnvPath, bool DryRun)
{
    public static CommandLineOptions Parse(string[] args)
    {
        var path = ".env";
        var dryRun = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dry-run") dryRun = true;
            else if (args[i] == "--env" && i + 1 < args.Length)
            {
                path = args[++i];
                if (!File.Exists(path)) throw new InvalidOperationException("Specified .env file was not found.");
            }
            else throw new InvalidOperationException("Unknown or incomplete argument. Use --help.");
        }

        return new CommandLineOptions(path, dryRun);
    }
}
