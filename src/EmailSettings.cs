using System.Net;
using System.Net.Mail;

namespace CloudflareAccessUpdater;

public sealed class EmailSettings
{
    private readonly string host;
    private readonly int port;
    private readonly bool startTls;
    private readonly NetworkCredential? credentials;
    private readonly MailAddress sender;
    private readonly MailAddressCollection recipients = new();

    public int StableChecks { get; }

    public EmailSettings(string host, int port, bool startTls, string? username, string? password,
        string from, string to, int stableChecks)
    {
        this.host = host;
        this.port = port;
        this.startTls = startTls;
        StableChecks = stableChecks;

        if (string.IsNullOrEmpty(username) != string.IsNullOrEmpty(password))
            throw new InvalidOperationException("Set both SMTP_USERNAME and SMTP_PASSWORD or leave both blank.");
        if (!string.IsNullOrEmpty(username))
            credentials = new NetworkCredential(username, password);

        try
        {
            sender = new MailAddress(from);
            recipients.Add(to);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("Check EMAIL_FROM and the comma-separated addresses in EMAIL_TO.");
        }
    }

    internal async Task SendAsync(string body, CancellationToken token)
    {
        using var message = new MailMessage
        {
            From = sender,
            Subject = "Public IP address changed",
            Body = body
        };
        foreach (var recipient in recipients)
            message.To.Add(recipient);

        using var smtp = new SmtpClient(host, port) { EnableSsl = startTls, Credentials = credentials };
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        await smtp.SendMailAsync(message, timeout.Token);
    }
}
