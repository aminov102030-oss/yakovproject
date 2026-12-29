using System.Net;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using BCrypt.Net;
using Npgsql;

namespace MyLoginProject.Services;

/// <summary>
/// שירותי הצפנת סיסמאות, הפקת קודים קריפטוגרפיים, אימות קלט ושליחת מיילים.
/// </summary>
public class AuthService
{
    private readonly IConfiguration _config;
    private readonly SemaphoreSlim[] _emailSendStripes = Enumerable.Range(0, 256)
        .Select(_ => new SemaphoreSlim(1, 1))
        .ToArray();

    private static readonly Regex EmailRegex = new(
        @"^[^@\s]+@[^@\s]+\.[^@\s]+$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex FullnameRegex = new(
        @"^[\p{L}\p{N}\s\-'.]{2,60}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(200));

    public AuthService(IConfiguration config)
    {
        _config = config;
    }

    public string HashPassword(string password)
    {
        return BCrypt.Net.BCrypt.HashPassword(password, workFactor: 11);
    }

    public bool VerifyPassword(string password, string hashedPassword)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hashedPassword))
            return false;

        if (!hashedPassword.StartsWith("$2a$") && !hashedPassword.StartsWith("$2b$") &&
            !hashedPassword.StartsWith("$2y$") && !hashedPassword.StartsWith("$2x$"))
        {
            return false;
        }

        try
        {
            return BCrypt.Net.BCrypt.Verify(password, hashedPassword);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// יצירת קוד אימות בן 6 ספרות באמצעות מחולל אקראיות קריפטוגרפי.
    /// </summary>
    public string GenerateVerificationCode()
    {
        return RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
    }

    /// <summary>
    /// יצירת טוקן חד-פעמי מאובטח (256-bit) להשלמת איפוס סיסמה.
    /// </summary>
    public string GenerateResetToken()
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }

    public bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 254)
            return false;

        try { return EmailRegex.IsMatch(email.Trim()); }
        catch { return false; }
    }

    public bool IsValidFullname(string? fullname)
    {
        if (string.IsNullOrWhiteSpace(fullname))
            return false;

        try { return FullnameRegex.IsMatch(fullname.Trim()); }
        catch { return false; }
    }

    public bool IsStrongPassword(string? password)
    {
        return !string.IsNullOrEmpty(password) && password.Length >= 8 && password.Length <= 128;
    }

    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    /// <summary>
    /// מנעול סדרתי לפי כתובת אימייל (Striped SemaphoreSlim) כדי למנוע שליחת מיילים מקבילים לאותו משתמש.
    /// </summary>
    public async Task<IDisposable> AcquireEmailSendLockAsync(string cleanEmail, CancellationToken ct = default)
    {
        byte stripe = SHA256.HashData(Encoding.UTF8.GetBytes(cleanEmail))[0];
        SemaphoreSlim sem = _emailSendStripes[stripe];
        await sem.WaitAsync(ct);
        return new SemaphoreReleaser(sem);
    }

    private sealed class SemaphoreReleaser : IDisposable
    {
        private SemaphoreSlim? _sem;
        public SemaphoreReleaser(SemaphoreSlim sem) => _sem = sem;
        public void Dispose() => Interlocked.Exchange(ref _sem, null)?.Release();
    }

    /// <summary>
    /// קידום אטומי של מונה ניסיונות כושלים במסד הנתונים (מניעת Race Condition בבקשות מקבילות)
    /// ונעילת החשבון ל-15 דקות לאחר 5 כישלונות.
    /// </summary>
    public async Task<bool> RecordFailedAttemptAtomicAsync(NpgsqlConnection connection, int userId, bool invalidateCode)
    {
        using var cmd = BuildAtomicRecordFailureCommand(connection, userId, invalidateCode);
        var result = await cmd.ExecuteScalarAsync();
        return result is true;
    }

    public bool RecordFailedAttemptAtomic(NpgsqlConnection connection, int userId, bool invalidateCode)
    {
        using var cmd = BuildAtomicRecordFailureCommand(connection, userId, invalidateCode);
        var result = cmd.ExecuteScalar();
        return result is true;
    }

    private static NpgsqlCommand BuildAtomicRecordFailureCommand(NpgsqlConnection connection, int userId, bool invalidateCode)
    {
        var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            UPDATE Users
            SET FailedAttempts = CASE WHEN FailedAttempts + 1 >= @maxAttempts THEN 0 ELSE FailedAttempts + 1 END,
                LockedUntil = CASE WHEN FailedAttempts + 1 >= @maxAttempts THEN @lockedUntil ELSE LockedUntil END,
                VerificationCode = CASE WHEN @invalidateCode = TRUE AND FailedAttempts + 1 >= @maxAttempts THEN NULL ELSE VerificationCode END,
                CodePurpose = CASE WHEN @invalidateCode = TRUE AND FailedAttempts + 1 >= @maxAttempts THEN NULL ELSE CodePurpose END,
                CodeExpiresAt = CASE WHEN @invalidateCode = TRUE AND FailedAttempts + 1 >= @maxAttempts THEN NULL ELSE CodeExpiresAt END
            WHERE Id = @id AND (LockedUntil IS NULL OR LockedUntil <= NOW())
            RETURNING (LockedUntil IS NOT NULL AND LockedUntil > NOW());
        ";
        cmd.Parameters.AddWithValue("@maxAttempts", MaxFailedAttempts);
        cmd.Parameters.AddWithValue("@lockedUntil", DateTimeOffset.UtcNow.Add(LockoutDuration));
        cmd.Parameters.AddWithValue("@invalidateCode", invalidateCode);
        cmd.Parameters.AddWithValue("@id", userId);
        return cmd;
    }

    public async Task<bool> SendEmailAsync(string toEmail, string code, string subjectTitle, string purposeTitle)
    {
        try
        {
            var smtpEmail = _config["BrevoEmail"];
            var smtpKey = _config["BrevoApiKey"];
            var fromEmail = _config["BrevoFromEmail"] ?? _config["InitialAdminEmail"];

            if (string.IsNullOrEmpty(smtpEmail) || string.IsNullOrEmpty(smtpKey) || string.IsNullOrEmpty(fromEmail))
            {
                Console.WriteLine("[BREVO ERROR]: SMTP Credentials or BrevoFromEmail are missing in configuration.");
                return false;
            }

            using var smtpClient = new SmtpClient("smtp-relay.brevo.com", 587)
            {
                Credentials = new NetworkCredential(smtpEmail, smtpKey),
                EnableSsl = true,
                DeliveryMethod = SmtpDeliveryMethod.Network,
                UseDefaultCredentials = false,
                Timeout = 10000
            };

            using var mailMessage = new MailMessage
            {
                From = new MailAddress(fromEmail, "OSI Simulator"),
                Subject = $"{subjectTitle} - OSI Simulator",
                Body = $@"
                    <div dir='rtl' style='font-family: Arial, sans-serif; padding: 25px; border: 1px solid #e0e0e0; border-radius: 12px; max-width: 500px; margin: 0 auto; box-shadow: 0 4px 10px rgba(0,0,0,0.05);'>
                        <h2 style='color: #4f46e5; text-align: center; margin-top: 0;'>OSI Simulator</h2>
                        <h3 style='color: #333;'>שלום,</h3>
                        <p style='font-size: 16px; color: #555;'>קוד האימות שלך עבור {purposeTitle} הוא (בתוקף ל-10 דקות):</p>
                        <div style='background: #f4f4f9; text-align: center; padding: 15px 25px; border-radius: 8px; margin: 15px 0;'>
                            <span style='font-size: 32px; font-weight: bold; letter-spacing: 6px; color: #4f46e5;'>{code}</span>
                        </div>
                        <p style='color: #888; font-size: 13px; text-align: center;'>אם לא ביצעת פעולה זו, ניתן להתעלם מהודעה זו בבטחה.</p>
                    </div>",
                IsBodyHtml = true
            };

            mailMessage.To.Add(toEmail);
            await smtpClient.SendMailAsync(mailMessage);
            Console.WriteLine($"[BREVO SUCCESS] Verification email sent for {purposeTitle}.");
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[BREVO ERROR]: Failed to send email ({ex.GetType().Name}).");
            return false;
        }
    }
}
