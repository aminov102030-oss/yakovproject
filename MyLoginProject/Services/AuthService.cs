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
    /// השוואת מחרוזות בזמן קבוע למניעת Timing Attacks על קודי אימות.
    /// </summary>
    public bool FixedTimeCodeEquals(string? storedCode, string? providedCode)
    {
        if (string.IsNullOrEmpty(storedCode) || string.IsNullOrEmpty(providedCode))
            return false;

        byte[] a = Encoding.UTF8.GetBytes(storedCode.Trim());
        byte[] b = Encoding.UTF8.GetBytes(providedCode.Trim());
        return CryptographicOperations.FixedTimeEquals(a, b);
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
    /// תיעוד ניסיון כושל ונעילת החשבון ל-15 דקות לאחר 5 כישלונות (משותף ל-Web ול-Socket).
    /// </summary>
    public async Task RecordFailedAttemptAsync(NpgsqlConnection connection, int userId, int currentAttempts, bool invalidateCode)
    {
        using var cmd = BuildRecordFailureCommand(connection, userId, currentAttempts, invalidateCode);
        await cmd.ExecuteNonQueryAsync();
    }

    public void RecordFailedAttempt(NpgsqlConnection connection, int userId, int currentAttempts, bool invalidateCode)
    {
        using var cmd = BuildRecordFailureCommand(connection, userId, currentAttempts, invalidateCode);
        cmd.ExecuteNonQuery();
    }

    private static NpgsqlCommand BuildRecordFailureCommand(NpgsqlConnection connection, int userId, int currentAttempts, bool invalidateCode)
    {
        int nextAttempts = currentAttempts + 1;
        bool shouldLock = nextAttempts >= MaxFailedAttempts;

        var cmd = connection.CreateCommand();
        if (shouldLock)
        {
            cmd.CommandText = invalidateCode
                ? @"UPDATE Users SET FailedAttempts = 0, LockedUntil = @lockedUntil, VerificationCode = NULL, CodeExpiresAt = NULL WHERE Id = @id;"
                : @"UPDATE Users SET FailedAttempts = 0, LockedUntil = @lockedUntil WHERE Id = @id;";
            cmd.Parameters.AddWithValue("@lockedUntil", DateTimeOffset.UtcNow.Add(LockoutDuration));
        }
        else
        {
            cmd.CommandText = "UPDATE Users SET FailedAttempts = @attempts WHERE Id = @id;";
            cmd.Parameters.AddWithValue("@attempts", nextAttempts);
        }
        cmd.Parameters.AddWithValue("@id", userId);
        return cmd;
    }

    public async Task<bool> SendEmailAsync(string toEmail, string code, string subjectTitle, string purposeTitle)
    {
        try
        {
            var smtpEmail = _config["BrevoEmail"];
            var smtpKey = _config["BrevoApiKey"];

            if (string.IsNullOrEmpty(smtpEmail) || string.IsNullOrEmpty(smtpKey))
            {
                Console.WriteLine("[BREVO ERROR]: SMTP Credentials are missing in configuration.");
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
                From = new MailAddress("aminov102030@gmail.com", "OSI Simulator"),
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
