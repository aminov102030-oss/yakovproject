using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Npgsql;
using MyLoginProject.Data;
using MyLoginProject.Models;
using MyLoginProject.Services;

namespace MyLoginProject.Endpoints;

public static class AuthEndpoints
{
    private const string PurposeRegister = "REGISTER";
    private const string PurposeResetPassword = "RESET_PASSWORD";
    private const string PurposeResetConfirmed = "RESET_CONFIRMED";

    private static readonly TimeSpan CodeValidity = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan ResendCooldown = TimeSpan.FromSeconds(60);

    public static void MapAuthEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/auth").RequireRateLimiting("auth");

        // 1. הרשמת משתמש לקוח (מתואמת אטומית למניעת שליחה כפולה במקביל + Rollback בכשל מייל)
        group.MapPost("/register", async (RegisterRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (!auth.IsValidFullname(req.Fullname))
                return Results.BadRequest(new { success = false, message = "שם מלא חייב להכיל 2-60 תווים תקינים בלבד (ללא תווים מיוחדים)." });

            if (!auth.IsValidEmail(req.Email))
                return Results.BadRequest(new { success = false, message = "כתובת אימייל אינה תקינה." });

            if (!auth.IsStrongPassword(req.Password))
                return Results.BadRequest(new { success = false, message = "הסיסמה חייבת להכיל לפחות 8 תווים." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string cleanFullname = req.Fullname.Trim();
            string passwordHash = auth.HashPassword(req.Password);
            string code = auth.GenerateVerificationCode();

            try
            {
                using var emailLock = await auth.AcquireEmailSendLockAsync(cleanEmail);
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                DateTimeOffset now = DateTimeOffset.UtcNow;
                DateTimeOffset cooldownCutoff = now.Subtract(ResendCooldown);

                // שמירה ושריון זמן השליחה בפעולה אטומית אחת למניעת שני קודים במקביל
                var upsertCmd = connection.CreateCommand();
                upsertCmd.CommandText = @"
                    INSERT INTO Users (Fullname, Email, Password, IsVerified, VerificationCode, CodePurpose, Role, FailedAttempts, LockedUntil, CodeExpiresAt, LastCodeSentAt) 
                    VALUES (@fullname, @email, @password, FALSE, @code, @purpose, 'User', 0, NULL, @expiresAt, @now)
                    ON CONFLICT (Email) DO UPDATE 
                    SET Fullname = @fullname, Password = @password, IsVerified = FALSE,
                        VerificationCode = @code, CodePurpose = @purpose,
                        Role = 'User', FailedAttempts = 0, LockedUntil = NULL, CodeExpiresAt = @expiresAt, LastCodeSentAt = @now
                    WHERE Users.IsVerified = FALSE
                      AND (Users.LockedUntil IS NULL OR Users.LockedUntil <= NOW())
                      AND (Users.LastCodeSentAt IS NULL OR Users.LastCodeSentAt <= @cooldownCutoff)
                    RETURNING Id;
                ";
                upsertCmd.Parameters.AddWithValue("@fullname", cleanFullname);
                upsertCmd.Parameters.AddWithValue("@email", cleanEmail);
                upsertCmd.Parameters.AddWithValue("@password", passwordHash);
                upsertCmd.Parameters.AddWithValue("@code", code);
                upsertCmd.Parameters.AddWithValue("@purpose", PurposeRegister);
                upsertCmd.Parameters.AddWithValue("@expiresAt", now.Add(CodeValidity));
                upsertCmd.Parameters.AddWithValue("@now", now);
                upsertCmd.Parameters.AddWithValue("@cooldownCutoff", cooldownCutoff);

                var reservedId = await upsertCmd.ExecuteScalarAsync();
                if (reservedId == null)
                {
                    var inspectCmd = connection.CreateCommand();
                    inspectCmd.CommandText = "SELECT IsVerified, LockedUntil FROM Users WHERE LOWER(TRIM(Email)) = @email;";
                    inspectCmd.Parameters.AddWithValue("@email", cleanEmail);

                    using var reader = await inspectCmd.ExecuteReaderAsync();
                    if (await reader.ReadAsync())
                    {
                        bool isVerified = !reader.IsDBNull(0) && reader.GetBoolean(0);
                        if (isVerified)
                            return Results.BadRequest(new { success = false, message = "כתובת האימייל כבר קיימת ומאומתת במערכת." });

                        if (!reader.IsDBNull(1) && reader.GetFieldValue<DateTimeOffset>(1) > DateTimeOffset.UtcNow)
                            return Results.Json(new { success = false, message = "החשבון נעול זמנית עקב ניסיונות כושלים. נסה שוב בעוד 15 דקות." }, statusCode: 429);
                    }

                    return Results.Json(new { success = false, message = "נא להמתין כדקה לפני שליחת קוד חדש." }, statusCode: 429);
                }

                bool sent = await auth.SendEmailAsync(cleanEmail, code, "קוד אימות להרשמה", "הפעלת החשבון");
                if (!sent)
                {
                    await RollbackCodeSendAsync(connection, cleanEmail, code);
                    return Results.Json(new { success = false, message = "שגיאה בשליחת מייל האימות. בדוק את הגדרות השרת ונסה שוב." }, statusCode: 502);
                }

                return Results.Ok(new { success = true, message = "קוד אימות בן 6 ספרות נשלח למייל שלך (בתוקף ל-10 דקות)." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת זמנית בתהליך ההרשמה." }, statusCode: 500);
            }
        });

        // 2. אימות אטומי וחד-פעמי של קוד הרשמה (CodePurpose = REGISTER)
        group.MapPost("/verify-registration", async (VerifyRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Code))
                return Results.BadRequest(new { success = false, message = "נא למלא את כל השדות." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string cleanCode = req.Code.Trim();

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                // צריכה אטומית: רק בקשה אחת יכולה לצרוך את הקוד בהצלחה
                var atomicCmd = connection.CreateCommand();
                atomicCmd.CommandText = @"
                    UPDATE Users
                    SET IsVerified = TRUE,
                        VerificationCode = NULL,
                        CodePurpose = NULL,
                        CodeExpiresAt = NULL,
                        FailedAttempts = 0,
                        LockedUntil = NULL
                    WHERE LOWER(TRIM(Email)) = @email
                      AND IsVerified = FALSE
                      AND CodePurpose = @purpose
                      AND VerificationCode = @code
                      AND CodeExpiresAt > NOW()
                      AND (LockedUntil IS NULL OR LockedUntil <= NOW())
                    RETURNING Id;
                ";
                atomicCmd.Parameters.AddWithValue("@email", cleanEmail);
                atomicCmd.Parameters.AddWithValue("@purpose", PurposeRegister);
                atomicCmd.Parameters.AddWithValue("@code", cleanCode);

                var verifiedId = await atomicCmd.ExecuteScalarAsync();
                if (verifiedId != null)
                    return Results.Ok(new { success = true, message = "האימות הושלם בהצלחה! החשבון הופעל וכעת ניתן להתחבר." });

                // אם הצריכה האטומית לא הצליחה – בדיקת סיבה ותיעוד כישלון אטומי
                var inspectCmd = connection.CreateCommand();
                inspectCmd.CommandText = @"
                    SELECT Id, IsVerified, CodePurpose, CodeExpiresAt, LockedUntil
                    FROM Users WHERE LOWER(TRIM(Email)) = @email;
                ";
                inspectCmd.Parameters.AddWithValue("@email", cleanEmail);

                int userId = 0;
                bool isVerified = false;
                string? purpose = null;
                DateTimeOffset? expiresAt = null;
                DateTimeOffset? lockedUntil = null;

                using (var reader = await inspectCmd.ExecuteReaderAsync())
                {
                    if (!await reader.ReadAsync())
                        return Results.BadRequest(new { success = false, message = "קוד אימות שגוי או פג תוקף." });

                    userId = reader.GetInt32(0);
                    isVerified = !reader.IsDBNull(1) && reader.GetBoolean(1);
                    purpose = reader.IsDBNull(2) ? null : reader.GetString(2);
                    expiresAt = reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3);
                    lockedUntil = reader.IsDBNull(4) ? null : reader.GetFieldValue<DateTimeOffset>(4);
                }

                if (isVerified)
                    return Results.BadRequest(new { success = false, message = "החשבון כבר מאומת במערכת." });

                if (lockedUntil.HasValue && lockedUntil.Value > DateTimeOffset.UtcNow)
                    return Results.Json(new { success = false, message = "החשבון ננעל זמנית עקב ריבוי ניסיונות כושלים. נסה שוב בעוד 15 דקות." }, statusCode: 429);

                if (purpose != PurposeRegister || !expiresAt.HasValue || expiresAt.Value <= DateTimeOffset.UtcNow)
                    return Results.BadRequest(new { success = false, message = "תוקף הקוד פג או שאינו מתאים להרשמה. לחץ על 'שלח קוד שוב'." });

                bool lockedNow = await auth.RecordFailedAttemptAtomicAsync(connection, userId, invalidateCode: true);
                if (lockedNow)
                    return Results.Json(new { success = false, message = "החשבון ננעל ל-15 דקות עקב ריבוי ניסיונות כושלים." }, statusCode: 429);

                return Results.BadRequest(new { success = false, message = "קוד אימות שגוי. נסה שוב." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת באימות החשבון." }, statusCode: 500);
            }
        });

        // 3. שליחה חוזרת של קוד הרשמה (מתואמת אטומית + Rollback בכשל מייל)
        group.MapPost("/resend-code", async (ResendCodeRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (!auth.IsValidEmail(req.Email))
                return Results.BadRequest(new { success = false, message = "נא להזין כתובת אימייל תקינה." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string code = auth.GenerateVerificationCode();

            try
            {
                using var emailLock = await auth.AcquireEmailSendLockAsync(cleanEmail);
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                DateTimeOffset now = DateTimeOffset.UtcNow;
                DateTimeOffset cooldownCutoff = now.Subtract(ResendCooldown);

                var atomicCmd = connection.CreateCommand();
                atomicCmd.CommandText = @"
                    UPDATE Users 
                    SET VerificationCode = @code, CodePurpose = @purpose, CodeExpiresAt = @expiresAt,
                        LastCodeSentAt = @now, FailedAttempts = 0
                    WHERE LOWER(TRIM(Email)) = @email
                      AND IsVerified = FALSE
                      AND (LockedUntil IS NULL OR LockedUntil <= NOW())
                      AND (LastCodeSentAt IS NULL OR LastCodeSentAt <= @cooldownCutoff)
                    RETURNING Id;
                ";
                atomicCmd.Parameters.AddWithValue("@code", code);
                atomicCmd.Parameters.AddWithValue("@purpose", PurposeRegister);
                atomicCmd.Parameters.AddWithValue("@expiresAt", now.Add(CodeValidity));
                atomicCmd.Parameters.AddWithValue("@now", now);
                atomicCmd.Parameters.AddWithValue("@email", cleanEmail);
                atomicCmd.Parameters.AddWithValue("@cooldownCutoff", cooldownCutoff);

                var reservedId = await atomicCmd.ExecuteScalarAsync();
                if (reservedId == null)
                {
                    var checkCmd = connection.CreateCommand();
                    checkCmd.CommandText = "SELECT IsVerified, LockedUntil FROM Users WHERE LOWER(TRIM(Email)) = @email;";
                    checkCmd.Parameters.AddWithValue("@email", cleanEmail);

                    using var reader = await checkCmd.ExecuteReaderAsync();
                    if (!await reader.ReadAsync())
                        return Results.BadRequest(new { success = false, message = "האימייל לא נמצא או שכבר אומת במערכת." });

                    bool isVerified = !reader.IsDBNull(0) && reader.GetBoolean(0);
                    if (isVerified)
                        return Results.BadRequest(new { success = false, message = "החשבון כבר אומת במערכת." });

                    if (!reader.IsDBNull(1) && reader.GetFieldValue<DateTimeOffset>(1) > DateTimeOffset.UtcNow)
                        return Results.Json(new { success = false, message = "החשבון ננעל זמנית. נסה שוב מאוחר יותר." }, statusCode: 429);

                    return Results.Json(new { success = false, message = "נא להמתין דקה לפני בקשת קוד חדש." }, statusCode: 429);
                }

                bool sent = await auth.SendEmailAsync(cleanEmail, code, "קוד אימות חדש להרשמה", "הפעלת החשבון");
                if (!sent)
                {
                    await RollbackCodeSendAsync(connection, cleanEmail, code);
                    return Results.Json(new { success = false, message = "שגיאה בשליחת המייל. נסה שוב מאוחר יותר." }, statusCode: 502);
                }

                return Results.Ok(new { success = true, message = "קוד אימות חדש בן 6 ספרות נשלח למייל שלך." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בשליחת הקוד." }, statusCode: 500);
            }
        });

        // 4. התחברות והנפקת Cookie Session מאובטח (ספירת כישלונות אטומית)
        group.MapPost("/login", async (LoginRequest req, HttpContext httpContext, DatabaseContext db, AuthService auth) =>
        {
            if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
                return Results.BadRequest(new { success = false, message = "נא למלא את כל השדות." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    SELECT Id, Fullname, IsVerified, Password, Role, LockedUntil
                    FROM Users WHERE LOWER(TRIM(Email)) = @email;
                ";
                command.Parameters.AddWithValue("@email", cleanEmail);

                int userId = 0;
                string fullname = "";
                bool isVerified = false;
                string dbPasswordHash = "";
                string role = "User";
                DateTimeOffset? lockedUntil = null;
                bool userFound = false;

                using (var reader = await command.ExecuteReaderAsync())
                {
                    if (await reader.ReadAsync())
                    {
                        userFound = true;
                        userId = reader.GetInt32(0);
                        fullname = reader.IsDBNull(1) ? "" : reader.GetString(1);
                        isVerified = !reader.IsDBNull(2) && reader.GetBoolean(2);
                        dbPasswordHash = reader.IsDBNull(3) ? "" : reader.GetString(3);
                        role = reader.IsDBNull(4) ? "User" : reader.GetString(4);
                        lockedUntil = reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5);
                    }
                }

                if (!userFound)
                    return Results.BadRequest(new { success = false, message = "אימייל או סיסמה שגויים." });

                if (lockedUntil.HasValue && lockedUntil.Value > DateTimeOffset.UtcNow)
                    return Results.Json(new { success = false, message = "החשבון ננעל זמנית עקב ניסיונות התחברות כושלים. נסה שוב בעוד 15 דקות." }, statusCode: 429);

                if (!auth.VerifyPassword(req.Password, dbPasswordHash))
                {
                    bool lockedNow = await auth.RecordFailedAttemptAtomicAsync(connection, userId, invalidateCode: false);
                    if (lockedNow)
                        return Results.Json(new { success = false, message = "החשבון ננעל ל-15 דקות עקב ריבוי ניסיונות התחברות כושלים." }, statusCode: 429);

                    return Results.BadRequest(new { success = false, message = "אימייל או סיסמה שגויים." });
                }

                if (!isVerified)
                    return Results.BadRequest(new { success = false, message = "החשבון טרם אומת במייל. אנא הזן את קוד האימות שנשלח אליך." });

                string sessionId = Guid.NewGuid().ToString("N");
                var updateCmd = connection.CreateCommand();
                updateCmd.CommandText = @"
                    UPDATE Users
                    SET FailedAttempts = 0, LockedUntil = NULL, ActiveSessionId = @sessionId
                    WHERE Id = @id;
                ";
                updateCmd.Parameters.AddWithValue("@sessionId", sessionId);
                updateCmd.Parameters.AddWithValue("@id", userId);
                await updateCmd.ExecuteNonQueryAsync();

                var claims = new List<Claim>
                {
                    new(ClaimTypes.NameIdentifier, userId.ToString()),
                    new(ClaimTypes.Name, fullname),
                    new(ClaimTypes.Email, cleanEmail),
                    new(ClaimTypes.Role, role),
                    new("SessionId", sessionId)
                };

                var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
                var principal = new ClaimsPrincipal(identity);
                var authProps = new AuthenticationProperties
                {
                    IsPersistent = req.RememberMe,
                    ExpiresUtc = req.RememberMe
                        ? DateTimeOffset.UtcNow.AddDays(7)
                        : DateTimeOffset.UtcNow.AddHours(2)
                };

                await httpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, authProps);

                return Results.Ok(new
                {
                    success = true,
                    fullname = fullname,
                    role = role,
                    message = $"ברוך הבא {fullname}!"
                });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בעת ההתחברות." }, statusCode: 500);
            }
        });

        // 4b. התנתקות ומחיקת Session מהשרת
        group.MapPost("/logout", async (HttpContext httpContext, DatabaseContext db) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (int.TryParse(idClaim, out int userId))
            {
                try
                {
                    using var connection = db.CreateConnection();
                    await connection.OpenAsync();
                    var cmd = connection.CreateCommand();
                    cmd.CommandText = "UPDATE Users SET ActiveSessionId = NULL WHERE Id = @id;";
                    cmd.Parameters.AddWithValue("@id", userId);
                    await cmd.ExecuteNonQueryAsync();
                }
                catch { }
            }

            await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.Ok(new { success = true, message = "התנתקת בהצלחה." });
        });

        // 5. שכחתי סיסמה – תשובה אחידה, מוגבל לחשבון מאומת, מתואם אטומית + Rollback בכשל מייל
        group.MapPost("/forgot-password", async (ForgotPasswordRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (!auth.IsValidEmail(req.Email))
                return Results.BadRequest(new { success = false, message = "נא להזין כתובת אימייל תקינה." });

            const string uniformMessage = "אם כתובת האימייל קיימת ומאומתת במערכת, נשלח אליה קוד אימות בן 6 ספרות (בתוקף ל-10 דקות).";
            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string code = auth.GenerateVerificationCode();

            try
            {
                using var emailLock = await auth.AcquireEmailSendLockAsync(cleanEmail);
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                DateTimeOffset now = DateTimeOffset.UtcNow;
                DateTimeOffset cooldownCutoff = now.Subtract(ResendCooldown);

                var updateCmd = connection.CreateCommand();
                updateCmd.CommandText = @"
                    UPDATE Users 
                    SET VerificationCode = @code, CodePurpose = @purpose, CodeExpiresAt = @expiresAt,
                        LastCodeSentAt = @now, FailedAttempts = 0 
                    WHERE LOWER(TRIM(Email)) = @email
                      AND IsVerified = TRUE
                      AND (LockedUntil IS NULL OR LockedUntil <= NOW())
                      AND (LastCodeSentAt IS NULL OR LastCodeSentAt <= @cooldownCutoff)
                    RETURNING Id;
                ";
                updateCmd.Parameters.AddWithValue("@code", code);
                updateCmd.Parameters.AddWithValue("@purpose", PurposeResetPassword);
                updateCmd.Parameters.AddWithValue("@expiresAt", now.Add(CodeValidity));
                updateCmd.Parameters.AddWithValue("@now", now);
                updateCmd.Parameters.AddWithValue("@email", cleanEmail);
                updateCmd.Parameters.AddWithValue("@cooldownCutoff", cooldownCutoff);

                var reservedId = await updateCmd.ExecuteScalarAsync();
                if (reservedId == null)
                    return Results.Ok(new { success = true, message = uniformMessage });

                bool sent = await auth.SendEmailAsync(cleanEmail, code, "קוד אימות לשחזור סיסמה", "שחזור הסיסמה");
                if (!sent)
                {
                    await RollbackCodeSendAsync(connection, cleanEmail, code);
                    return Results.Json(new { success = false, message = "שגיאה בשליחת מייל האיפוס. נסה שוב מאוחר יותר." }, statusCode: 502);
                }

                return Results.Ok(new { success = true, message = uniformMessage });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בבקשת איפוס הסיסמה." }, statusCode: 500);
            }
        });

        // 6. אימות אטומי וחד-פעמי של קוד שחזור סיסמה – ממיר את הקוד לטוקן חד-פעמי (RESET_CONFIRMED)
        group.MapPost("/verify-reset-code", async (VerifyResetCodeRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Code))
                return Results.BadRequest(new { success = false, message = "נא למלא את כל השדות." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string cleanCode = req.Code.Trim();
            string resetToken = auth.GenerateResetToken();

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                // צריכה אטומית של הקוד בן 6 הספרות והחלפתו בטוקן חד-פעמי באותה נעילת שורה
                var atomicCmd = connection.CreateCommand();
                atomicCmd.CommandText = @"
                    UPDATE Users
                    SET VerificationCode = @resetToken,
                        CodePurpose = @confirmedPurpose,
                        CodeExpiresAt = @tokenExpiresAt,
                        FailedAttempts = 0
                    WHERE LOWER(TRIM(Email)) = @email
                      AND IsVerified = TRUE
                      AND CodePurpose = @resetPurpose
                      AND VerificationCode = @code
                      AND CodeExpiresAt > NOW()
                      AND (LockedUntil IS NULL OR LockedUntil <= NOW())
                    RETURNING Id;
                ";
                atomicCmd.Parameters.AddWithValue("@resetToken", resetToken);
                atomicCmd.Parameters.AddWithValue("@confirmedPurpose", PurposeResetConfirmed);
                atomicCmd.Parameters.AddWithValue("@tokenExpiresAt", DateTimeOffset.UtcNow.Add(CodeValidity));
                atomicCmd.Parameters.AddWithValue("@email", cleanEmail);
                atomicCmd.Parameters.AddWithValue("@resetPurpose", PurposeResetPassword);
                atomicCmd.Parameters.AddWithValue("@code", cleanCode);

                var verifiedId = await atomicCmd.ExecuteScalarAsync();
                if (verifiedId != null)
                    return Results.Ok(new { success = true, resetToken = resetToken, message = "קוד האימות תקין!" });

                var inspectCmd = connection.CreateCommand();
                inspectCmd.CommandText = @"
                    SELECT Id, CodePurpose, CodeExpiresAt, LockedUntil
                    FROM Users WHERE LOWER(TRIM(Email)) = @email;
                ";
                inspectCmd.Parameters.AddWithValue("@email", cleanEmail);

                int userId = 0;
                string? purpose = null;
                DateTimeOffset? expiresAt = null;
                DateTimeOffset? lockedUntil = null;

                using (var reader = await inspectCmd.ExecuteReaderAsync())
                {
                    if (!await reader.ReadAsync())
                        return Results.BadRequest(new { success = false, message = "קוד האימות שגוי או פג תוקף." });

                    userId = reader.GetInt32(0);
                    purpose = reader.IsDBNull(1) ? null : reader.GetString(1);
                    expiresAt = reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2);
                    lockedUntil = reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3);
                }

                if (lockedUntil.HasValue && lockedUntil.Value > DateTimeOffset.UtcNow)
                    return Results.Json(new { success = false, message = "החשבון ננעל זמנית עקב ניסיונות כושלים. נסה שוב בעוד 15 דקות." }, statusCode: 429);

                if (purpose != PurposeResetPassword || !expiresAt.HasValue || expiresAt.Value <= DateTimeOffset.UtcNow)
                    return Results.BadRequest(new { success = false, message = "קוד האימות שגוי או פג תוקף." });

                bool lockedNow = await auth.RecordFailedAttemptAtomicAsync(connection, userId, invalidateCode: true);
                if (lockedNow)
                    return Results.Json(new { success = false, message = "החשבון ננעל ל-15 דקות עקב ריבוי ניסיונות כושלים." }, statusCode: 429);

                return Results.BadRequest(new { success = false, message = "קוד האימות שגוי או פג תוקף." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת באימות הקוד." }, statusCode: 500);
            }
        });

        // 7. איפוס סיסמה אטומי וחד-פעמי (מקבל רק טוקן מאושר RESET_CONFIRMED)
        group.MapPost("/reset-password", async (ResetPasswordRequest req, DatabaseContext db, AuthService auth) =>
        {
            if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Code))
                return Results.BadRequest(new { success = false, message = "נא למלא את כל השדות." });

            if (!auth.IsStrongPassword(req.NewPassword))
                return Results.BadRequest(new { success = false, message = "הסיסמה החדשה חייבת להכיל לפחות 8 תווים." });

            string cleanEmail = req.Email.Trim().ToLowerInvariant();
            string cleanToken = req.Code.Trim();
            string newPasswordHash = auth.HashPassword(req.NewPassword);

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var atomicCmd = connection.CreateCommand();
                atomicCmd.CommandText = @"
                    UPDATE Users 
                    SET Password = @newPassword,
                        VerificationCode = NULL,
                        CodePurpose = NULL,
                        CodeExpiresAt = NULL,
                        FailedAttempts = 0,
                        LockedUntil = NULL,
                        ActiveSessionId = NULL
                    WHERE LOWER(TRIM(Email)) = @email
                      AND IsVerified = TRUE
                      AND CodePurpose = @confirmedPurpose
                      AND VerificationCode = @token
                      AND CodeExpiresAt > NOW()
                      AND (LockedUntil IS NULL OR LockedUntil <= NOW())
                    RETURNING Id;
                ";
                atomicCmd.Parameters.AddWithValue("@newPassword", newPasswordHash);
                atomicCmd.Parameters.AddWithValue("@email", cleanEmail);
                atomicCmd.Parameters.AddWithValue("@confirmedPurpose", PurposeResetConfirmed);
                atomicCmd.Parameters.AddWithValue("@token", cleanToken);

                var updatedId = await atomicCmd.ExecuteScalarAsync();
                if (updatedId != null)
                    return Results.Ok(new { success = true, message = "הסיסמה עודכנה בהצלחה! כעת ניתן להתחבר." });

                return Results.BadRequest(new { success = false, message = "טוקן איפוס הסיסמה אינו תקין, כבר נוצל או שפג תוקפו." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בעדכון הסיסמה." }, statusCode: 500);
            }
        });
    }

    private static async Task RollbackCodeSendAsync(NpgsqlConnection connection, string cleanEmail, string code)
    {
        try
        {
            using var rollbackCmd = connection.CreateCommand();
            rollbackCmd.CommandText = @"
                UPDATE Users
                SET VerificationCode = NULL, CodePurpose = NULL, CodeExpiresAt = NULL, LastCodeSentAt = NULL
                WHERE LOWER(TRIM(Email)) = @email AND VerificationCode = @code;
            ";
            rollbackCmd.Parameters.AddWithValue("@email", cleanEmail);
            rollbackCmd.Parameters.AddWithValue("@code", code);
            await rollbackCmd.ExecuteNonQueryAsync();
        }
        catch { }
    }
}
