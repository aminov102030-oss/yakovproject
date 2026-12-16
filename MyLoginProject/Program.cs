using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using MyLoginProject.Data;
using MyLoginProject.Endpoints;
using MyLoginProject.Hubs;
using MyLoginProject.Services;
using MyLoginProject.Sockets;

var builder = WebApplication.CreateBuilder(args);

// 1. הגדרת CORS מצומצמת לכתובת האתר בלבד
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.WithOrigins("https://localhost:7261", "http://localhost:5025")
              .AllowAnyHeader()
              .AllowAnyMethod()
              .AllowCredentials();
    });
});

// 2. הפניית HTTP ל-HTTPS ואבטחת תעבורה
builder.Services.AddHttpsRedirection(options =>
{
    options.HttpsPort = 7261;
});
builder.Services.AddHsts(options =>
{
    options.MaxAge = TimeSpan.FromDays(365);
    options.IncludeSubDomains = true;
});

// 3. מנגנון Rate Limiting למניעת Brute Force והצפות
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.ContentType = "application/json; charset=utf-8";
        await context.HttpContext.Response.WriteAsJsonAsync(
            new { success = false, message = "בוצעו יותר מדי בקשות בזמן קצר. נסה שוב בעוד דקה." },
            cancellationToken: token);
    };

    options.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 15,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

// 4. אימות והרשאות מבוססי Cookie מאובטח (HttpOnly + SameSite=Strict + Secure)
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "OsiSimulator.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.ExpireTimeSpan = TimeSpan.FromHours(2);
        options.SlidingExpiration = true;

        options.Events = new CookieAuthenticationEvents
        {
            OnRedirectToLogin = context =>
            {
                if (context.Request.Path.StartsWithSegments("/api") ||
                    context.Request.Path.StartsWithSegments("/osihub"))
                {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return context.Response.WriteAsJsonAsync(new { success = false, message = "נדרשת התחברות למערכת." });
                }

                string target = context.Request.Path.StartsWithSegments("/admin")
                    ? "/admin/login.html"
                    : "/client/login.html";
                context.Response.Redirect(target);
                return Task.CompletedTask;
            },
            OnRedirectToAccessDenied = context =>
            {
                if (context.Request.Path.StartsWithSegments("/api") ||
                    context.Request.Path.StartsWithSegments("/osihub"))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return context.Response.WriteAsJsonAsync(new { success = false, message = "אין הרשאת גישה לפעולה זו." });
                }

                context.Response.Redirect("/client/dashboard.html");
                return Task.CompletedTask;
            },
            OnValidatePrincipal = async context =>
            {
                var idClaim = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
                var sessionClaim = context.Principal?.FindFirstValue("SessionId");
                var roleClaim = context.Principal?.FindFirstValue(ClaimTypes.Role);

                if (!int.TryParse(idClaim, out int userId) || string.IsNullOrEmpty(sessionClaim))
                {
                    context.RejectPrincipal();
                    await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    return;
                }

                try
                {
                    var db = context.HttpContext.RequestServices.GetRequiredService<DatabaseContext>();
                    using var connection = db.CreateConnection();
                    await connection.OpenAsync();

                    var cmd = connection.CreateCommand();
                    cmd.CommandText = "SELECT Role, ActiveSessionId FROM Users WHERE Id = @id;";
                    cmd.Parameters.AddWithValue("@id", userId);

                    using var reader = await cmd.ExecuteReaderAsync();
                    if (!await reader.ReadAsync())
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                        return;
                    }

                    string dbRole = reader.IsDBNull(0) ? "User" : reader.GetString(0);
                    string? activeSession = reader.IsDBNull(1) ? null : reader.GetString(1);

                    // דחיית Session ישן אם בוצעה התחברות חדשה ממקום אחר או שונה התפקיד
                    if (activeSession != sessionClaim || dbRole != roleClaim)
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    }
                }
                catch
                {
                    context.RejectPrincipal();
                }
            }
        };
    });

builder.Services.AddAuthorization();

// 5. הוספת שירותי SignalR
builder.Services.AddSignalR(options =>
{
    options.EnableDetailedErrors = false;
    options.MaximumReceiveMessageSize = 32768;
});

// 6. רישום שירותי מערכת ומסד נתונים מתוך User Secrets / Environment בלבד (ללא סיסמה בקוד)
string connString = builder.Configuration["DbConnectionString"]
    ?? throw new InvalidOperationException("DbConnectionString is missing. Configure it via 'dotnet user-secrets set DbConnectionString \"...\"' or environment variable.");

var dbContext = new DatabaseContext(connString);
dbContext.Initialize();

builder.Services.AddSingleton(dbContext);
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<SocketServer>();

var app = builder.Build();

// הפעלת שרת הסוקטים המקבילי (TCP + Threads + RSA/AES-GCM) ועצירה מסודרת בכיבוי
var socketServer = app.Services.GetRequiredService<SocketServer>();
socketServer.Start();
app.Lifetime.ApplicationStopping.Register(() => socketServer.Stop());

// 7. הגדרת Middlewares לפי סדר אבטחה תקין
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseHttpsRedirection();

// כותרות אבטחה לדפדפן
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    await next();
});

app.UseWebSockets();
app.UseCors();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// הגנה על דפי הדשבורד הסטטיים לפני הגשתם
app.Use(async (context, next) =>
{
    if (context.Request.Path.Equals("/admin/dashboard.html", StringComparison.OrdinalIgnoreCase))
    {
        if (context.User.Identity?.IsAuthenticated != true || !context.User.IsInRole("Admin"))
        {
            context.Response.Redirect("/admin/login.html");
            return;
        }
    }
    else if (context.Request.Path.Equals("/client/dashboard.html", StringComparison.OrdinalIgnoreCase))
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            context.Response.Redirect("/client/login.html");
            return;
        }
    }

    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

// 8. ניתובים (Endpoints) בחלוקה מסודרת ומודולרית
app.MapAuthEndpoints();     // הרשמה, אימות, כניסה, יציאה, שכחתי סיסמה
app.MapAdminEndpoints();    // פאנל מנהל מוגן: ניהול משתמשים, תפקידים, סטטיסטיקות, מחיקה
app.MapClientEndpoints();   // שירותי לקוח מוגנים: פרופיל אישי
app.MapSystemEndpoints();   // סטטוס מערכתי אמיתי (DB + Socket)

// 9. ניתובים מהירים לדפי ה-UI (הפרדה מלאה בקישורים נפרדים)
app.MapGet("/", () => Results.Redirect("/client/login.html"));
app.MapGet("/login", () => Results.Redirect("/client/login.html"));

// קישורי לקוח (Client Portal)
app.MapGet("/client", (HttpContext ctx) => Results.Redirect(
    ctx.User.Identity?.IsAuthenticated == true ? "/client/dashboard.html" : "/client/login.html"));
app.MapGet("/client/login", () => Results.Redirect("/client/login.html"));
app.MapGet("/dashboard", (HttpContext ctx) => Results.Redirect(
    ctx.User.Identity?.IsAuthenticated == true ? "/client/dashboard.html" : "/client/login.html"));

// קישורי מנהל (Admin Portal)
app.MapGet("/admin", (HttpContext ctx) => Results.Redirect(
    ctx.User.Identity?.IsAuthenticated == true && ctx.User.IsInRole("Admin")
        ? "/admin/dashboard.html"
        : "/admin/login.html"));
app.MapGet("/admin/login", () => Results.Redirect("/admin/login.html"));

// 10. נתיב ה-SignalR Hub (מוגן בדרישת הזדהות)
app.MapHub<OsiHub>("/osihub");

app.Run();
