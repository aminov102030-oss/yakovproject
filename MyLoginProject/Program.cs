using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using OsiNetworkCore.OsiModel;
using MyLoginProject.Data;
using MyLoginProject.Endpoints;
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
                if (context.Request.Path.StartsWithSegments("/api"))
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
                if (context.Request.Path.StartsWithSegments("/api"))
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
                    var users = context.HttpContext.RequestServices.GetRequiredService<UserRepository>();
                    var user = await users.GetByIdAsync(userId);
                    if (user == null || user.ActiveSessionId != sessionClaim || user.Role != roleClaim)
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[Auth OnValidatePrincipal]: {ex.Message}");
                    context.RejectPrincipal();
                }
            }
        };
    });

builder.Services.AddAuthorization();

// 5. רישום מסד נתונים, Repositories, מעבד 7 שכבות OSI ושירותים מתוך User Secrets בלבד
string connString = builder.Configuration["DbConnectionString"]
    ?? throw new InvalidOperationException("DbConnectionString is missing. Configure it via 'dotnet user-secrets set DbConnectionString \"...\"' or environment variable.");
string? initialAdminEmail = builder.Configuration["InitialAdminEmail"];

var dbContext = new DatabaseContext(connString, initialAdminEmail);
dbContext.Initialize();

builder.Services.AddSingleton(dbContext);
builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<SimulationRepository>();
builder.Services.AddSingleton<OsiSimulatorProcessor>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<SocketServer>();

var app = builder.Build();

// הפעלת שרת הסוקטים המקבילי (TCP + Threads + RSA-PSS/AES-256-GCM) ועצירה מסודרת בכיבוי
var socketServer = app.Services.GetRequiredService<SocketServer>();
socketServer.Start();
app.Lifetime.ApplicationStopping.Register(() => socketServer.Stop());

// 6. הגדרת Middlewares לפי סדר אבטחה תקין
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseHttpsRedirection();

// כותרות אבטחה לדפדפן כולל Content-Security-Policy
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';";
    await next();
});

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

// 7. ניתובים (Endpoints) בחלוקה מסודרת ומודולרית
app.MapAuthEndpoints();     // הרשמה, אימות, כניסה, יציאה, שכחתי סיסמה
app.MapAdminEndpoints();    // פאנל מנהל מוגן: ניהול משתמשים, תפקידים, סטטיסטיקות, לקוחות סוקט
app.MapClientEndpoints();   // שירותי לקוח מוגנים: פרופיל, סימולציית OSI, היסטוריה
app.MapSystemEndpoints();   // סטטוס מערכתי אמיתי (DB + Socket)

// 8. ניתובים מהירים לדפי ה-UI (הפרדה מלאה בקישורים נפרדים)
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

app.Run();
