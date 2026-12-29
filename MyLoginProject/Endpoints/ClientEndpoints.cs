using System.Security.Claims;
using OsiNetworkCore.OsiModel;
using MyLoginProject.Data;
using MyLoginProject.Models;
using MyLoginProject.Sockets;

namespace MyLoginProject.Endpoints;

public static class ClientEndpoints
{
    /// <summary>
    /// מיפוי נתיבי הלקוח (פרופיל אישי, הרצת סימולציית 7 שכבות OSI והיסטוריה).
    /// </summary>
    public static void MapClientEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/client").RequireAuthorization();

        // פרופיל אישי של הלקוח – נשלף מתוך ה-Claims של המשתמש המחובר בלבד
        group.MapGet("/profile", async (HttpContext httpContext, UserRepository users) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(idClaim, out int userId))
                return Results.Unauthorized();

            try
            {
                User? user = await users.GetByIdAsync(userId);
                if (user == null)
                    return Results.NotFound(new { success = false, message = "משתמש לא נמצא." });

                return Results.Ok(user.ToDto());
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ClientEndpoints GET /profile]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת הפרופיל." }, statusCode: 500);
            }
        });

        // הרצת סימולציית 7 שכבות OSI ושמירה בטבלת Simulations
        group.MapPost("/simulate", async (
            SimulateRequest req,
            HttpContext httpContext,
            OsiSimulatorProcessor osiProcessor,
            SimulationRepository simulations) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(idClaim, out int userId))
                return Results.Unauthorized();

            if (string.IsNullOrWhiteSpace(req.Data) || req.Data.Trim().Length > 1024)
                return Results.BadRequest(new { success = false, message = "תוכן ההודעה לסימולציה חייב להכיל 1-1024 תווים." });

            try
            {
                string? sid = httpContext.User.FindFirstValue("SessionId");
                var options = new OsiSimulationOptions(
                    Protocol: req.Protocol ?? "HTTPS",
                    Medium: req.Medium ?? "Ethernet",
                    UseHandshake: req.UseHandshake,
                    SourceIp: req.SourceIp ?? "192.168.1.10",
                    DestinationIp: req.DestinationIp ?? "93.184.216.34",
                    SessionId: sid?[..Math.Min(8, sid.Length)]
                );
                OsiSimulationResult result = osiProcessor.RunSimulation(req.Data, options);
                int simId = await simulations.SaveAsync(userId, "WEB_DASHBOARD", result);

                return Results.Ok(new
                {
                    success = true,
                    id = simId,
                    simulation = result
                });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ClientEndpoints POST /simulate]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בהרצת הסימולציה." }, statusCode: 500);
            }
        });

        // שליפת היסטוריית סימולציות של המשתמש המחובר בלבד
        group.MapGet("/simulations", async (HttpContext httpContext, SimulationRepository simulations) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(idClaim, out int userId))
                return Results.Unauthorized();

            try
            {
                var records = await simulations.GetByUserAsync(userId, limit: 25);
                return Results.Ok(records);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ClientEndpoints GET /simulations]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת ההיסטוריה." }, statusCode: 500);
            }
        });

        // מחיקת סימולציה מהיסטוריית המשתמש המחובר בלבד
        group.MapDelete("/simulations/{id:int}", async (int id, HttpContext httpContext, SimulationRepository simulations) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(idClaim, out int userId))
                return Results.Unauthorized();

            try
            {
                bool deleted = await simulations.DeleteForUserAsync(id, userId);
                if (deleted)
                    return Results.Ok(new { success = true, message = $"סימולציה #{id} נמחקה בהצלחה." });

                return Results.NotFound(new { success = false, message = "הסימולציה לא נמצאה." });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ClientEndpoints DELETE /simulations]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת במחיקת הסימולציה." }, statusCode: 500);
            }
        });
    }

    /// <summary>
    /// נתיב סטטוס מערכתי אמיתי (DB + פורטים + שרת הסוקטים).
    /// </summary>
    public static void MapSystemEndpoints(this WebApplication app)
    {
        app.MapGet("/api/system/status", async (HttpContext httpContext, DatabaseContext db, SocketServer socketServer) =>
        {
            bool dbConnected = await db.TestConnectionAsync();
            string webPort = httpContext.Request.Host.Port?.ToString() ?? "7261";
            bool socketRunning = socketServer.IsRunning;

            return Results.Ok(new
            {
                socketRunning = socketRunning,
                socketStatus = socketRunning ? "פועל ומאזין (RSA-PSS + AES-256-GCM)" : "שרת הסוקטים כבוי",
                protocol = "TCP Socket (4-Byte Framing + RSA-PSS + AES-256-GCM)",
                dbType = "PostgreSQL",
                dbConnected = dbConnected,
                dbStatus = dbConnected ? "מחובר ותקין" : "שגיאת חיבור למסד",
                listenPort = webPort,
                socketPort = socketServer.Port,
                activeSocketClients = socketServer.ActiveClientsCount,
                totalSocketMessages = socketServer.TotalMessagesProcessed
            });
        }).RequireAuthorization();
    }
}
