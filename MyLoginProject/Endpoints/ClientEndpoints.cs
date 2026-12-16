using System.Security.Claims;
using Npgsql;
using MyLoginProject.Data;
using MyLoginProject.Sockets;

namespace MyLoginProject.Endpoints;

public static class ClientEndpoints
{
    public static void MapClientEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/client").RequireAuthorization();

        // פרופיל אישי של הלקוח – נשלף מתוך ה-Claims של המשתמש המחובר בלבד (לא מפרמטר)
        group.MapGet("/profile", async (HttpContext httpContext, DatabaseContext db) =>
        {
            var idClaim = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(idClaim, out int userId))
                return Results.Unauthorized();

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = "SELECT Id, Fullname, Email, IsVerified, Role FROM Users WHERE Id = @id;";
                command.Parameters.AddWithValue("@id", userId);

                using var reader = await command.ExecuteReaderAsync();
                if (await reader.ReadAsync())
                {
                    return Results.Ok(new
                    {
                        id = reader.GetInt32(0),
                        fullname = reader.IsDBNull(1) ? "" : reader.GetString(1),
                        email = reader.GetString(2),
                        isVerified = !reader.IsDBNull(3) && reader.GetBoolean(3),
                        role = reader.IsDBNull(4) ? "User" : reader.GetString(4)
                    });
                }

                return Results.NotFound(new { success = false, message = "משתמש לא נמצא." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת הפרופיל." }, statusCode: 500);
            }
        });
    }

    public static void MapSystemEndpoints(this WebApplication app)
    {
        // סטטוס מערכתי אמיתי (DB + פורטים + מצב חי של שרת הסוקטים)
        app.MapGet("/api/system/status", async (HttpContext httpContext, DatabaseContext db, SocketServer socketServer) =>
        {
            bool dbConnected = await db.TestConnectionAsync();
            string webPort = httpContext.Request.Host.Port?.ToString() ?? "7261";
            bool socketRunning = socketServer.IsRunning;

            return Results.Ok(new
            {
                socketRunning = socketRunning,
                socketStatus = socketRunning ? "פועל ומאזין (RSA + AES-GCM)" : "שרת הסוקטים כבוי",
                protocol = "TCP Socket (4-Byte Framing + RSA-2048 + AES-256-GCM)",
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
