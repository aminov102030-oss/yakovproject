using System.Security.Claims;
using Npgsql;
using MyLoginProject.Data;
using MyLoginProject.Models;
using MyLoginProject.Sockets;

namespace MyLoginProject.Endpoints;

public static class AdminEndpoints
{
    public static void MapAdminEndpoints(this WebApplication app)
    {
        // כל נתיבי המנהל מוגנים באימות Cookie + בדיקת תפקיד Admin בצד השרת
        var group = app.MapGroup("/api/admin")
            .RequireAuthorization(policy => policy.RequireRole("Admin"));

        // 1. שליפת כלל המשתמשים עבור פאנל הניהול (ללא גיבוב סיסמה)
        group.MapGet("/users", async (DatabaseContext db) =>
        {
            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = "SELECT Id, Fullname, Email, IsVerified, Role FROM Users ORDER BY Id;";

                using var reader = await command.ExecuteReaderAsync();
                var users = new List<UserDto>();

                while (await reader.ReadAsync())
                {
                    users.Add(new UserDto(
                        reader.GetInt32(0),
                        reader.IsDBNull(1) ? "" : reader.GetString(1),
                        reader.GetString(2),
                        !reader.IsDBNull(3) && reader.GetBoolean(3),
                        reader.IsDBNull(4) ? "User" : reader.GetString(4)
                    ));
                }

                return Results.Ok(users);
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת המשתמשים." }, statusCode: 500);
            }
        });

        // 2. מחיקת משתמש מהמערכת
        group.MapDelete("/users/{id:int}", async (int id, HttpContext httpContext, DatabaseContext db) =>
        {
            if (int.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out int currentUserId) && currentUserId == id)
                return Results.BadRequest(new { success = false, message = "לא ניתן למחוק את חשבון המנהל המחובר כעת." });

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = "DELETE FROM Users WHERE Id = @id;";
                command.Parameters.AddWithValue("@id", id);

                int rowsAffected = await command.ExecuteNonQueryAsync();

                if (rowsAffected > 0)
                    return Results.Ok(new { success = true, message = $"משתמש #{id} נמחק בהצלחה." });

                return Results.NotFound(new { success = false, message = "המשתמש לא נמצא." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת במחיקת המשתמש." }, statusCode: 500);
            }
        });

        // 3. שינוי תפקיד משתמש (העלאה ל-Admin או הורדה ל-User) וביטול session קודם
        group.MapPut("/users/{id:int}/role", async (int id, UpdateRoleRequest req, HttpContext httpContext, DatabaseContext db) =>
        {
            if (string.IsNullOrWhiteSpace(req.Role) || (req.Role != "Admin" && req.Role != "User"))
                return Results.BadRequest(new { success = false, message = "תפקיד לא תקין. ערכים מותרים: Admin, User" });

            if (int.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out int currentUserId)
                && currentUserId == id && req.Role != "Admin")
            {
                return Results.BadRequest(new { success = false, message = "לא ניתן להסיר הרשאת מנהל מעצמך." });
            }

            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = "UPDATE Users SET Role = @role, ActiveSessionId = NULL WHERE Id = @id;";
                command.Parameters.AddWithValue("@role", req.Role);
                command.Parameters.AddWithValue("@id", id);

                int rowsAffected = await command.ExecuteNonQueryAsync();

                if (rowsAffected > 0)
                    return Results.Ok(new { success = true, message = $"תפקיד משתמש #{id} עודכן ל-{req.Role}." });

                return Results.NotFound(new { success = false, message = "המשתמש לא נמצא." });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בעדכון התפקיד." }, statusCode: 500);
            }
        });

        // 4. סטטיסטיקות ומדדים עבור מנהל המערכת
        group.MapGet("/stats", async (DatabaseContext db) =>
        {
            try
            {
                using var connection = db.CreateConnection();
                await connection.OpenAsync();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    SELECT 
                        COUNT(*) AS TotalUsers,
                        COUNT(CASE WHEN IsVerified = TRUE THEN 1 END) AS VerifiedUsers,
                        COUNT(CASE WHEN Role = 'Admin' THEN 1 END) AS AdminsCount
                    FROM Users;
                ";

                using var reader = await command.ExecuteReaderAsync();
                if (await reader.ReadAsync())
                {
                    return Results.Ok(new
                    {
                        totalUsers = reader.GetInt64(0),
                        verifiedUsers = reader.GetInt64(1),
                        adminsCount = reader.GetInt64(2)
                    });
                }

                return Results.Ok(new { totalUsers = 0, verifiedUsers = 0, adminsCount = 0 });
            }
            catch (Exception)
            {
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת הסטטיסטיקות." }, statusCode: 500);
            }
        });

        // 5. צפייה בלקוחות הסוקט המחוברים כרגע לשרת ה-TCP
        group.MapGet("/socket-clients", (SocketServer socketServer) =>
        {
            return Results.Ok(new
            {
                isRunning = socketServer.IsRunning,
                port = socketServer.Port,
                activeCount = socketServer.ActiveClientsCount,
                totalMessages = socketServer.TotalMessagesProcessed,
                clients = socketServer.GetConnectedClientSummaries()
            });
        });
    }
}
