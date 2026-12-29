using System.Security.Claims;
using MyLoginProject.Data;
using MyLoginProject.Models;
using MyLoginProject.Sockets;

namespace MyLoginProject.Endpoints;

public static class AdminEndpoints
{
    /// <summary>
    /// מיפוי נתיבי הניהול (מוגנים בדרישת הרשאת Admin בשרת).
    /// </summary>
    public static void MapAdminEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/admin")
            .RequireAuthorization(policy => policy.RequireRole("Admin"));

        // 1. שליפת כלל המשתמשים (ללא גיבוב סיסמה)
        group.MapGet("/users", async (UserRepository users) =>
        {
            try
            {
                var list = await users.GetAllUsersAsync();
                return Results.Ok(list.Select(u => u.ToDto()));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[AdminEndpoints GET /users]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת המשתמשים." }, statusCode: 500);
            }
        });

        // 2. מחיקת משתמש מהמערכת (מבטל אוטומטית גם את הסימולציות שלו דרך ON DELETE CASCADE)
        group.MapDelete("/users/{id:int}", async (int id, HttpContext httpContext, UserRepository users) =>
        {
            if (int.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out int currentUserId) && currentUserId == id)
                return Results.BadRequest(new { success = false, message = "לא ניתן למחוק את חשבון המנהל המחובר כעת." });

            try
            {
                if (await users.DeleteAsync(id))
                    return Results.Ok(new { success = true, message = $"משתמש #{id} נמחק בהצלחה." });

                return Results.NotFound(new { success = false, message = "המשתמש לא נמצא." });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[AdminEndpoints DELETE /users]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת במחיקת המשתמש." }, statusCode: 500);
            }
        });

        // 3. שינוי תפקיד משתמש וביטול סשנים פעילים ב-Web וב-TCP
        group.MapPut("/users/{id:int}/role", async (int id, UpdateRoleRequest req, HttpContext httpContext, UserRepository users) =>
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
                if (await users.UpdateRoleAndRevokeSessionsAsync(id, req.Role))
                    return Results.Ok(new { success = true, message = $"תפקיד משתמש #{id} עודכן ל-{req.Role}." });

                return Results.NotFound(new { success = false, message = "המשתמש לא נמצא." });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[AdminEndpoints PUT /role]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בעדכון התפקיד." }, statusCode: 500);
            }
        });

        // 4. סטטיסטיקות משתמשים
        group.MapGet("/stats", async (UserRepository users) =>
        {
            try
            {
                var (total, verified, admins) = await users.GetStatsAsync();
                return Results.Ok(new
                {
                    totalUsers = total,
                    verifiedUsers = verified,
                    adminsCount = admins
                });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[AdminEndpoints GET /stats]: {ex.Message}");
                return Results.Json(new { success = false, message = "שגיאת שרת בשליפת הסטטיסטיקות." }, statusCode: 500);
            }
        });

        // 5. צפייה חיה בלקוחות ה-TCP המחוברים כרגע לשרת הסוקטים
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
