using System.Collections.Concurrent;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace MyLoginProject.Hubs;

/// <summary>
/// Hub ראשי לסימולטור OSI – מאובטח בדרישת הזדהות, הגבלת אורך ומניעת Replay/הצפה.
/// </summary>
[Authorize]
public class OsiHub : Hub
{
    private static readonly ConcurrentDictionary<string, DateTimeOffset> SeenMessageIds = new();
    private static readonly ConcurrentDictionary<string, DateTimeOffset> LastMessageByConnection = new();

    public async Task SendPacket(string layerName, string data, string? messageId = null, long? timestamp = null)
    {
        if (string.IsNullOrWhiteSpace(layerName) || layerName.Length > 64)
            throw new HubException("שם שכבה לא תקין.");

        if (string.IsNullOrWhiteSpace(data) || data.Length > 4096)
            throw new HubException("גודל הנתונים חורג מהמותר (מקסימום 4096 תווים).");

        var now = DateTimeOffset.UtcNow;

        // הגבלת קצב הודעות בסיסית לחיבור
        if (LastMessageByConnection.TryGetValue(Context.ConnectionId, out var lastSent) &&
            now - lastSent < TimeSpan.FromMilliseconds(200))
        {
            throw new HubException("קצב שליחה מהיר מדי.");
        }
        LastMessageByConnection[Context.ConnectionId] = now;

        // בדיקת Replay אם סופקו מזהה הודעה וחותמת זמן
        if (!string.IsNullOrWhiteSpace(messageId))
        {
            if (timestamp.HasValue)
            {
                var msgTime = DateTimeOffset.FromUnixTimeMilliseconds(timestamp.Value);
                if (Math.Abs((now - msgTime).TotalSeconds) > 60)
                    throw new HubException("הודעה ישנה מדי נדחתה (Replay Protection).");
            }

            if (!SeenMessageIds.TryAdd(messageId, now))
                throw new HubException("הודעה כפולה נדחתה (Replay Protection).");

            // ניקוי מזהים ישנים
            if (SeenMessageIds.Count > 1000)
            {
                var cutoff = now.AddMinutes(-5);
                foreach (var kvp in SeenMessageIds)
                {
                    if (kvp.Value < cutoff)
                        SeenMessageIds.TryRemove(kvp.Key, out _);
                }
            }
        }

        await Clients.All.SendAsync("ReceivePacket", layerName.Trim(), data);
    }

    public override Task OnDisconnectedAsync(Exception? exception)
    {
        LastMessageByConnection.TryRemove(Context.ConnectionId, out _);
        return base.OnDisconnectedAsync(exception);
    }
}
