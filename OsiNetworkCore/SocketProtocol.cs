using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.Json;

namespace OsiNetworkCore;

/// <summary>
/// סוגי ההודעות בפרוטוקול היישומי מעל מסגור ה-4 בתים והצפנת AES-GCM.
/// </summary>
public static class SocketMessageTypes
{
    public const string Login = "LOGIN";
    public const string StartSim = "START_SIM";
    public const string SendPacket = "SEND_PACKET";
    public const string LayerResult = "LAYER_RESULT";
    public const string Ping = "PING";
    public const string Ok = "OK";
    public const string Error = "ERROR";
    public const string Logout = "LOGOUT";
}

/// <summary>
/// מבנה הודעה תקנית בפרוטוקול הסוקטים היישומי.
/// </summary>
public sealed class SocketMessage
{
    public string Type { get; set; } = string.Empty;
    public string MessageId { get; set; } = Guid.NewGuid().ToString("N");
    public long Timestamp { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public Dictionary<string, string> Fields { get; set; } = new();

    public string ToJson() => JsonSerializer.Serialize(this);

    public static SocketMessage? FromJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        return JsonSerializer.Deserialize<SocketMessage>(json);
    }

    public static SocketMessage Create(string type, Dictionary<string, string>? fields = null)
    {
        return new SocketMessage
        {
            Type = type,
            MessageId = Guid.NewGuid().ToString("N"),
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            Fields = fields ?? new Dictionary<string, string>()
        };
    }

    public static SocketMessage CreateError(string errorCode, string message)
    {
        return Create(SocketMessageTypes.Error, new Dictionary<string, string>
        {
            ["errorCode"] = errorCode,
            ["message"] = message
        });
    }
}

/// <summary>
/// מנגנון הגנה מפני Replay Attack: מוודא מזהה הודעה חד-פעמי (GUID) וחותמת זמן עדכנית.
/// </summary>
public sealed class ReplayGuard
{
    private readonly ConcurrentDictionary<string, long> _seenIds = new();
    private readonly int _maxClockSkewSeconds;

    public ReplayGuard(int maxClockSkewSeconds = 60)
    {
        _maxClockSkewSeconds = maxClockSkewSeconds;
    }

    public bool ValidateAndTrack(string? messageId, long timestampMs)
    {
        if (string.IsNullOrWhiteSpace(messageId) || messageId.Length > 64)
            return false;

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (Math.Abs(nowMs - timestampMs) > _maxClockSkewSeconds * 1000L)
            return false;

        if (!_seenIds.TryAdd(messageId, timestampMs))
            return false;

        if (_seenIds.Count > 2000)
        {
            long cutoff = nowMs - (_maxClockSkewSeconds * 2000L);
            foreach (var kvp in _seenIds)
            {
                if (kvp.Value < cutoff)
                    _seenIds.TryRemove(kvp.Key, out _);
            }

            // מניעת גדילת יתר במקרה של הצפת מזהים חוקיים בחלון הזמן
            if (_seenIds.Count > 10000)
                _seenIds.Clear();
        }

        return true;
    }
}
