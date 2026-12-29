using System;

namespace MyLoginProject.Models;

/// <summary>
/// מחלקת מודל של משתמש במערכת (Domain Model).
/// </summary>
public sealed class User
{
    public int Id { get; set; }
    public string Fullname { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public bool IsVerified { get; set; }
    public string Role { get; set; } = "User";
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public string? VerificationCode { get; set; }
    public string? CodePurpose { get; set; }
    public DateTimeOffset? CodeExpiresAt { get; set; }
    public DateTimeOffset? LastCodeSentAt { get; set; }
    public string? ActiveSessionId { get; set; }
    public string? SocketSessionId { get; set; }

    public bool IsLockedOut() => LockedUntil.HasValue && LockedUntil.Value > DateTimeOffset.UtcNow;

    /// <summary>
    /// המרה ל-DTO בטוח לתצוגה ללא גיבוב סיסמה או טוקנים רגישים.
    /// </summary>
    public UserDto ToDto() => new(Id, Fullname, Email, IsVerified, Role);
}
