namespace MyLoginProject.Models;

/// <summary>
/// מודל תצוגה בטוח של משתמש לפאנל הניהול (ללא חשיפת גיבוב סיסמה).
/// </summary>
public record UserDto(
    int Id,
    string Fullname,
    string Email,
    bool IsVerified,
    string Role
);

public record RegisterRequest(string Fullname, string Email, string Password);
public record VerifyRequest(string Email, string Code);
public record ResendCodeRequest(string Email);
public record LoginRequest(string Email, string Password, bool RememberMe = false);
public record ForgotPasswordRequest(string Email);
public record VerifyResetCodeRequest(string Email, string Code);
public record ResetPasswordRequest(string Email, string Code, string NewPassword);
public record UpdateRoleRequest(string Role);
public record SimulateRequest(
    string Data,
    string? Protocol = "HTTPS",
    string? Medium = "Ethernet",
    bool UseHandshake = true,
    string? SourceIp = "192.168.1.10",
    string? DestinationIp = "93.184.216.34"
);
