using Npgsql;
using MyLoginProject.Models;

namespace MyLoginProject.Data;

/// <summary>
/// שכבת גישה מרוכזת לנתוני משתמשים (Repository) – מבטלת כפילות SQL בין Endpoints ל-SocketServer.
/// </summary>
public sealed class UserRepository
{
    private readonly DatabaseContext _db;

    public UserRepository(DatabaseContext db)
    {
        _db = db;
    }

    public async Task<User?> GetByEmailAsync(string email)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = BuildGetByEmailCommand(connection, email);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? MapUser(reader) : null;
    }

    public User? GetByEmail(string email)
    {
        using var connection = _db.CreateConnection();
        connection.Open();
        using var cmd = BuildGetByEmailCommand(connection, email);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? MapUser(reader) : null;
    }

    public async Task<User?> GetByIdAsync(int id)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = BaseSelectSql + " WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? MapUser(reader) : null;
    }

    public User? GetSocketSessionState(int id)
    {
        using var connection = _db.CreateConnection();
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT Id, IsVerified, Role, SocketSessionId FROM Users WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        return new User
        {
            Id = reader.GetInt32(0),
            IsVerified = !reader.IsDBNull(1) && reader.GetBoolean(1),
            Role = reader.IsDBNull(2) ? "User" : reader.GetString(2),
            SocketSessionId = reader.IsDBNull(3) ? null : reader.GetString(3)
        };
    }

    public async Task<List<User>> GetAllUsersAsync()
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = BaseSelectSql + " ORDER BY Id;";
        using var reader = await cmd.ExecuteReaderAsync();

        var list = new List<User>();
        while (await reader.ReadAsync())
        {
            list.Add(MapUser(reader));
        }
        return list;
    }

    public async Task<bool> DeleteAsync(int id)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM Users WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    public async Task<bool> UpdateRoleAndRevokeSessionsAsync(int id, string role)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE Users SET Role = @role, ActiveSessionId = NULL, SocketSessionId = NULL WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@role", role);
        cmd.Parameters.AddWithValue("@id", id);
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    public async Task<(long Total, long Verified, long Admins)> GetStatsAsync()
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            SELECT 
                COUNT(*),
                COUNT(CASE WHEN IsVerified = TRUE THEN 1 END),
                COUNT(CASE WHEN Role = 'Admin' THEN 1 END)
            FROM Users;
        ";
        using var reader = await cmd.ExecuteReaderAsync();
        if (await reader.ReadAsync())
            return (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2));
        return (0, 0, 0);
    }

    public async Task SetWebSessionAsync(int userId, string sessionId)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE Users SET FailedAttempts = 0, LockedUntil = NULL, ActiveSessionId = @sid WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@sid", sessionId);
        cmd.Parameters.AddWithValue("@id", userId);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task ClearWebSessionAsync(int userId)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE Users SET ActiveSessionId = NULL WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@id", userId);
        await cmd.ExecuteNonQueryAsync();
    }

    public void SetSocketSession(int userId, string sessionId)
    {
        using var connection = _db.CreateConnection();
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE Users SET FailedAttempts = 0, LockedUntil = NULL, SocketSessionId = @sid WHERE Id = @id;";
        cmd.Parameters.AddWithValue("@sid", sessionId);
        cmd.Parameters.AddWithValue("@id", userId);
        cmd.ExecuteNonQuery();
    }

    public void ClearSocketSession(int userId, string sessionId)
    {
        using var connection = _db.CreateConnection();
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE Users SET SocketSessionId = NULL WHERE Id = @id AND SocketSessionId = @sid;";
        cmd.Parameters.AddWithValue("@id", userId);
        cmd.Parameters.AddWithValue("@sid", sessionId);
        cmd.ExecuteNonQuery();
    }

    private const string BaseSelectSql = @"
        SELECT Id, Fullname, Email, Password, IsVerified, Role, FailedAttempts, LockedUntil,
               VerificationCode, CodePurpose, CodeExpiresAt, LastCodeSentAt, ActiveSessionId, SocketSessionId
        FROM Users
    ";

    private static NpgsqlCommand BuildGetByEmailCommand(NpgsqlConnection connection, string email)
    {
        var cmd = connection.CreateCommand();
        cmd.CommandText = BaseSelectSql + " WHERE LOWER(TRIM(Email)) = @email;";
        cmd.Parameters.AddWithValue("@email", email.Trim().ToLowerInvariant());
        return cmd;
    }

    private static User MapUser(NpgsqlDataReader r) => new()
    {
        Id = r.GetInt32(0),
        Fullname = r.IsDBNull(1) ? "" : r.GetString(1),
        Email = r.GetString(2),
        PasswordHash = r.IsDBNull(3) ? "" : r.GetString(3),
        IsVerified = !r.IsDBNull(4) && r.GetBoolean(4),
        Role = r.IsDBNull(5) ? "User" : r.GetString(5),
        FailedAttempts = r.IsDBNull(6) ? 0 : r.GetInt32(6),
        LockedUntil = r.IsDBNull(7) ? null : r.GetFieldValue<DateTimeOffset>(7),
        VerificationCode = r.IsDBNull(8) ? null : r.GetString(8),
        CodePurpose = r.IsDBNull(9) ? null : r.GetString(9),
        CodeExpiresAt = r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10),
        LastCodeSentAt = r.IsDBNull(11) ? null : r.GetFieldValue<DateTimeOffset>(11),
        ActiveSessionId = r.IsDBNull(12) ? null : r.GetString(12),
        SocketSessionId = r.IsDBNull(13) ? null : r.GetString(13)
    };
}
