using System.Text.Json;
using Npgsql;
using OsiNetworkCore.OsiModel;

namespace MyLoginProject.Data;

/// <summary>
/// מודל היסטוריית סימולציה שמורה במסד הנתונים.
/// </summary>
public sealed record SimulationRecord(
    int Id,
    int UserId,
    string SourceChannel,
    string InputData,
    string RecoveredData,
    bool IntegrityVerified,
    OsiSimulationResult? Details,
    DateTimeOffset CreatedAt
);

/// <summary>
/// שכבת גישה לנתוני הסימולציות (טבלת Simulations).
/// </summary>
public sealed class SimulationRepository
{
    private readonly DatabaseContext _db;

    public SimulationRepository(DatabaseContext db)
    {
        _db = db;
    }

    public async Task<int> SaveAsync(int userId, string sourceChannel, OsiSimulationResult result)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = BuildInsertCommand(connection, userId, sourceChannel, result);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync());
    }

    public int Save(int userId, string sourceChannel, OsiSimulationResult result)
    {
        using var connection = _db.CreateConnection();
        connection.Open();
        using var cmd = BuildInsertCommand(connection, userId, sourceChannel, result);
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    public async Task<List<SimulationRecord>> GetByUserAsync(int userId, int limit = 25)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            SELECT Id, UserId, SourceChannel, InputData, RecoveredData, IntegrityVerified, StepsJson, CreatedAt
            FROM Simulations
            WHERE UserId = @userId
            ORDER BY CreatedAt DESC
            LIMIT @limit;
        ";
        cmd.Parameters.AddWithValue("@userId", userId);
        cmd.Parameters.AddWithValue("@limit", Math.Clamp(limit, 1, 100));

        var list = new List<SimulationRecord>();
        using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            string stepsJson = reader.IsDBNull(6) ? "" : reader.GetString(6);
            OsiSimulationResult? details = null;
            if (!string.IsNullOrEmpty(stepsJson))
            {
                try { details = JsonSerializer.Deserialize<OsiSimulationResult>(stepsJson); }
                catch (Exception ex) { Console.WriteLine($"[SimulationRepository] שגיאת פענוח JSON: {ex.Message}"); }
            }

            list.Add(new SimulationRecord(
                reader.GetInt32(0),
                reader.GetInt32(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetBoolean(5),
                details,
                reader.GetFieldValue<DateTimeOffset>(7)
            ));
        }
        return list;
    }

    public async Task<bool> DeleteForUserAsync(int id, int userId)
    {
        using var connection = _db.CreateConnection();
        await connection.OpenAsync();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM Simulations WHERE Id = @id AND UserId = @userId;";
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@userId", userId);
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    private static NpgsqlCommand BuildInsertCommand(NpgsqlConnection connection, int userId, string sourceChannel, OsiSimulationResult result)
    {
        var cmd = connection.CreateCommand();
        cmd.CommandText = @"
            INSERT INTO Simulations (UserId, SourceChannel, InputData, RecoveredData, IntegrityVerified, StepsJson)
            VALUES (@userId, @channel, @input, @recovered, @integrity, @steps)
            RETURNING Id;
        ";
        cmd.Parameters.AddWithValue("@userId", userId);
        cmd.Parameters.AddWithValue("@channel", sourceChannel);
        cmd.Parameters.AddWithValue("@input", result.OriginalData);
        cmd.Parameters.AddWithValue("@recovered", result.FinalRecoveredData);
        cmd.Parameters.AddWithValue("@integrity", result.IntegrityVerified);
        cmd.Parameters.AddWithValue("@steps", JsonSerializer.Serialize(result));
        return cmd;
    }
}
