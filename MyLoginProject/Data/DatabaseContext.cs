using Npgsql;

namespace MyLoginProject.Data;

/// <summary>
/// ניהול החיבור והאתחול של מסד הנתונים PostgreSQL.
/// </summary>
public class DatabaseContext
{
    private readonly string _connectionString;

    public DatabaseContext(string connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new ArgumentException("Connection string cannot be empty.", nameof(connectionString));

        _connectionString = connectionString;
    }

    public NpgsqlConnection CreateConnection()
    {
        return new NpgsqlConnection(_connectionString);
    }

    public async Task<bool> TestConnectionAsync()
    {
        try
        {
            using var connection = CreateConnection();
            await connection.OpenAsync();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Initialize()
    {
        try
        {
            using var connection = CreateConnection();
            connection.Open();

            var command = connection.CreateCommand();
            command.CommandText = @"
                CREATE TABLE IF NOT EXISTS Users (
                    Id SERIAL PRIMARY KEY,
                    Fullname TEXT,
                    Email TEXT UNIQUE,
                    Password TEXT,
                    IsVerified BOOLEAN DEFAULT FALSE,
                    VerificationCode TEXT,
                    CodePurpose TEXT NULL,
                    Role TEXT DEFAULT 'User',
                    FailedAttempts INTEGER NOT NULL DEFAULT 0,
                    LockedUntil TIMESTAMPTZ NULL,
                    CodeExpiresAt TIMESTAMPTZ NULL,
                    LastCodeSentAt TIMESTAMPTZ NULL,
                    ActiveSessionId TEXT NULL
                );
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS IsVerified BOOLEAN DEFAULT FALSE;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS VerificationCode TEXT;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS CodePurpose TEXT NULL;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS Role TEXT DEFAULT 'User';
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS FailedAttempts INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS LockedUntil TIMESTAMPTZ NULL;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS CodeExpiresAt TIMESTAMPTZ NULL;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS LastCodeSentAt TIMESTAMPTZ NULL;
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS ActiveSessionId TEXT NULL;

                -- הגדרת מנהל ראשי כברירת מחדל אם קיים המייל של המערכת
                UPDATE Users 
                SET Role = 'Admin' 
                WHERE LOWER(TRIM(Email)) = 'aminov102030@gmail.com';
            ";
            command.ExecuteNonQuery();
            Console.WriteLine("[DB SUCCESS] Database connected and security schema initialized.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DB ERROR]: {ex.Message}");
            throw;
        }
    }
}
