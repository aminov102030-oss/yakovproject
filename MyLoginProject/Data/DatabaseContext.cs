using Npgsql;

namespace MyLoginProject.Data;

/// <summary>
/// ניהול החיבור והאתחול של מסד הנתונים PostgreSQL (טבלאות Users ו-Simulations).
/// </summary>
public class DatabaseContext
{
    private readonly string _connectionString;
    private readonly string? _initialAdminEmail;

    public DatabaseContext(string connectionString, string? initialAdminEmail = null)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new ArgumentException("Connection string cannot be empty.", nameof(connectionString));

        _connectionString = connectionString;
        _initialAdminEmail = string.IsNullOrWhiteSpace(initialAdminEmail)
            ? null
            : initialAdminEmail.Trim().ToLowerInvariant();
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
        catch (Exception ex)
        {
            Console.WriteLine($"[DB TEST ERROR]: {ex.Message}");
            return false;
        }
    }

    public void Initialize()
    {
        try
        {
            using var connection = CreateConnection();
            connection.Open();

            using var command = connection.CreateCommand();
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
                    ActiveSessionId TEXT NULL,
                    SocketSessionId TEXT NULL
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
                ALTER TABLE Users ADD COLUMN IF NOT EXISTS SocketSessionId TEXT NULL;

                CREATE TABLE IF NOT EXISTS Simulations (
                    Id SERIAL PRIMARY KEY,
                    UserId INTEGER NOT NULL REFERENCES Users(Id) ON DELETE CASCADE,
                    SourceChannel TEXT NOT NULL,
                    InputData TEXT NOT NULL,
                    RecoveredData TEXT NOT NULL,
                    IntegrityVerified BOOLEAN NOT NULL DEFAULT TRUE,
                    StepsJson TEXT NOT NULL,
                    CreatedAt TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_simulations_user_created ON Simulations(UserId, CreatedAt DESC);
            ";
            command.ExecuteNonQuery();

            if (!string.IsNullOrEmpty(_initialAdminEmail))
            {
                using var promoteCmd = connection.CreateCommand();
                promoteCmd.CommandText = "UPDATE Users SET Role = 'Admin' WHERE LOWER(TRIM(Email)) = @email;";
                promoteCmd.Parameters.AddWithValue("@email", _initialAdminEmail);
                promoteCmd.ExecuteNonQuery();
            }

            Console.WriteLine("[DB SUCCESS] Database connected; Users and Simulations tables initialized.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DB ERROR]: {ex.Message}");
            throw;
        }
    }
}
