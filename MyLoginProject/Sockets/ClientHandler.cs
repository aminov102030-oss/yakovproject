using System.Security.Cryptography;
using Npgsql;
using OsiNetworkCore;
using MyLoginProject.Data;
using MyLoginProject.Services;

namespace MyLoginProject.Sockets;

/// <summary>
/// מטפל בלקוח TCP יחיד על גבי Thread ייעודי עם ערוץ מוצפן RSA + AES-GCM.
/// </summary>
public sealed class ClientHandler : IDisposable
{
    private readonly int _clientId;
    private readonly MySocket _socket;
    private readonly RSA _serverRsa;
    private readonly SocketServer _server;
    private readonly DatabaseContext _db;
    private readonly AuthService _auth;
    private readonly ReplayGuard _replayGuard;

    private EncryptedChannel? _channel;
    private Thread? _thread;
    private volatile bool _running;
    private readonly object _authLock = new();

    public int ClientId => _clientId;
    public string RemoteEndpoint { get; }
    public bool IsAuthenticated { get { lock (_authLock) return _isAuthenticated; } }
    public string? AuthenticatedEmail { get { lock (_authLock) return _authenticatedEmail; } }
    public string? AuthenticatedFullname { get { lock (_authLock) return _authenticatedFullname; } }
    public string? AuthenticatedRole { get { lock (_authLock) return _authenticatedRole; } }
    public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.UtcNow;

    private bool _isAuthenticated;
    private string? _authenticatedEmail;
    private string? _authenticatedFullname;
    private string? _authenticatedRole;

    public object GetSummary()
    {
        lock (_authLock)
        {
            return new
            {
                clientId = _clientId,
                remoteEndpoint = RemoteEndpoint,
                isAuthenticated = _isAuthenticated,
                email = _authenticatedEmail ?? "-",
                fullname = _authenticatedFullname ?? "-",
                role = _authenticatedRole ?? "Guest",
                connectedAt = ConnectedAt
            };
        }
    }

    public ClientHandler(
        int clientId,
        MySocket socket,
        RSA serverRsa,
        SocketServer server,
        DatabaseContext db,
        AuthService auth,
        ReplayGuard replayGuard)
    {
        _clientId = clientId;
        _socket = socket;
        _serverRsa = serverRsa;
        _server = server;
        _db = db;
        _auth = auth;
        _replayGuard = replayGuard;
        RemoteEndpoint = socket.RemoteEndPoint?.ToString() ?? "unknown";
    }

    public void Start()
    {
        _running = true;
        _thread = new Thread(Run)
        {
            IsBackground = true,
            Name = $"SocketClientHandler-{_clientId}"
        };
        _thread.Start();
    }

    private void Run()
    {
        Console.WriteLine($"[SocketServer] לקוח #{_clientId} התחבר מ-{RemoteEndpoint} (Thread: {Thread.CurrentThread.Name})");
        try
        {
            // שלב 1: לחיצת יד מוצפנת (RSA-2048 -> AES-256-GCM)
            _channel = EncryptedChannel.PerformServerHandshake(_socket, _serverRsa);
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} השלים לחיצת יד מוצפנת (RSA + AES-GCM).");

            // שלב 2: לולאת קבלת הודעות מוצפנות עד ניתוק / Timeout
            while (_running && _socket.Connected)
            {
                string? rawJson = _channel.ReceiveEncrypted();
                if (rawJson == null)
                    break;

                SocketMessage? msg;
                try
                {
                    msg = SocketMessage.FromJson(rawJson);
                }
                catch
                {
                    SendSafe(SocketMessage.CreateError("INVALID_FORMAT", "פורמט הודעה אינו תקין."));
                    continue;
                }

                if (msg == null || string.IsNullOrWhiteSpace(msg.Type))
                {
                    SendSafe(SocketMessage.CreateError("EMPTY_MESSAGE", "הודעה ריקה."));
                    continue;
                }

                if (!_replayGuard.ValidateAndTrack(msg.MessageId, msg.Timestamp))
                {
                    SendSafe(SocketMessage.CreateError("REPLAY_DETECTED", "הודעה ישנה או כפולה נדחתה (Replay Protection)."));
                    continue;
                }

                _server.IncrementMessageCount();
                bool keepAlive = HandleMessage(msg);
                if (!keepAlive)
                    break;
            }
        }
        catch (CryptographicException)
        {
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} נותק עקב שגיאת הצפנה/אימות תג.");
        }
        catch (IOException ex)
        {
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} נותק ({ex.Message}).");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SocketServer] שגיאה בטיפול בלקוח #{_clientId}: {ex.Message}");
        }
        finally
        {
            Stop();
            _server.RemoveClient(this);
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} ({RemoteEndpoint}) נסגר והוסר מהרשימה.");
        }
    }

    private bool HandleMessage(SocketMessage msg)
    {
        switch (msg.Type)
        {
            case SocketMessageTypes.Ping:
                SendSafe(SocketMessage.Create(SocketMessageTypes.Ok, new Dictionary<string, string>
                {
                    ["reply"] = "PONG",
                    ["clientId"] = _clientId.ToString(),
                    ["encrypted"] = "AES-256-GCM"
                }));
                return true;

            case SocketMessageTypes.Login:
                HandleLogin(msg);
                return true;

            case SocketMessageTypes.StartSim:
                if (!IsAuthenticated)
                {
                    SendSafe(SocketMessage.CreateError("UNAUTHORIZED", "נדרשת הזדהות (LOGIN) לפני הפעלת סימולציה."));
                    return true;
                }

                string simInput = msg.Fields.GetValueOrDefault("data", "Hello OSI");
                SendSafe(SocketMessage.Create(SocketMessageTypes.Ok, new Dictionary<string, string>
                {
                    ["reply"] = "SIM_STARTED",
                    ["data"] = simInput,
                    ["user"] = AuthenticatedFullname ?? AuthenticatedEmail ?? "User"
                }));
                return true;

            case SocketMessageTypes.SendPacket:
                if (!IsAuthenticated)
                {
                    SendSafe(SocketMessage.CreateError("UNAUTHORIZED", "נדרשת הזדהות (LOGIN) לפני שליחת חבילה."));
                    return true;
                }

                string payload = msg.Fields.GetValueOrDefault("data", "");
                if (string.IsNullOrWhiteSpace(payload) || payload.Length > 2048)
                {
                    SendSafe(SocketMessage.CreateError("INVALID_PAYLOAD", "תוכן החבילה חייב להכיל 1-2048 תווים."));
                    return true;
                }

                SendSafe(SocketMessage.Create(SocketMessageTypes.LayerResult, new Dictionary<string, string>
                {
                    ["status"] = "PROCESSED",
                    ["originalData"] = payload,
                    ["summary"] = $"[TCP Socket AES-GCM] החבילה '{payload}' התקבלה ופוענחה בהצלחה בשרת.",
                    ["processedBy"] = Thread.CurrentThread.Name ?? "Worker"
                }));
                return true;

            case SocketMessageTypes.Logout:
                SendSafe(SocketMessage.Create(SocketMessageTypes.Ok, new Dictionary<string, string>
                {
                    ["reply"] = "GOODBYE"
                }));
                return false;

            default:
                SendSafe(SocketMessage.CreateError("UNKNOWN_TYPE", $"סוג הודעה לא מוכר: {msg.Type}"));
                return true;
        }
    }

    private void HandleLogin(SocketMessage msg)
    {
        string email = msg.Fields.GetValueOrDefault("email", "").Trim().ToLowerInvariant();
        string password = msg.Fields.GetValueOrDefault("password", "");

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
        {
            SendSafe(SocketMessage.CreateError("MISSING_CREDENTIALS", "נא לספק אימייל וסיסמה."));
            return;
        }

        try
        {
            using var connection = _db.CreateConnection();
            connection.Open();

            var cmd = connection.CreateCommand();
            cmd.CommandText = @"
                SELECT Id, Fullname, Password, IsVerified, Role, LockedUntil
                FROM Users WHERE LOWER(TRIM(Email)) = @email;
            ";
            cmd.Parameters.AddWithValue("@email", email);

            int userId = 0;
            string fullname = "";
            string hash = "";
            bool isVerified = false;
            string role = "User";
            DateTimeOffset? lockedUntil = null;
            bool found = false;

            using (var reader = cmd.ExecuteReader())
            {
                if (reader.Read())
                {
                    found = true;
                    userId = reader.GetInt32(0);
                    fullname = reader.IsDBNull(1) ? "" : reader.GetString(1);
                    hash = reader.IsDBNull(2) ? "" : reader.GetString(2);
                    isVerified = !reader.IsDBNull(3) && reader.GetBoolean(3);
                    role = reader.IsDBNull(4) ? "User" : reader.GetString(4);
                    lockedUntil = reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5);
                }
            }

            if (!found)
            {
                SendSafe(SocketMessage.CreateError("AUTH_FAILED", "אימייל או סיסמה שגויים."));
                return;
            }

            if (lockedUntil.HasValue && lockedUntil.Value > DateTimeOffset.UtcNow)
            {
                SendSafe(SocketMessage.CreateError("ACCOUNT_LOCKED", "החשבון נעול זמנית עקב ניסיונות כושלים."));
                return;
            }

            if (!_auth.VerifyPassword(password, hash))
            {
                bool lockedNow = _auth.RecordFailedAttemptAtomic(connection, userId, invalidateCode: false);
                SendSafe(SocketMessage.CreateError(
                    lockedNow ? "ACCOUNT_LOCKED" : "AUTH_FAILED",
                    lockedNow ? "החשבון ננעל ל-15 דקות עקב ריבוי ניסיונות כושלים." : "אימייל או סיסמה שגויים."));
                return;
            }

            if (!isVerified)
            {
                SendSafe(SocketMessage.CreateError("NOT_VERIFIED", "החשבון טרם אומת במייל."));
                return;
            }

            var resetCmd = connection.CreateCommand();
            resetCmd.CommandText = "UPDATE Users SET FailedAttempts = 0, LockedUntil = NULL WHERE Id = @id;";
            resetCmd.Parameters.AddWithValue("@id", userId);
            resetCmd.ExecuteNonQuery();

            lock (_authLock)
            {
                _authenticatedEmail = email;
                _authenticatedFullname = fullname;
                _authenticatedRole = role;
                _isAuthenticated = true;
            }

            SendSafe(SocketMessage.Create(SocketMessageTypes.Ok, new Dictionary<string, string>
            {
                ["reply"] = "LOGIN_OK",
                ["fullname"] = fullname,
                ["role"] = role,
                ["clientId"] = _clientId.ToString()
            }));
        }
        catch (Exception)
        {
            SendSafe(SocketMessage.CreateError("SERVER_ERROR", "שגיאה באימות מול מסד הנתונים."));
        }
    }

    private void SendSafe(SocketMessage message)
    {
        try
        {
            _channel?.SendEncrypted(message.ToJson());
        }
        catch { }
    }

    public void Stop()
    {
        _running = false;
        try { _channel?.Dispose(); } catch { }
        try { _socket.Dispose(); } catch { }
    }

    public void Dispose()
    {
        Stop();
    }
}
