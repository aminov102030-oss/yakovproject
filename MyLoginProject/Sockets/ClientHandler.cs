using System.Security.Cryptography;
using System.Text.Json;
using OsiNetworkCore;
using OsiNetworkCore.OsiModel;
using MyLoginProject.Data;
using MyLoginProject.Models;
using MyLoginProject.Services;

namespace MyLoginProject.Sockets;

/// <summary>
/// מטפל בלקוח TCP יחיד על גבי Thread ייעודי עם:
/// - Handshake קצר-זמן (10 שניות) ואימות זהות RSA-PSS + AES-256-GCM (עם מונה רצף).
/// - הגנת Brute Force לכל חיבור (השהיה וניתוק אחרי 3 כישלונות).
/// - בדיקת Session ותפקיד מול מסד הנתונים לפני כל פקודת סימולציה.
/// - הרצת סימולציית 7 שכבות OSI מלאה ושמירתה בטבלת Simulations.
/// </summary>
public sealed class ClientHandler : IDisposable
{
    private const int HandshakeTimeoutMs = 10_000;
    private const int SessionTimeoutMs = 60_000;
    private const int MaxLoginFailuresPerConnection = 3;

    private readonly int _clientId;
    private readonly MySocket _socket;
    private readonly RSA _serverRsa;
    private readonly SocketServer _server;
    private readonly DatabaseContext _db;
    private readonly UserRepository _users;
    private readonly SimulationRepository _simulations;
    private readonly OsiSimulatorProcessor _osiProcessor;
    private readonly AuthService _auth;
    private readonly ReplayGuard _replayGuard;

    private EncryptedChannel? _channel;
    private Thread? _thread;
    private volatile bool _running;
    private int _loginFailuresInConnection;
    private readonly object _authLock = new();

    private bool _isAuthenticated;
    private int? _authenticatedUserId;
    private string? _socketSessionId;
    private string? _authenticatedEmail;
    private string? _authenticatedFullname;
    private string? _authenticatedRole;

    public int ClientId => _clientId;
    public string RemoteIp { get; }
    public string RemoteEndpoint { get; }
    public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.UtcNow;

    public ClientHandler(
        int clientId,
        MySocket socket,
        string remoteIp,
        RSA serverRsa,
        SocketServer server,
        DatabaseContext db,
        UserRepository users,
        SimulationRepository simulations,
        OsiSimulatorProcessor osiProcessor,
        AuthService auth,
        ReplayGuard replayGuard)
    {
        _clientId = clientId;
        _socket = socket;
        RemoteIp = remoteIp;
        _serverRsa = serverRsa;
        _server = server;
        _db = db;
        _users = users;
        _simulations = simulations;
        _osiProcessor = osiProcessor;
        _auth = auth;
        _replayGuard = replayGuard;
        RemoteEndpoint = socket.RemoteEndPoint?.ToString() ?? "unknown";
    }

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
            // Timeout קצר לשלב לחיצת היד נגד חיבורים איטיים (Slowloris/DoS)
            _socket.SetTimeouts(HandshakeTimeoutMs, HandshakeTimeoutMs);
            _channel = EncryptedChannel.PerformServerHandshake(_socket, _serverRsa);
            _socket.SetTimeouts(SessionTimeoutMs, 10_000);
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} השלים לחיצת יד מוצפנת (RSA-PSS + AES-256-GCM).");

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
                catch (Exception ex)
                {
                    Console.WriteLine($"[SocketServer] לקוח #{_clientId} שלח JSON לא תקין: {ex.Message}");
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
        catch (CryptographicException ex)
        {
            Console.WriteLine($"[SocketServer] לקוח #{_clientId} נותק עקב שגיאת הצפנה/רצף: {ex.Message}");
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
            ClearSocketSessionInDb();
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
                return HandleLogin(msg);

            case SocketMessageTypes.StartSim:
            case SocketMessageTypes.SendPacket:
                return HandleSimulation(msg);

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

    /// <summary>
    /// מאמת שהמשתמש עדיין קיים, מאומת, ותפקידו/ה-Session שלו לא בוטלו (איפוס סיסמה/מחיקה/שינוי תפקיד).
    /// </summary>
    private bool EnsureActiveAuthorizedSession(out int userId)
    {
        userId = 0;
        string? expectedRole;
        string? expectedSessionId;

        lock (_authLock)
        {
            if (!_isAuthenticated || !_authenticatedUserId.HasValue || string.IsNullOrEmpty(_socketSessionId))
            {
                SendSafe(SocketMessage.CreateError("UNAUTHORIZED", "נדרשת הזדהות (LOGIN) לפני הפעלת סימולציה."));
                return false;
            }
            userId = _authenticatedUserId.Value;
            expectedRole = _authenticatedRole;
            expectedSessionId = _socketSessionId;
        }

        try
        {
            User? dbState = _users.GetSocketSessionState(userId);
            if (dbState == null || !dbState.IsVerified || dbState.Role != expectedRole || dbState.SocketSessionId != expectedSessionId)
            {
                lock (_authLock)
                {
                    _isAuthenticated = false;
                    _authenticatedUserId = null;
                    _socketSessionId = null;
                }
                SendSafe(SocketMessage.CreateError("SESSION_REVOKED", "ההתחברות בוטלה (איפוס סיסמה, שינוי תפקיד או התחברות חדשה). יש להתחבר מחדש."));
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SocketServer] שגיאת בדיקת Session ללקוח #{_clientId}: {ex.Message}");
            SendSafe(SocketMessage.CreateError("SERVER_ERROR", "שגיאה בבדיקת ההרשאה מול המסד."));
            return false;
        }
    }

    private bool HandleSimulation(SocketMessage msg)
    {
        if (!EnsureActiveAuthorizedSession(out int userId))
            return false;

        string payload = msg.Fields.GetValueOrDefault("data", "");
        if (string.IsNullOrWhiteSpace(payload) || payload.Length > 1024)
        {
            SendSafe(SocketMessage.CreateError("INVALID_PAYLOAD", "תוכן החבילה חייב להכיל 1-1024 תווים."));
            return true;
        }

        try
        {
            bool useHandshake = !msg.Fields.TryGetValue("useHandshake", out var hsVal)
                || !bool.TryParse(hsVal, out var parsedHs)
                || parsedHs;
            var options = new OsiSimulationOptions(
                Protocol: msg.Fields.GetValueOrDefault("protocol", "HTTPS"),
                Medium: msg.Fields.GetValueOrDefault("medium", "Ethernet"),
                UseHandshake: useHandshake,
                SourceIp: msg.Fields.GetValueOrDefault("sourceIp", "192.168.1.10"),
                DestinationIp: msg.Fields.GetValueOrDefault("destinationIp", "93.184.216.34")
            );
            OsiSimulationResult result = _osiProcessor.RunSimulation(payload, options);
            int simId = _simulations.Save(userId, "TCP_SOCKET", result);

            SendSafe(SocketMessage.Create(SocketMessageTypes.LayerResult, new Dictionary<string, string>
            {
                ["simulationId"] = simId.ToString(),
                ["status"] = result.IntegrityVerified ? "INTEGRITY_OK" : "INTEGRITY_FAILED",
                ["originalData"] = result.OriginalData,
                ["recoveredData"] = result.FinalRecoveredData,
                ["layerCount"] = result.EncapsulationSteps.Count.ToString(),
                ["stepsJson"] = JsonSerializer.Serialize(result),
                ["processedBy"] = Thread.CurrentThread.Name ?? "Worker"
            }));
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SocketServer] שגיאת סימולציה ללקוח #{_clientId}: {ex.Message}");
            SendSafe(SocketMessage.CreateError("SIM_ERROR", "אירעה שגיאה בהרצת סימולציית 7 השכבות."));
            return true;
        }
    }

    private bool HandleLogin(SocketMessage msg)
    {
        string email = msg.Fields.GetValueOrDefault("email", "").Trim().ToLowerInvariant();
        string password = msg.Fields.GetValueOrDefault("password", "");

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
        {
            SendSafe(SocketMessage.CreateError("MISSING_CREDENTIALS", "נא לספק אימייל וסיסמה."));
            return true;
        }

        try
        {
            User? user = _users.GetByEmail(email);
            if (user == null)
            {
                return HandleConnectionLoginFailure("AUTH_FAILED", "אימייל או סיסמה שגויים.");
            }

            if (user.IsLockedOut())
            {
                SendSafe(SocketMessage.CreateError("ACCOUNT_LOCKED", "החשבון נעול זמנית עקב ניסיונות כושלים."));
                return false;
            }

            if (!_auth.VerifyPassword(password, user.PasswordHash))
            {
                using var conn = _db.CreateConnection();
                conn.Open();
                bool lockedNow = _auth.RecordFailedAttemptAtomic(conn, user.Id, invalidateCode: false);
                if (lockedNow)
                {
                    SendSafe(SocketMessage.CreateError("ACCOUNT_LOCKED", "החשבון ננעל ל-15 דקות עקב ריבוי ניסיונות כושלים."));
                    return false;
                }
                return HandleConnectionLoginFailure("AUTH_FAILED", "אימייל או סיסמה שגויים.");
            }

            if (!user.IsVerified)
            {
                SendSafe(SocketMessage.CreateError("NOT_VERIFIED", "החשבון טרם אומת במייל."));
                return true;
            }

            string sessionId = Guid.NewGuid().ToString("N");
            _users.SetSocketSession(user.Id, sessionId);
            _loginFailuresInConnection = 0;

            lock (_authLock)
            {
                _authenticatedUserId = user.Id;
                _socketSessionId = sessionId;
                _authenticatedEmail = user.Email;
                _authenticatedFullname = user.Fullname;
                _authenticatedRole = user.Role;
                _isAuthenticated = true;
            }

            SendSafe(SocketMessage.Create(SocketMessageTypes.Ok, new Dictionary<string, string>
            {
                ["reply"] = "LOGIN_OK",
                ["fullname"] = user.Fullname,
                ["role"] = user.Role,
                ["clientId"] = _clientId.ToString()
            }));
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SocketServer] שגיאת התחברות ללקוח #{_clientId}: {ex.Message}");
            SendSafe(SocketMessage.CreateError("SERVER_ERROR", "שגיאה באימות מול מסד הנתונים."));
            return true;
        }
    }

    private bool HandleConnectionLoginFailure(string code, string message)
    {
        _loginFailuresInConnection++;
        Thread.Sleep(400 * _loginFailuresInConnection);
        if (_loginFailuresInConnection >= MaxLoginFailuresPerConnection)
        {
            SendSafe(SocketMessage.CreateError("TOO_MANY_FAILURES", "בוצעו 3 ניסיונות התחברות כושלים בחיבור זה – החיבור נסגר."));
            return false;
        }
        SendSafe(SocketMessage.CreateError(code, message));
        return true;
    }

    private void ClearSocketSessionInDb()
    {
        int? userId;
        string? sessionId;
        lock (_authLock)
        {
            userId = _authenticatedUserId;
            sessionId = _socketSessionId;
        }
        if (userId.HasValue && !string.IsNullOrEmpty(sessionId))
        {
            try { _users.ClearSocketSession(userId.Value, sessionId); }
            catch (Exception ex) { Console.WriteLine($"[SocketServer] ClearSocketSession error: {ex.Message}"); }
        }
    }

    private void SendSafe(SocketMessage message)
    {
        try
        {
            _channel?.SendEncrypted(message.ToJson());
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SocketServer] SendSafe error for client #{_clientId}: {ex.Message}");
        }
    }

    public void Stop()
    {
        _running = false;
        try { _channel?.Dispose(); } catch (Exception ex) { Console.WriteLine($"[SocketServer] Channel dispose: {ex.Message}"); }
        try { _socket.Dispose(); } catch (Exception ex) { Console.WriteLine($"[SocketServer] Socket dispose: {ex.Message}"); }
    }

    public void Dispose()
    {
        Stop();
    }
}
