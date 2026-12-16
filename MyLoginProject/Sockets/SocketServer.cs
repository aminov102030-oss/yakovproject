using System.Security.Cryptography;
using OsiNetworkCore;
using MyLoginProject.Data;
using MyLoginProject.Services;

namespace MyLoginProject.Sockets;

/// <summary>
/// שרת TCP Socket מקבילי המשתמש ב-MySocket, לולאת Accept על Thread ייעודי,
/// ClientHandler ב-Thread נפרד לכל לקוח, ורשימת לקוחות מוגנת ב-lock.
/// </summary>
public sealed class SocketServer : IDisposable
{
    private readonly int _port;
    private readonly DatabaseContext _db;
    private readonly AuthService _auth;
    private readonly RSA _serverRsa;
    private readonly ReplayGuard _replayGuard = new(maxClockSkewSeconds: 60);

    private readonly List<ClientHandler> _clients = new();
    private readonly object _clientsLock = new();

    private MySocket? _listenerSocket;
    private Thread? _acceptThread;
    private volatile bool _isRunning;
    private int _nextClientId;
    private long _totalMessagesProcessed;

    public bool IsRunning => _isRunning;
    public int Port => _port;
    public long TotalMessagesProcessed => Interlocked.Read(ref _totalMessagesProcessed);

    public int ActiveClientsCount
    {
        get
        {
            lock (_clientsLock)
            {
                return _clients.Count;
            }
        }
    }

    public SocketServer(IConfiguration config, DatabaseContext db, AuthService auth)
    {
        _port = int.TryParse(config["SocketPort"], out int p) ? p : 9000;
        _db = db;
        _auth = auth;
        _serverRsa = RSA.Create(2048);
    }

    public void Start()
    {
        if (_isRunning) return;

        _listenerSocket = new MySocket();
        if (!_listenerSocket.Bind("0.0.0.0", _port))
        {
            Console.WriteLine($"[SocketServer ERROR] לא ניתן לבצע Bind לפורט {_port}");
            _listenerSocket.Dispose();
            _listenerSocket = null;
            return;
        }

        if (!_listenerSocket.Listen(backlog: 20))
        {
            Console.WriteLine($"[SocketServer ERROR] לא ניתן להתחיל האזנה בפורט {_port}");
            _listenerSocket.Dispose();
            _listenerSocket = null;
            return;
        }

        _isRunning = true;
        _acceptThread = new Thread(AcceptLoop)
        {
            IsBackground = true,
            Name = "SocketServer-AcceptLoop"
        };
        _acceptThread.Start();
        Console.WriteLine($"[SocketServer] מאזין לחיבורי TCP מוצפנים (RSA + AES-GCM) בפורט {_port}.");
    }

    private void AcceptLoop()
    {
        while (_isRunning && _listenerSocket != null)
        {
            MySocket? clientSocket = _listenerSocket.Accept();
            if (clientSocket == null)
            {
                if (!_isRunning) break;
                continue;
            }

            int clientId = Interlocked.Increment(ref _nextClientId);
            var handler = new ClientHandler(
                clientId,
                clientSocket,
                _serverRsa,
                this,
                _db,
                _auth,
                _replayGuard);

            lock (_clientsLock)
            {
                _clients.Add(handler);
            }

            handler.Start();
        }
    }

    public void RemoveClient(ClientHandler handler)
    {
        lock (_clientsLock)
        {
            _clients.Remove(handler);
        }
    }

    public void IncrementMessageCount()
    {
        Interlocked.Increment(ref _totalMessagesProcessed);
    }

    public object[] GetConnectedClientSummaries()
    {
        lock (_clientsLock)
        {
            return _clients.Select(c => new
            {
                clientId = c.ClientId,
                remoteEndpoint = c.RemoteEndpoint,
                isAuthenticated = c.IsAuthenticated,
                email = c.AuthenticatedEmail ?? "-",
                fullname = c.AuthenticatedFullname ?? "-",
                role = c.AuthenticatedRole ?? "Guest",
                connectedAt = c.ConnectedAt
            }).ToArray();
        }
    }

    public void Stop()
    {
        if (!_isRunning) return;
        _isRunning = false;

        try { _listenerSocket?.Close(); } catch { }
        _listenerSocket?.Dispose();
        _listenerSocket = null;

        List<ClientHandler> snapshot;
        lock (_clientsLock)
        {
            snapshot = new List<ClientHandler>(_clients);
            _clients.Clear();
        }

        foreach (var client in snapshot)
        {
            client.Stop();
        }

        Console.WriteLine("[SocketServer] שרת הסוקטים נסגר.");
    }

    public void Dispose()
    {
        Stop();
        _serverRsa.Dispose();
    }
}
