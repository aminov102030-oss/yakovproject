using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace OsiNetworkCore;

/// <summary>
/// MySocket - מחלקת Socket עצמאית ב-C# מעל Windows Sockets (Winsock)
/// כוללת פתרון שמות (DNS), הגבלות זמן (Timeouts), ומסגור אורך של 4 בתים + גודל מרבי מוגן.
/// </summary>
public class MySocket : IDisposable
{
    public const int DefaultReceiveTimeoutMs = 60_000;
    public const int DefaultSendTimeoutMs = 10_000;
    public const int MaxMessageBytes = 1024 * 1024; // מגבלת 1MB למניעת הצפת זיכרון (DoS)

    private Socket? _socket;
    private readonly object _sendLock = new();
    private bool _isDisposed;

    public Socket? UnderlyingSocket => _socket;
    public bool Connected => _socket != null && _socket.Connected;
    public EndPoint? RemoteEndPoint => _socket?.RemoteEndPoint;

    /// <summary>
    /// בנאי ראשי: יוצר TCP Socket חדש מעל ה-API של מערכת ההפעלה.
    /// </summary>
    public MySocket()
    {
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        _socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _socket.ReceiveTimeout = DefaultReceiveTimeoutMs;
        _socket.SendTimeout = DefaultSendTimeoutMs;
    }

    /// <summary>
    /// בנאי עזר: עוטף Socket קיים שהתקבל לאחר Accept בשרת.
    /// </summary>
    public MySocket(Socket socket)
    {
        _socket = socket;
        _socket.ReceiveTimeout = DefaultReceiveTimeoutMs;
        _socket.SendTimeout = DefaultSendTimeoutMs;
    }

    public void SetTimeouts(int receiveTimeoutMs, int sendTimeoutMs)
    {
        if (_socket == null) return;
        _socket.ReceiveTimeout = receiveTimeoutMs;
        _socket.SendTimeout = sendTimeoutMs;
    }

    /// <summary>
    /// פענוח כתובת IP או שם מארח (Hostname) דרך DNS.
    /// </summary>
    private static IPAddress ResolveHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return IPAddress.Loopback;

        if (IPAddress.TryParse(host.Trim(), out var parsedIp))
            return parsedIp;

        IPAddress[] addresses = Dns.GetHostAddresses(host.Trim());
        IPAddress? ipv4 = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
        return ipv4 ?? addresses.FirstOrDefault()
            ?? throw new SocketException((int)SocketError.HostNotFound);
    }

    /// <summary>
    /// התחברות אל שרת מרוחק באמצעות Hostname / IP ומספר Port עם Timeout מוגדר.
    /// </summary>
    public bool Connect(string host, int port, int timeoutMs = 5000)
    {
        try
        {
            if (_socket == null || port < 1 || port > 65535) return false;

            IPAddress ip = ResolveHost(host);
            var endPoint = new IPEndPoint(ip, port);

            var asyncResult = _socket.BeginConnect(endPoint, null, null);
            bool success;
            using (var waitHandle = asyncResult.AsyncWaitHandle)
            {
                success = waitHandle.WaitOne(timeoutMs, true);
            }

            if (!success)
            {
                Close();
                Console.WriteLine($"[MySocket שגיאה] תם הזמן הקצוב לחיבור אל {host}:{port}");
                return false;
            }

            _socket.EndConnect(asyncResult);
            Console.WriteLine($"[MySocket] החיבור אל {host}:{port} בוצע בהצלחה.");
            return _socket.Connected;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket שגיאה] שגיאת חיבור: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// שיוך (Bind) של ה-Socket לכתובת מקומית ופורט.
    /// </summary>
    public bool Bind(string host, int port)
    {
        try
        {
            if (_socket == null) return false;

            IPAddress ip = (host == "0.0.0.0" || host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                ? IPAddress.Any
                : ResolveHost(host);

            _socket.Bind(new IPEndPoint(ip, port));
            Console.WriteLine($"[MySocket Server] שויך בהצלחה ל-{host}:{port}");
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket Server שגיאה] שגיאת Bind: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// כניסה למצב האזנה לחיבורים נכנסים (Listen).
    /// </summary>
    public bool Listen(int backlog = 20)
    {
        try
        {
            if (_socket == null) return false;

            _socket.Listen(backlog);
            Console.WriteLine($"[MySocket Server] מאזין לחיבורים (Queue: {backlog})...");
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket Server שגיאה] שגיאת Listen: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// קבלת חיבור נכנס מלקוח והחזרת מופע MySocket חדש עבורו.
    /// </summary>
    public MySocket? Accept()
    {
        try
        {
            if (_socket == null) return null;

            Socket clientSocket = _socket.Accept();
            return new MySocket(clientSocket);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.Interrupted || ex.SocketErrorCode == SocketError.OperationAborted)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket Server שגיאה] שגיאת Accept: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// שליחת מסגרת בינארית לפי פרוטוקול Length-Prefixed:
    /// [ 4 בתים: אורך המידע (Big Endian) ] + [ בתים של התוכן ]
    /// </summary>
    public bool SendFrame(byte[] payload)
    {
        try
        {
            if (_socket == null || !_socket.Connected || payload == null || payload.Length == 0 || payload.Length > MaxMessageBytes)
                return false;

            byte[] lengthBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(payload.Length));
            byte[] packet = new byte[4 + payload.Length];
            Buffer.BlockCopy(lengthBytes, 0, packet, 0, 4);
            Buffer.BlockCopy(payload, 0, packet, 4, payload.Length);

            lock (_sendLock)
            {
                int sent = 0;
                while (sent < packet.Length)
                {
                    int n = _socket.Send(packet, sent, packet.Length - sent, SocketFlags.None);
                    if (n <= 0) return false;
                    sent += n;
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket שגיאה] שגיאה בשליחה: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// קבלת מסגרת בינארית שלמה כולל הגנה מחבילות חלקיות ומגבלת גודל.
    /// </summary>
    public byte[]? ReceiveFrame()
    {
        try
        {
            if (_socket == null) return null;

            byte[]? lengthBytes = ReceiveExact(4);
            if (lengthBytes == null || lengthBytes.Length < 4)
                return null;

            int messageLength = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(lengthBytes, 0));
            if (messageLength <= 0 || messageLength > MaxMessageBytes)
                return null;

            return ReceiveExact(messageLength);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
        {
            Console.WriteLine("[MySocket] תם זמן ההמתנה לקבלת מידע (ReceiveTimeout).");
            return null;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[MySocket שגיאה] שגיאה בקבלה: {ex.Message}");
            return null;
        }
    }

    public bool SendMessage(string message)
    {
        if (string.IsNullOrEmpty(message)) return false;
        return SendFrame(Encoding.UTF8.GetBytes(message));
    }

    public string? ReceiveMessage()
    {
        byte[]? data = ReceiveFrame();
        return data == null ? null : Encoding.UTF8.GetString(data);
    }

    /// <summary>
    /// קריאת בדיוק מספר בתים מבוקש מתוך ה-TCP Stream.
    /// </summary>
    private byte[]? ReceiveExact(int totalBytes)
    {
        if (_socket == null) return null;

        byte[] buffer = new byte[totalBytes];
        int bytesRead = 0;

        while (bytesRead < totalBytes)
        {
            int read = _socket.Receive(buffer, bytesRead, totalBytes - bytesRead, SocketFlags.None);
            if (read == 0)
                return null;

            bytesRead += read;
        }

        return buffer;
    }

    public void Close()
    {
        var sock = Interlocked.Exchange(ref _socket, null);
        if (sock == null) return;

        try
        {
            if (sock.Connected)
            {
                sock.Shutdown(SocketShutdown.Both);
            }
        }
        catch { }

        try
        {
            sock.Close();
        }
        catch { }
    }

    public void Dispose()
    {
        if (!_isDisposed)
        {
            Close();
            _isDisposed = true;
        }
        GC.SuppressFinalize(this);
    }
}
