using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using OsiNetworkCore;
using OsiNetworkCore.OsiModel;

namespace OsiSocketClient;

/// <summary>
/// שכבת הלוגיקה של לקוח הסוקטים הנפרד:
/// מתחבר דרך MySocket, מאמת זהות שרת (Pinning + RSA-PSS), מקים AES-256-GCM עם מונה רצף,
/// מאזין על Thread רקע ושולח Keep-Alive PING תקופתי כדי לשמור על החיבור חי.
/// </summary>
public sealed class SocketClientService : IDisposable
{
    private const int KeepAliveIntervalMs = 25_000;

    private MySocket? _socket;
    private EncryptedChannel? _channel;
    private Thread? _receiveThread;
    private Thread? _keepAliveThread;
    private volatile bool _connected;

    public bool IsConnected => _connected;
    public event Action<string>? OnLog;
    public event Action<bool>? OnConnectionChanged;

    public bool Connect(string host, int port, string? expectedFingerprint = null)
    {
        if (string.IsNullOrWhiteSpace(host) || port < 1 || port > 65535)
        {
            Log("כתובת שרת או פורט אינם תקינים (טווח פורט תקין: 1-65535).");
            return false;
        }

        string? fingerprint = string.IsNullOrWhiteSpace(expectedFingerprint)
            ? EncryptedChannel.TryLoadDefaultExpectedFingerprint()
            : expectedFingerprint.Trim();

        if (string.IsNullOrWhiteSpace(fingerprint))
        {
            Log("שגיאת אבטחה: לא הוגדרה טביעת אצבע מאומתת (SHA-256) של השרת – החיבור נדחה.");
            return false;
        }

        Disconnect();

        try
        {
            Log($"מתחבר לשרת TCP בכתובת {host}:{port}...");
            _socket = new MySocket();
            if (!_socket.Connect(host, port, timeoutMs: 5000))
            {
                Log("החיבור לשרת נכשל.");
                _socket.Dispose();
                _socket = null;
                return false;
            }

            Log("מאמת זהות שרת (Pinning + RSA-PSS Signature) ומקים ערוץ AES-256-GCM...");
            _channel = EncryptedChannel.PerformClientHandshake(_socket, fingerprint);
            _connected = true;
            OnConnectionChanged?.Invoke(true);
            Log("זהות השרת אומתה! ערוץ מוצפן הוקם בהצלחה (AES-256-GCM + Sequence Counter).");

            _receiveThread = new Thread(ReceiveLoop)
            {
                IsBackground = true,
                Name = "SocketClient-ReceiveLoop"
            };
            _receiveThread.Start();

            _keepAliveThread = new Thread(KeepAliveLoop)
            {
                IsBackground = true,
                Name = "SocketClient-KeepAlive"
            };
            _keepAliveThread.Start();
            return true;
        }
        catch (Exception ex)
        {
            Log($"שגיאה בהקמת החיבור המוצפן: {ex.Message}");
            Disconnect();
            return false;
        }
    }

    private void KeepAliveLoop()
    {
        while (_connected)
        {
            Thread.Sleep(KeepAliveIntervalMs);
            if (!_connected) break;
            SendPing(silent: true);
        }
    }

    private void ReceiveLoop()
    {
        try
        {
            while (_connected && _channel != null)
            {
                string? json = _channel.ReceiveEncrypted();
                if (json == null)
                    break;

                SocketMessage? msg = SocketMessage.FromJson(json);
                if (msg == null) continue;

                if (msg.Type == SocketMessageTypes.LayerResult && msg.Fields.TryGetValue("stepsJson", out string? stepsJson))
                {
                    Log($"[שרת -> לקוח] LAYER_RESULT (Sim #{msg.Fields.GetValueOrDefault("simulationId")}, status={msg.Fields.GetValueOrDefault("status")})");
                    try
                    {
                        OsiSimulationResult? sim = JsonSerializer.Deserialize<OsiSimulationResult>(stepsJson);
                        if (sim != null)
                        {
                            foreach (var step in sim.EncapsulationSteps)
                                Log($"   ↓ L{step.LayerNumber} {step.LayerName}: {step.HeaderAddedOrRemoved}");
                            foreach (var step in sim.DecapsulationSteps)
                                Log($"   ↑ L{step.LayerNumber} {step.LayerName}: {step.DataSnapshot}");
                        }
                    }
                    catch (Exception ex)
                    {
                        Log($"שגיאה בפענוח תוצאת השכבות: {ex.Message}");
                    }
                    continue;
                }

                string details = msg.Fields.Count > 0
                    ? string.Join(", ", msg.Fields.Select(kv => $"{kv.Key}={kv.Value}"))
                    : "";
                Log($"[שרת -> לקוח] {msg.Type} | {details}");
            }
        }
        catch (Exception ex)
        {
            if (_connected)
                Log($"החיבור נסגר: {ex.Message}");
        }
        finally
        {
            bool wasConnected = _connected;
            _connected = false;
            try { _channel?.Dispose(); } catch (Exception ex) { Console.WriteLine($"[Client] Channel dispose: {ex.Message}"); }
            try { _socket?.Dispose(); } catch (Exception ex) { Console.WriteLine($"[Client] Socket dispose: {ex.Message}"); }
            _channel = null;
            _socket = null;
            OnConnectionChanged?.Invoke(false);
            if (wasConnected)
                Log("נותק מהשרת.");
        }
    }

    public bool SendPing(bool silent = false)
    {
        return SendProtocolMessage(SocketMessage.Create(SocketMessageTypes.Ping, new Dictionary<string, string>
        {
            ["echo"] = silent ? "keep-alive" : "hello-tcp"
        }), silent);
    }

    public bool SendLogin(string email, string password)
    {
        return SendProtocolMessage(SocketMessage.Create(SocketMessageTypes.Login, new Dictionary<string, string>
        {
            ["email"] = email.Trim(),
            ["password"] = password
        }));
    }

    public bool SendStartSim(string data)
    {
        return SendProtocolMessage(SocketMessage.Create(SocketMessageTypes.StartSim, new Dictionary<string, string>
        {
            ["data"] = data
        }));
    }

    public bool SendPacket(string data)
    {
        return SendProtocolMessage(SocketMessage.Create(SocketMessageTypes.SendPacket, new Dictionary<string, string>
        {
            ["data"] = data
        }));
    }

    private bool SendProtocolMessage(SocketMessage msg, bool silent = false)
    {
        if (!_connected || _channel == null)
        {
            if (!silent) Log("שגיאה: יש להתחבר לשרת לפני שליחת הודעה.");
            return false;
        }

        try
        {
            bool sent = _channel.SendEncrypted(msg.ToJson());
            if (!silent)
            {
                if (sent)
                    Log($"[לקוח -> שרת] {msg.Type} (Id: {msg.MessageId[..8]}...)");
                else
                    Log($"שגיאה בשליחת הודעה {msg.Type}.");
            }
            return sent;
        }
        catch (Exception ex)
        {
            if (!silent) Log($"שגיאת שליחה: {ex.Message}");
            return false;
        }
    }

    public void Disconnect()
    {
        if (_connected && _channel != null)
        {
            try { _channel.SendEncrypted(SocketMessage.Create(SocketMessageTypes.Logout).ToJson()); }
            catch (Exception ex) { Console.WriteLine($"[Client] Logout send: {ex.Message}"); }
        }

        _connected = false;
        try { _channel?.Dispose(); } catch (Exception ex) { Console.WriteLine($"[Client] Dispose channel: {ex.Message}"); }
        try { _socket?.Dispose(); } catch (Exception ex) { Console.WriteLine($"[Client] Dispose socket: {ex.Message}"); }
        _channel = null;
        _socket = null;
        OnConnectionChanged?.Invoke(false);
    }

    private void Log(string text)
    {
        OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] {text}");
    }

    public void Dispose()
    {
        Disconnect();
    }
}
