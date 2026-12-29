using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace OsiNetworkCore;

/// <summary>
/// ערוץ תקשורת מוצפן ומאומת זהות מעל MySocket:
/// 1. אימות זהות השרת (Server Identity Pinning + RSA-PSS SHA-256 על Client Nonce).
/// 2. החלפת מפתח סימטרי מאובטחת באמצעות RSA-2048 (OAEP SHA-256) קשורה ל-Nonce של הסשן.
/// 3. הצפנת כל הודעה באמצעות AES-256-GCM עם מונה רצף עולה (Sequence Number) בתוך ה-AAD למניעת Replay ושיבוש סדר.
/// מבנה מסגרת: [12B Nonce][8B BigEndian Seq][16B Auth Tag][Ciphertext]
/// </summary>
public sealed class EncryptedChannel : IDisposable
{
    private const int AesKeySizeBytes = 32;  // 256-bit AES
    private const int NonceSizeBytes = 12;   // 96-bit GCM nonce
    private const int SeqSizeBytes = 8;      // 64-bit monotonic sequence number
    private const int TagSizeBytes = 16;     // 128-bit GCM auth tag
    private const int HeaderSizeBytes = NonceSizeBytes + SeqSizeBytes + TagSizeBytes;
    private const int HandshakeNonceBytes = 32;
    private static readonly byte[] GcmProtocolTag = Encoding.ASCII.GetBytes("OSI-AES-GCM-v3");

    private readonly MySocket _socket;
    private readonly byte[] _aesKey;
    private readonly object _sendLock = new();
    private long _sendSeq;
    private long _expectedRecvSeq;
    private bool _disposed;

    public static string IdentityDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OsiSimulator");

    public static string DefaultServerKeyPath => Path.Combine(IdentityDirectory, "server_identity.pem");
    public static string DefaultFingerprintPath => Path.Combine(IdentityDirectory, "server_fingerprint.txt");

    private EncryptedChannel(MySocket socket, byte[] aesKey)
    {
        _socket = socket;
        _aesKey = aesKey;
    }

    public static string ComputePublicKeyFingerprint(RSA rsa)
    {
        return ComputePublicKeyFingerprint(rsa.ExportSubjectPublicKeyInfo());
    }

    public static string ComputePublicKeyFingerprint(byte[] subjectPublicKeyInfoDer)
    {
        return Convert.ToHexString(SHA256.HashData(subjectPublicKeyInfoDer));
    }

    public static string? TryLoadDefaultExpectedFingerprint()
    {
        try
        {
            if (!File.Exists(DefaultFingerprintPath))
                return null;
            string fp = File.ReadAllText(DefaultFingerprintPath).Trim();
            return string.IsNullOrWhiteSpace(fp) ? null : fp;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[EncryptedChannel] לא ניתן לקרוא קובץ טביעת אצבע: {ex.Message}");
            return null;
        }
    }

    private static byte[] BuildAad(long seq)
    {
        byte[] aad = new byte[GcmProtocolTag.Length + SeqSizeBytes];
        Buffer.BlockCopy(GcmProtocolTag, 0, aad, 0, GcmProtocolTag.Length);
        BinaryPrimitives.WriteInt64BigEndian(aad.AsSpan(GcmProtocolTag.Length, SeqSizeBytes), seq);
        return aad;
    }

    /// <summary>
    /// לחיצת יד בצד השרת: מקבלת אתגר לקוח, חותמת ב-RSA-PSS ומפענחת מפתח AES-256.
    /// </summary>
    public static EncryptedChannel PerformServerHandshake(MySocket clientSocket, RSA serverRsa)
    {
        byte[]? clientNonce = clientSocket.ReceiveFrame();
        if (clientNonce == null || clientNonce.Length != HandshakeNonceBytes)
            throw new IOException("לא התקבל אתגר תקין (Client Nonce) מהלקוח.");

        byte[] publicKeyDer = serverRsa.ExportSubjectPublicKeyInfo();
        byte[] signedPayload = new byte[clientNonce.Length + publicKeyDer.Length];
        Buffer.BlockCopy(clientNonce, 0, signedPayload, 0, clientNonce.Length);
        Buffer.BlockCopy(publicKeyDer, 0, signedPayload, clientNonce.Length, publicKeyDer.Length);

        byte[] signature = serverRsa.SignData(signedPayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        if (!clientSocket.SendFrame(publicKeyDer) || !clientSocket.SendFrame(signature))
            throw new IOException("שליחת המפתח הציבורי והחתימה ללקוח נכשלה.");

        byte[]? encryptedKeyPayload = clientSocket.ReceiveFrame();
        if (encryptedKeyPayload == null || encryptedKeyPayload.Length == 0)
            throw new IOException("הלקוח התנתק לפני השלמת החלפת המפתחות.");

        byte[] decryptedPayload = serverRsa.Decrypt(encryptedKeyPayload, RSAEncryptionPadding.OaepSHA256);
        if (decryptedPayload.Length != AesKeySizeBytes + HandshakeNonceBytes)
            throw new CryptographicException("אורך חבילת המפתח שהתקבלה אינו תקין.");

        byte[] aesKey = new byte[AesKeySizeBytes];
        byte[] echoedNonce = new byte[HandshakeNonceBytes];
        Buffer.BlockCopy(decryptedPayload, 0, aesKey, 0, AesKeySizeBytes);
        Buffer.BlockCopy(decryptedPayload, AesKeySizeBytes, echoedNonce, 0, HandshakeNonceBytes);
        CryptographicOperations.ZeroMemory(decryptedPayload);

        if (!CryptographicOperations.FixedTimeEquals(clientNonce, echoedNonce))
        {
            CryptographicOperations.ZeroMemory(aesKey);
            throw new CryptographicException("אימות Nonce בהחלפת המפתחות נכשל.");
        }

        return new EncryptedChannel(clientSocket, aesKey);
    }

    /// <summary>
    /// לחיצת יד מאומתת בצד הלקוח: Pinning של טביעת האצבע + אימות חתימת RSA-PSS + שליחת מפתח AES-256.
    /// </summary>
    public static EncryptedChannel PerformClientHandshake(MySocket socket, string expectedServerFingerprint)
    {
        if (string.IsNullOrWhiteSpace(expectedServerFingerprint))
            throw new CryptographicException("לא הוגדרה טביעת אצבע מאומתת של השרת (Server Fingerprint Pinning).");

        string normalizedExpected = expectedServerFingerprint.Trim().Replace(":", "").Replace("-", "").ToUpperInvariant();
        if (normalizedExpected.Length != 64)
            throw new CryptographicException("פורמט טביעת האצבע של השרת אינו תקין (נדרש SHA-256 באורך 64 תווים).");

        byte[] clientNonce = RandomNumberGenerator.GetBytes(HandshakeNonceBytes);
        if (!socket.SendFrame(clientNonce))
            throw new IOException("שליחת אתגר הלקוח נכשלה.");

        byte[]? serverPublicKeyDer = socket.ReceiveFrame();
        byte[]? signature = socket.ReceiveFrame();
        if (serverPublicKeyDer == null || serverPublicKeyDer.Length == 0 || signature == null || signature.Length == 0)
            throw new IOException("לא התקבלו פרטי זהות מלאים מהשרת.");

        string actualFingerprint = ComputePublicKeyFingerprint(serverPublicKeyDer);
        byte[] expectedBytes = Encoding.ASCII.GetBytes(normalizedExpected);
        byte[] actualBytes = Encoding.ASCII.GetBytes(actualFingerprint);
        if (!CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            throw new CryptographicException(
                $"אימות זהות השרת נכשל (חשד להתחזות MITM): טביעת האצבע של השרת ({actualFingerprint[..12]}...) אינה תואמת לצפויה ({normalizedExpected[..12]}...).");
        }

        using var serverPublicRsa = RSA.Create();
        serverPublicRsa.ImportSubjectPublicKeyInfo(serverPublicKeyDer, out _);
        if (serverPublicRsa.KeySize < 2048)
            throw new CryptographicException("מפתח ה-RSA של השרת חלש מדי.");

        byte[] signedPayload = new byte[clientNonce.Length + serverPublicKeyDer.Length];
        Buffer.BlockCopy(clientNonce, 0, signedPayload, 0, clientNonce.Length);
        Buffer.BlockCopy(serverPublicKeyDer, 0, signedPayload, clientNonce.Length, serverPublicKeyDer.Length);

        if (!serverPublicRsa.VerifyData(signedPayload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("אימות זהות השרת נכשל: חתימת ה-RSA על אתגר החיבור אינה תקינה.");

        byte[] aesKey = RandomNumberGenerator.GetBytes(AesKeySizeBytes);
        byte[] keyPayload = new byte[AesKeySizeBytes + HandshakeNonceBytes];
        Buffer.BlockCopy(aesKey, 0, keyPayload, 0, AesKeySizeBytes);
        Buffer.BlockCopy(clientNonce, 0, keyPayload, AesKeySizeBytes, HandshakeNonceBytes);

        byte[] encryptedKeyPayload = serverPublicRsa.Encrypt(keyPayload, RSAEncryptionPadding.OaepSHA256);
        CryptographicOperations.ZeroMemory(keyPayload);

        if (!socket.SendFrame(encryptedKeyPayload))
        {
            CryptographicOperations.ZeroMemory(aesKey);
            throw new IOException("שליחת מפתח ה-AES המוצפן נכשלה.");
        }

        return new EncryptedChannel(socket, aesKey);
    }

    /// <summary>
    /// הצפנה ושליחת הודעה מאומתת באמצעות AES-256-GCM עם מונה רצף מונוטוני עולה בתוך ה-AAD.
    /// </summary>
    public bool SendEncrypted(string plaintext)
    {
        if (_disposed || !_socket.Connected) return false;

        lock (_sendLock)
        {
            long seq = _sendSeq;
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            byte[] tag = new byte[TagSizeBytes];
            byte[] cipher = new byte[plainBytes.Length];
            byte[] aad = BuildAad(seq);

            using (var aes = new AesGcm(_aesKey, TagSizeBytes))
            {
                aes.Encrypt(nonce, plainBytes, cipher, tag, aad);
            }

            byte[] frame = new byte[HeaderSizeBytes + cipher.Length];
            Buffer.BlockCopy(nonce, 0, frame, 0, NonceSizeBytes);
            BinaryPrimitives.WriteInt64BigEndian(frame.AsSpan(NonceSizeBytes, SeqSizeBytes), seq);
            Buffer.BlockCopy(tag, 0, frame, NonceSizeBytes + SeqSizeBytes, TagSizeBytes);
            Buffer.BlockCopy(cipher, 0, frame, HeaderSizeBytes, cipher.Length);

            if (!_socket.SendFrame(frame))
                return false;

            _sendSeq = checked(seq + 1);
            return true;
        }
    }

    /// <summary>
    /// קבלת מסגרת מוצפנת, בדיקת מונה הרצף העולה (Anti-Replay) ופענוח מאומת (Tag + AAD).
    /// </summary>
    public string? ReceiveEncrypted()
    {
        if (_disposed) return null;

        byte[]? frame = _socket.ReceiveFrame();
        if (frame == null || frame.Length < HeaderSizeBytes)
            return null;

        ReadOnlySpan<byte> span = frame;
        ReadOnlySpan<byte> nonce = span.Slice(0, NonceSizeBytes);
        long receivedSeq = BinaryPrimitives.ReadInt64BigEndian(span.Slice(NonceSizeBytes, SeqSizeBytes));
        ReadOnlySpan<byte> tag = span.Slice(NonceSizeBytes + SeqSizeBytes, TagSizeBytes);
        ReadOnlySpan<byte> cipher = span.Slice(HeaderSizeBytes);

        if (receivedSeq != _expectedRecvSeq)
            throw new CryptographicException($"זוהתה חבילה חוזרת או מחוץ לסדר (צפוי {_expectedRecvSeq}, התקבל {receivedSeq}).");

        byte[] aad = BuildAad(receivedSeq);
        byte[] plain = new byte[cipher.Length];
        using (var aes = new AesGcm(_aesKey, TagSizeBytes))
        {
            aes.Decrypt(nonce, cipher, tag, plain, aad);
        }

        _expectedRecvSeq = checked(receivedSeq + 1);
        return Encoding.UTF8.GetString(plain);
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_aesKey);
            _socket.Dispose();
            _disposed = true;
        }
    }
}
