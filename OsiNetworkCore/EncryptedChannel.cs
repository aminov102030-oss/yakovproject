using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace OsiNetworkCore;

/// <summary>
/// ערוץ תקשורת מוצפן ומאומת זהות מעל MySocket:
/// 1. אימות זהות השרת (Server Identity Pinning): השרת חותם דיגיטלית (RSA-PSS SHA-256) על האתגר (Nonce)
///    ששלח הלקוח, והלקוח מאמת הן את טביעת האצבע (SHA-256) של המפתח הציבורי והן את החתימה נגד MITM.
/// 2. החלפת מפתח סימטרי מאובטחת באמצעות RSA-2048 (OAEP SHA-256) קשורה ל-Nonce של הסשן.
/// 3. הצפנת כל הודעה באמצעות AES-256-GCM (12B Nonce + 16B Auth Tag + AAD).
/// </summary>
public sealed class EncryptedChannel : IDisposable
{
    private const int AesKeySizeBytes = 32; // 256-bit AES
    private const int NonceSizeBytes = 12;  // 96-bit GCM nonce
    private const int TagSizeBytes = 16;    // 128-bit GCM auth tag
    private const int HandshakeNonceBytes = 32;
    private static readonly byte[] GcmAssociatedData = Encoding.ASCII.GetBytes("OSI-AES-GCM-v2");

    private readonly MySocket _socket;
    private readonly byte[] _aesKey;
    private readonly object _sendLock = new();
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
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// לחיצת יד בצד השרת:
    /// 1. קבלת אתגר (Client Nonce) מהלקוח.
    /// 2. שליחת מפתח ציבורי + חתימת RSA-PSS על (ClientNonce || PublicKey).
    /// 3. פענוח מפתח AES-256 ואימות התאמת ClientNonce.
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
    /// לחיצת יד מאומתת בצד הלקוח:
    /// 1. שליחת אתגר אקראי (Client Nonce).
    /// 2. קבלת מפתח ציבורי וחתימה, אימות Pinning מול טביעת האצבע הצפויה של השרת ואימות חתימת RSA-PSS.
    /// 3. יצירת מפתח AES-256 ושליחת (AESKey || ClientNonce) מוצפן במפתח המאומת של השרת.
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

        // 1. אימות Pinning של טביעת האצבע הציבורית של השרת נגד MITM
        string actualFingerprint = ComputePublicKeyFingerprint(serverPublicKeyDer);
        byte[] expectedBytes = Encoding.ASCII.GetBytes(normalizedExpected);
        byte[] actualBytes = Encoding.ASCII.GetBytes(actualFingerprint);
        if (!CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            throw new CryptographicException(
                $"אימות זהות השרת נכשל (חשד להתחזות MITM): טביעת האצבע של השרת ({actualFingerprint[..12]}...) אינה תואמת לצפויה ({normalizedExpected[..12]}...).");
        }

        // 2. ייבוא המפתח ואימות חתימת ה-RSA-PSS על האתגר של הלקוח (הוכחת בעלות על המפתח הפרטי)
        using var serverPublicRsa = RSA.Create();
        serverPublicRsa.ImportSubjectPublicKeyInfo(serverPublicKeyDer, out _);
        if (serverPublicRsa.KeySize < 2048)
            throw new CryptographicException("מפתח ה-RSA של השרת חלש מדי.");

        byte[] signedPayload = new byte[clientNonce.Length + serverPublicKeyDer.Length];
        Buffer.BlockCopy(clientNonce, 0, signedPayload, 0, clientNonce.Length);
        Buffer.BlockCopy(serverPublicKeyDer, 0, signedPayload, clientNonce.Length, serverPublicKeyDer.Length);

        if (!serverPublicRsa.VerifyData(signedPayload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("אימות זהות השרת נכשל: חתימת ה-RSA על אתגר החיבור אינה תקינה.");

        // 3. הצפנת מפתח סשן AES-256 + ClientNonce ושליחה לשרת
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
    /// הצפנה ושליחת הודעה מאומתת באמצעות AES-256-GCM:
    /// [12B Nonce][16B Auth Tag][Ciphertext]
    /// </summary>
    public bool SendEncrypted(string plaintext)
    {
        if (_disposed || !_socket.Connected) return false;

        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] tag = new byte[TagSizeBytes];
        byte[] cipher = new byte[plainBytes.Length];

        using (var aes = new AesGcm(_aesKey, TagSizeBytes))
        {
            aes.Encrypt(nonce, plainBytes, cipher, tag, GcmAssociatedData);
        }

        byte[] frame = new byte[NonceSizeBytes + TagSizeBytes + cipher.Length];
        Buffer.BlockCopy(nonce, 0, frame, 0, NonceSizeBytes);
        Buffer.BlockCopy(tag, 0, frame, NonceSizeBytes, TagSizeBytes);
        Buffer.BlockCopy(cipher, 0, frame, NonceSizeBytes + TagSizeBytes, cipher.Length);

        lock (_sendLock)
        {
            return _socket.SendFrame(frame);
        }
    }

    /// <summary>
    /// קבלת מסגרת מוצפנת, אימות תקינותה (Tag + AAD) ופענוחה.
    /// </summary>
    public string? ReceiveEncrypted()
    {
        if (_disposed) return null;

        byte[]? frame = _socket.ReceiveFrame();
        if (frame == null || frame.Length < NonceSizeBytes + TagSizeBytes)
            return null;

        ReadOnlySpan<byte> span = frame;
        ReadOnlySpan<byte> nonce = span.Slice(0, NonceSizeBytes);
        ReadOnlySpan<byte> tag = span.Slice(NonceSizeBytes, TagSizeBytes);
        ReadOnlySpan<byte> cipher = span.Slice(NonceSizeBytes + TagSizeBytes);

        byte[] plain = new byte[cipher.Length];
        using (var aes = new AesGcm(_aesKey, TagSizeBytes))
        {
            aes.Decrypt(nonce, cipher, tag, plain, GcmAssociatedData);
        }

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
