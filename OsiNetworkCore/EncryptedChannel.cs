using System;
using System.Security.Cryptography;
using System.Text;

namespace OsiNetworkCore;

/// <summary>
/// ערוץ תקשורת מוצפן מעל MySocket:
/// 1. החלפת מפתח סימטרי באמצעות RSA-2048 (OAEP SHA-256).
/// 2. הצפנת כל הודעה באמצעות AES-256-GCM (כולל Nonce אקראי ו-Tag אימות).
/// </summary>
public sealed class EncryptedChannel : IDisposable
{
    private const int AesKeySizeBytes = 32; // 256-bit AES
    private const int NonceSizeBytes = 12;  // 96-bit GCM nonce
    private const int TagSizeBytes = 16;    // 128-bit GCM auth tag

    private readonly MySocket _socket;
    private readonly byte[] _aesKey;
    private readonly object _sendLock = new();
    private bool _disposed;

    private EncryptedChannel(MySocket socket, byte[] aesKey)
    {
        _socket = socket;
        _aesKey = aesKey;
    }

    /// <summary>
    /// לחיצת יד בצד השרת: שליחת מפתח RSA ציבורי וקבלת מפתח AES-256 מוצפן מהלקוח.
    /// </summary>
    public static EncryptedChannel PerformServerHandshake(MySocket clientSocket, RSA serverRsa)
    {
        byte[] publicKeyDer = serverRsa.ExportSubjectPublicKeyInfo();
        if (!clientSocket.SendFrame(publicKeyDer))
            throw new IOException("שליחת מפתח RSA הציבורי ללקוח נכשלה.");

        byte[]? encryptedAesKey = clientSocket.ReceiveFrame();
        if (encryptedAesKey == null || encryptedAesKey.Length == 0)
            throw new IOException("הלקוח התנתק לפני השלמת החלפת המפתחות.");

        byte[] aesKey = serverRsa.Decrypt(encryptedAesKey, RSAEncryptionPadding.OaepSHA256);
        if (aesKey.Length != AesKeySizeBytes)
            throw new CryptographicException("אורך מפתח AES שהתקבל אינו תקין.");

        return new EncryptedChannel(clientSocket, aesKey);
    }

    /// <summary>
    /// לחיצת יד בצד הלקוח: קבלת מפתח RSA ציבורי מהשרת, יצירת מפתח AES-256 אקראי ושליחתו מוצפן.
    /// </summary>
    public static EncryptedChannel PerformClientHandshake(MySocket socket)
    {
        byte[]? serverPublicKeyDer = socket.ReceiveFrame();
        if (serverPublicKeyDer == null || serverPublicKeyDer.Length == 0)
            throw new IOException("לא התקבל מפתח ציבורי מהשרת.");

        using var serverPublicRsa = RSA.Create();
        serverPublicRsa.ImportSubjectPublicKeyInfo(serverPublicKeyDer, out _);
        if (serverPublicRsa.KeySize < 2048)
            throw new CryptographicException("מפתח ה-RSA של השרת חלש מדי.");

        byte[] aesKey = RandomNumberGenerator.GetBytes(AesKeySizeBytes);
        byte[] encryptedAesKey = serverPublicRsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256);

        if (!socket.SendFrame(encryptedAesKey))
            throw new IOException("שליחת מפתח ה-AES המוצפן נכשלה.");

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
            aes.Encrypt(nonce, plainBytes, cipher, tag);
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
    /// קבלת מסגרת מוצפנת, אימות תקינותה (Tag) ופענוחה.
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
            aes.Decrypt(nonce, cipher, tag, plain);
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
