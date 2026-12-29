using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace OsiNetworkCore.OsiModel;

/// <summary>
/// שדה בודד בכותרת שכבת OSI (שם, ערך וייצוג הקסדצימלי).
/// </summary>
public sealed record HeaderField(string Name, string Value, string Hex);

/// <summary>
/// שלב בלחיצת היד המשולשת של TCP (SYN, SYN-ACK, ACK).
/// </summary>
public sealed record HandshakeStep(
    int StepNumber,
    string Direction,
    string Flags,
    int Seq,
    int Ack,
    string Description
);

/// <summary>
/// הגדרות הרצה אינטראקטיביות לסימולטור OSI.
/// </summary>
public sealed record OsiSimulationOptions(
    string Protocol = "HTTPS",
    string Medium = "Ethernet",
    bool UseHandshake = true,
    string SourceIp = "192.168.1.10",
    string DestinationIp = "93.184.216.34",
    string? SessionId = null
);

/// <summary>
/// תיעוד צעד עיבוד מפורט של חבילה בשכבת OSI (עטיפה או פתיחה).
/// </summary>
public sealed record PacketLayerStep(
    int LayerNumber,
    string LayerName,
    string Protocol,
    string Pdu,
    string Direction,
    string HeaderAddedOrRemoved,
    string DataSnapshot,
    string OutputHuman,
    string OutputHex,
    string OutputBinary,
    int ByteCount,
    int BitCount,
    IReadOnlyList<HeaderField> HeaderFields,
    IReadOnlyList<string> RelatedProtocols,
    IReadOnlyList<string> HardwareDevices,
    string Explanation
);

/// <summary>
/// תוצאה מובנית מלאה של סימולציית מעבר חבילה דרך 7 השכבות.
/// </summary>
public sealed record OsiSimulationResult(
    string OriginalData,
    string FinalRecoveredData,
    bool IntegrityVerified,
    string Protocol,
    string Medium,
    bool UsedHandshake,
    string SourceIp,
    string DestinationIp,
    IReadOnlyList<HandshakeStep> HandshakeSteps,
    IReadOnlyList<PacketLayerStep> EncapsulationSteps,
    IReadOnlyList<PacketLayerStep> DecapsulationSteps,
    DateTimeOffset ExecutedAt
);

/// <summary>
/// מחלקת מודל של חבילת נתונים העוברת בין שכבות מודל ה-OSI.
/// </summary>
public sealed class Packet
{
    private readonly Stack<string> _headers = new();
    private readonly List<PacketLayerStep> _encapsulationSteps = new();
    private readonly List<PacketLayerStep> _decapsulationSteps = new();

    public string OriginalData { get; }
    public string CurrentData { get; set; }
    public string AppProtocol { get; }
    public string Medium { get; }
    public string SourceIp { get; }
    public string DestinationIp { get; }
    public int SourcePort { get; }
    public int DestinationPort { get; }
    public string SourceMac { get; }
    public string DestinationMac { get; }
    public string SessionId { get; }
    public DateTimeOffset CreatedAt { get; } = DateTimeOffset.UtcNow;

    public IReadOnlyList<PacketLayerStep> EncapsulationSteps => _encapsulationSteps;
    public IReadOnlyList<PacketLayerStep> DecapsulationSteps => _decapsulationSteps;
    public int HeaderDepth => _headers.Count;

    public Packet(
        string data,
        string appProtocol = "HTTPS",
        string medium = "Ethernet",
        string sourceIp = "192.168.1.10",
        string destinationIp = "93.184.216.34",
        int sourcePort = 51420,
        int destinationPort = 443,
        string sourceMac = "AA:BB:CC:11:22:33",
        string destinationMac = "DD:EE:FF:44:55:66",
        string? sessionId = null)
    {
        OriginalData = data;
        CurrentData = data;
        AppProtocol = appProtocol;
        Medium = medium;
        SourceIp = sourceIp;
        DestinationIp = destinationIp;
        SourcePort = sourcePort;
        DestinationPort = destinationPort;
        SourceMac = sourceMac;
        DestinationMac = destinationMac;
        SessionId = string.IsNullOrWhiteSpace(sessionId) ? Guid.NewGuid().ToString("N")[..8] : sessionId;
    }

    public void PushHeader(string header) => _headers.Push(header);
    public string PopHeader() => _headers.Count > 0 ? _headers.Pop() : string.Empty;

    public void RecordStep(PacketLayerStep step)
    {
        if (step.Direction == "ENCAPSULATE")
            _encapsulationSteps.Add(step);
        else
            _decapsulationSteps.Add(step);
    }

    public static (string Hex, string Binary, int ByteCount, int BitCount) EncodeFormats(string text, int maxBytesPreview = 64)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        int byteCount = bytes.Length;
        int bitCount = byteCount * 8;

        byte[] slice = bytes.Length <= maxBytesPreview ? bytes : bytes.Take(maxBytesPreview).ToArray();
        string hex = string.Join(" ", slice.Select(b => b.ToString("X2")));
        string binary = string.Join(" ", slice.Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        if (bytes.Length > maxBytesPreview)
        {
            hex += $" ... (+{bytes.Length - maxBytesPreview} בתים)";
            binary += $" ... (+{(bytes.Length - maxBytesPreview) * 8} ביטים)";
        }

        return (hex, binary, byteCount, bitCount);
    }

    public static string ToHex(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        return string.Join(" ", bytes.Take(12).Select(b => b.ToString("X2")));
    }
}
