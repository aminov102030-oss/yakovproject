using System;
using System.Collections.Generic;

namespace OsiNetworkCore.OsiModel;

/// <summary>
/// תיעוד צעד עיבוד יחיד של חבילה בשכבת OSI (עטיפה או פתיחה).
/// </summary>
public sealed record PacketLayerStep(
    int LayerNumber,
    string LayerName,
    string Protocol,
    string Direction,
    string HeaderAddedOrRemoved,
    string DataSnapshot,
    string Explanation
);

/// <summary>
/// תוצאה מובנית מלאה של סימולציית מעבר חבילה דרך 7 השכבות.
/// </summary>
public sealed record OsiSimulationResult(
    string OriginalData,
    string FinalRecoveredData,
    bool IntegrityVerified,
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
        string sourceIp = "192.168.1.10",
        string destinationIp = "192.168.1.50",
        int sourcePort = 51420,
        int destinationPort = 9000,
        string sourceMac = "AA:BB:CC:11:22:33",
        string destinationMac = "DD:EE:FF:44:55:66",
        string? sessionId = null)
    {
        OriginalData = data;
        CurrentData = data;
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
}
