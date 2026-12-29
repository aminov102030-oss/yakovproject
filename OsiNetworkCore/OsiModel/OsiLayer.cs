using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace OsiNetworkCore.OsiModel;

/// <summary>
/// מחלקת בסיס מופשטת המייצגת שכבה במודל OSI (ירושה ופולימורפיזם).
/// </summary>
public abstract class OsiLayer
{
    public int LayerNumber { get; }
    public string LayerName { get; }
    public string Protocol { get; }

    protected OsiLayer(int layerNumber, string layerName, string protocol)
    {
        LayerNumber = layerNumber;
        LayerName = layerName;
        Protocol = protocol;
    }

    /// <summary>עטיפת החבילה בכותרת השכבה (מצד השולח: 7 ← 1).</summary>
    public abstract void Encapsulate(Packet packet);

    /// <summary>פתיחת והסרת כותרת השכבה (מצד המקבל: 1 ← 7).</summary>
    public abstract void Decapsulate(Packet packet);

    protected static string Truncate(string text, int max = 140)
    {
        return text.Length <= max ? text : text[..max] + "...";
    }
}

public sealed class ApplicationLayer : OsiLayer
{
    public ApplicationLayer() : base(7, "Application (יישום)", "HTTP/Custom-OSI") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L7:APP|LEN={packet.CurrentData.Length}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "יצירת הודעת יישום והוספת מטא-דאטה של אורך הנתונים."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "הסרת כותרת היישום והעברת המידע המקורי לאפליקציה."));
    }
}

public sealed class PresentationLayer : OsiLayer
{
    public PresentationLayer() : base(6, "Presentation (תצוגה)", "UTF-8/Base64/AES-GCM") { }

    public override void Encapsulate(Packet packet)
    {
        string header = "[L6:UTF8+ENC]";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(packet.CurrentData));
        packet.PushHeader(header);
        packet.CurrentData = $"{header}|{encoded}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "קידוד הנתונים (UTF-8 + Base64) והכנה לשכבת ההצפנה."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        string prefix = header + "|";
        if (packet.CurrentData.StartsWith(prefix, StringComparison.Ordinal))
        {
            string b64 = packet.CurrentData[prefix.Length..];
            packet.CurrentData = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        }
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "פענוח הקידוד והחזרת המידע לפורמט קריא לשכבת היישום."));
    }
}

public sealed class SessionLayer : OsiLayer
{
    public SessionLayer() : base(5, "Session (שיחה)", "Session-ID/Sync") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L5:SID={packet.SessionId}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "שיוך החבילה למזהה שיחה (Session) וסנכרון דו-כיווני."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "אימות מזהה השיחה והסרת כותרת הסשן."));
    }
}

public sealed class TransportLayer : OsiLayer
{
    public TransportLayer() : base(4, "Transport (תעבורה)", "TCP") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L4:TCP|SRC={packet.SourcePort}|DST={packet.DestinationPort}|FLAGS=PSH,ACK]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "פילוח ל-Segment עם פורט מקור/יעד ודגלי בקרת TCP."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "אימות סדר ופורטים של מקטע ה-TCP והסרת כותרת התעבורה."));
    }
}

public sealed class NetworkLayer : OsiLayer
{
    public NetworkLayer() : base(3, "Network (רשת)", "IPv4") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L3:IPv4|SRC={packet.SourceIp}|DST={packet.DestinationIp}|TTL=64]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "הוספת כתובות IP מקור ויעד ו-TTL לניתוב בין רשתות."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "בדיקת כתובת IP יעד ו-TTL והסרת כותרת ה-IP."));
    }
}

public sealed class DataLinkLayer : OsiLayer
{
    public DataLinkLayer() : base(2, "Data Link (קישור נתונים)", "Ethernet II") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L2:ETH|SRC={packet.SourceMac}|DST={packet.DestinationMac}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), "עטיפה למסגרת Ethernet עם כתובות MAC לתעבורה מקומית."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            Truncate(packet.CurrentData), "בדיקת כתובת MAC ושלמות המסגרת והסרת כותרת ה-Ethernet."));
    }
}

public sealed class PhysicalLayer : OsiLayer
{
    public PhysicalLayer() : base(1, "Physical (פיזית)", "Binary Bits") { }

    public override void Encapsulate(Packet packet)
    {
        byte[] raw = Encoding.UTF8.GetBytes(packet.CurrentData);
        string bitsPreview = string.Join(" ", raw.Take(8).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        if (raw.Length > 8) bitsPreview += $" ... (+{raw.Length - 8} בתים)";

        string hexFrame = Convert.ToHexString(raw);
        packet.PushHeader("[L1:BITS]");
        packet.CurrentData = hexFrame;
        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "ENCAPSULATE", $"{raw.Length * 8} bits",
            bitsPreview, "המרת המסגרת לזרם סיביות (0 ו-1) לשידור בתווך הפיזי."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        byte[] raw = Convert.FromHexString(packet.CurrentData);
        string bitsPreview = string.Join(" ", raw.Take(8).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        packet.CurrentData = Encoding.UTF8.GetString(raw);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, "DECAPSULATE", header,
            bitsPreview, "קליטת סיביות מהתווך הפיזי ושחזורן למסגרת בתים."));
    }
}

/// <summary>
/// מעבד הסימולציה: מריץ את החבילה באופן פולימורפי דרך 7 השכבות בעטיפה (7→1) ובפתיחה (1→7).
/// </summary>
public sealed class OsiSimulatorProcessor
{
    private readonly IReadOnlyList<OsiLayer> _layers = new OsiLayer[]
    {
        new ApplicationLayer(),
        new PresentationLayer(),
        new SessionLayer(),
        new TransportLayer(),
        new NetworkLayer(),
        new DataLinkLayer(),
        new PhysicalLayer()
    };

    public OsiSimulationResult RunSimulation(string inputData, string? sessionId = null)
    {
        if (string.IsNullOrWhiteSpace(inputData))
            throw new ArgumentException("תוכן ההודעה לסימולציה אינו יכול להיות ריק.", nameof(inputData));

        var packet = new Packet(inputData.Trim(), sessionId: sessionId);

        // עטיפה פולימורפית: שכבה 7 (Application) ← שכבה 1 (Physical)
        foreach (OsiLayer layer in _layers)
        {
            layer.Encapsulate(packet);
        }

        // פתיחה פולימורפית: שכבה 1 (Physical) ← שכבה 7 (Application)
        for (int i = _layers.Count - 1; i >= 0; i--)
        {
            _layers[i].Decapsulate(packet);
        }

        return new OsiSimulationResult(
            OriginalData: packet.OriginalData,
            FinalRecoveredData: packet.CurrentData,
            IntegrityVerified: string.Equals(packet.OriginalData, packet.CurrentData, StringComparison.Ordinal),
            EncapsulationSteps: packet.EncapsulationSteps,
            DecapsulationSteps: packet.DecapsulationSteps,
            ExecutedAt: DateTimeOffset.UtcNow
        );
    }
}
