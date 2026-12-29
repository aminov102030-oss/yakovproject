using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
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
    public string Pdu { get; }

    protected OsiLayer(int layerNumber, string layerName, string protocol, string pdu)
    {
        LayerNumber = layerNumber;
        LayerName = layerName;
        Protocol = protocol;
        Pdu = pdu;
    }

    /// <summary>עטיפת החבילה בכותרת השכבה (מצד השולח: 7 ← 1).</summary>
    public abstract void Encapsulate(Packet packet);

    /// <summary>פתיחת והסרת כותרת השכבה (מצד המקבל: 1 ← 7).</summary>
    public abstract void Decapsulate(Packet packet);

    protected static string Truncate(string text, int max = 180)
    {
        return text.Length <= max ? text : text[..max] + "...";
    }

    protected static string IpToHex(string ip)
    {
        if (IPAddress.TryParse(ip, out var addr))
            return string.Join(" ", addr.GetAddressBytes().Select(b => b.ToString("X2")));
        return Packet.ToHex(ip);
    }
}

public sealed class ApplicationLayer : OsiLayer
{
    public ApplicationLayer() : base(7, "Application (יישום)", "HTTPS/HTTP/SMTP/DNS/FTP", "Data") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L7:{packet.AppProtocol}|PORT={packet.DestinationPort}|LEN={packet.CurrentData.Length}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = new List<HeaderField>
        {
            new("פרוטוקול יישום", packet.AppProtocol, Packet.ToHex(packet.AppProtocol)),
            new("פורט שירות", packet.DestinationPort.ToString(), packet.DestinationPort.ToString("X4")),
            new("אורך תוכן (Payload)", $"{packet.OriginalData.Length} תווים", packet.OriginalData.Length.ToString("X4"))
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, packet.AppProtocol, Pdu, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "HTTPS", "HTTP", "SMTP", "DNS", "FTP" },
            new[] { "דפדפן", "שרת ווב", "לקוח מייל", "API" },
            $"האפליקציה בונה הודעת {packet.AppProtocol} ומוסיפה כותרת עם סוג השירות ואורך התוכן."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, packet.AppProtocol, Pdu, "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("סטטוס פענוח", "הושלם", "4F 4B"), new HeaderField("תוכן שהתקבל", Truncate(packet.CurrentData, 40), Packet.ToHex(Truncate(packet.CurrentData, 8))) },
            new[] { "HTTPS", "HTTP", "SMTP", "DNS", "FTP" },
            new[] { "דפדפן", "אפליקציית קצה" },
            "כותרת היישום הוסרה והמידע המקורי הועבר ישירות לאפליקציה בצד המקבל."));
    }
}

public sealed class PresentationLayer : OsiLayer
{
    public PresentationLayer() : base(6, "Presentation (תצוגה)", "UTF-8 / Base64 / TLS", "Data") { }

    public override void Encapsulate(Packet packet)
    {
        bool useTls = packet.AppProtocol.Equals("HTTPS", StringComparison.OrdinalIgnoreCase);
        string protoLabel = useTls ? "TLS 1.3 + UTF-8" : "UTF-8 + Base64";
        string header = useTls ? "[L6:TLS1.3+AES-GCM]" : "[L6:UTF8+BASE64]";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(packet.CurrentData));
        packet.PushHeader(header);
        packet.CurrentData = $"{header}|{encoded}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = new List<HeaderField>
        {
            new("קידוד תווים", "UTF-8", "01"),
            new("הצפנה/טרנספורם", protoLabel, useTls ? "17 03 03" : "42 36 34"),
            new("אורך לאחר קידוד", $"{encoded.Length} תווים", encoded.Length.ToString("X4"))
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, protoLabel, Pdu, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "TLS 1.3", "SSL", "UTF-8", "JSON", "AES-GCM" },
            new[] { "TLS Terminator", "ספריית קריפטוגרפיה" },
            useTls
                ? "שכבת התצוגה מקודדת את ההודעה ומצפינה אותה בתקן TLS/AES-GCM להגנה מפני האזנה."
                : "שכבת התצוגה ממירה את הטקסט לקידוד UTF-8 ו-Base64 לשידור בטוח בין מערכות שונות."));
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
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, header.Contains("TLS") ? "TLS 1.3 + UTF-8" : "UTF-8 + Base64", Pdu, "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("פענוח הצפנה/קידוד", "תקין", "00"), new HeaderField("פלט מפוענח", Truncate(packet.CurrentData, 40), Packet.ToHex(Truncate(packet.CurrentData, 8))) },
            new[] { "TLS 1.3", "UTF-8", "Base64" },
            new[] { "TLS Terminator", "מנוע קידוד" },
            "שכבת התצוגה מפענחת את הקידוד/הצפנה ומחזירה טקסט תקני לשכבת היישום."));
    }
}

public sealed class SessionLayer : OsiLayer
{
    public SessionLayer() : base(5, "Session (שיחה)", "Session-ID / Sync", "Data") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L5:SID={packet.SessionId}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = new List<HeaderField>
        {
            new("מזהה שיחה (Session ID)", packet.SessionId, Packet.ToHex(packet.SessionId)),
            new("מצב שיחה", "ESTABLISHED", "01"),
            new("סנכרון דו-כיווני", "Full-Duplex", "02")
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, Pdu, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "NetBIOS", "RPC", "SIP", "Session Cookies" },
            new[] { "Load Balancer", "Session Manager" },
            "שכבת השיחה משייכת את החבילה למזהה שיחה ייחודי כדי לנהל פתיחה, שמירה וסגירה של הקשר."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, Pdu, "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("אימות Session ID", packet.SessionId, Packet.ToHex(packet.SessionId)), new HeaderField("סטטוס", "סשן פעיל", "01") },
            new[] { "RPC", "Session Cookies" },
            new[] { "Session Manager" },
            "מזהה השיחה מאומת בצד המקבל והכותרת מוסרת לפני העברה לשכבת התצוגה."));
    }
}

public sealed class TransportLayer : OsiLayer
{
    public TransportLayer() : base(4, "Transport (תעבורה)", "TCP", "Segment") { }

    public override void Encapsulate(Packet packet)
    {
        string transportProto = packet.AppProtocol.Equals("DNS", StringComparison.OrdinalIgnoreCase) ? "UDP" : "TCP";
        string header = transportProto == "TCP"
            ? $"[L4:TCP|SRC={packet.SourcePort}|DST={packet.DestinationPort}|SEQ=1001|ACK=2001|FLAGS=PSH,ACK]"
            : $"[L4:UDP|SRC={packet.SourcePort}|DST={packet.DestinationPort}|LEN={packet.CurrentData.Length + 8}]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = transportProto == "TCP"
            ? new List<HeaderField>
            {
                new("פורט מקור (Src Port)", packet.SourcePort.ToString(), packet.SourcePort.ToString("X4")),
                new("פורט יעד (Dst Port)", packet.DestinationPort.ToString(), packet.DestinationPort.ToString("X4")),
                new("Sequence Number", "1001", "000003E9"),
                new("Acknowledgment", "2001", "000007D1"),
                new("דגלים (Flags)", "PSH, ACK", "18"),
                new("גודל חלון (Window)", "65535", "FFFF")
            }
            : new List<HeaderField>
            {
                new("פורט מקור (Src Port)", packet.SourcePort.ToString(), packet.SourcePort.ToString("X4")),
                new("פורט יעד (Dst Port)", packet.DestinationPort.ToString(), packet.DestinationPort.ToString("X4")),
                new("אורך UDP", $"{packet.CurrentData.Length} בתים", packet.CurrentData.Length.ToString("X4"))
            };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, transportProto, transportProto == "TCP" ? "Segment" : "Datagram", "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "TCP", "UDP", "QUIC" },
            new[] { "Firewall", "NAT Gateway", "TCP/IP Stack" },
            transportProto == "TCP"
                ? "שכבת התעבורה אורזת את הנתונים ל-Segment של TCP עם פורטים, מספרי רצף ואישור הגעה."
                : "שכבת התעבורה אורזת את הנתונים ל-Datagram מהיר של UDP ללא לחיצת יד."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        bool isUdp = header.Contains("UDP");
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, isUdp ? "UDP" : "TCP", isUdp ? "Datagram" : "Segment", "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("אימות Checksum", "תקין", "A1 B2"), new HeaderField("הפניה לפורט יעד", packet.DestinationPort.ToString(), packet.DestinationPort.ToString("X4")) },
            new[] { "TCP", "UDP" },
            new[] { "TCP/IP Stack", "Firewall" },
            "סדר המקטעים וה-Checksum מאומתים, וכותרת שכבת התעבורה מוסרת."));
    }
}

public sealed class NetworkLayer : OsiLayer
{
    public NetworkLayer() : base(3, "Network (רשת)", "IPv4", "Packet") { }

    public override void Encapsulate(Packet packet)
    {
        string header = $"[L3:IPv4|SRC={packet.SourceIp}|DST={packet.DestinationIp}|TTL=64]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = new List<HeaderField>
        {
            new("גרסה / IHL", "IPv4 / 20 bytes", "45"),
            new("אורך כולל (Total Length)", $"{byteCount} בתים", byteCount.ToString("X4")),
            new("TTL (Time To Live)", "64", "40"),
            new("פרוטוקול שכבה 4", packet.AppProtocol.Equals("DNS", StringComparison.OrdinalIgnoreCase) ? "UDP (17)" : "TCP (6)",
                packet.AppProtocol.Equals("DNS", StringComparison.OrdinalIgnoreCase) ? "11" : "06"),
            new("IP מקור", packet.SourceIp, IpToHex(packet.SourceIp)),
            new("IP יעד", packet.DestinationIp, IpToHex(packet.DestinationIp))
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, Pdu, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "IPv4", "IPv6", "ICMP", "OSPF", "BGP" },
            new[] { "Router (נתב)", "Layer 3 Switch" },
            "שכבת הרשת מוסיפה כתובות IP מקור ויעד וערך TTL לצורך ניתוב החבילה בין רשתות שונות."));
    }

    public override void Decapsulate(Packet packet)
    {
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, Protocol, Pdu, "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("אימות IP יעד", packet.DestinationIp, IpToHex(packet.DestinationIp)), new HeaderField("בדיקת TTL", "63 (תקין)", "3F") },
            new[] { "IPv4", "IPv6" },
            new[] { "Router (נתב)" },
            "הנתב/מחשב היעד בודק את כתובת ה-IP ואת ה-TTL ומסיר את כותרת שכבת הרשת."));
    }
}

public sealed class DataLinkLayer : OsiLayer
{
    public DataLinkLayer() : base(2, "Data Link (קישור נתונים)", "Ethernet II", "Frame") { }

    private static string ResolveLinkProtocol(string medium) => medium switch
    {
        "Wi-Fi" => "IEEE 802.11 (Wi-Fi)",
        "Fiber" => "Ethernet II (Fiber)",
        "Coaxial" => "DOCSIS / Coaxial",
        "Radio" => "RF Frame",
        _ => "Ethernet II (IEEE 802.3)"
    };

    public override void Encapsulate(Packet packet)
    {
        string linkProto = ResolveLinkProtocol(packet.Medium);
        string header = $"[L2:{packet.Medium.ToUpperInvariant()}|SRC={packet.SourceMac}|DST={packet.DestinationMac}|TYPE=0x0800]";
        packet.PushHeader(header);
        packet.CurrentData = $"{header} {packet.CurrentData}";
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        var fields = new List<HeaderField>
        {
            new("פרוטוקול קישור", linkProto, "08 00"),
            new("MAC מקור", packet.SourceMac, packet.SourceMac.Replace(":", " ")),
            new("MAC יעד", packet.DestinationMac, packet.DestinationMac.Replace(":", " ")),
            new("EtherType", "IPv4 (0x0800)", "08 00"),
            new("FCS / CRC-32", "מאומת (דוגמה)", "9C 4A 12 E7")
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, linkProto, Pdu, "ENCAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount, fields,
            new[] { "Ethernet II", "IEEE 802.11", "ARP", "VLAN" },
            new[] { "Switch (מתג)", "NIC (כרטיס רשת)", "Access Point" },
            $"שכבת קישור הנתונים עוטפת את החבילה למסגרת ({linkProto}) עם כתובות MAC לתקשורת מקומית."));
    }

    public override void Decapsulate(Packet packet)
    {
        string linkProto = ResolveLinkProtocol(packet.Medium);
        string header = packet.PopHeader();
        if (!string.IsNullOrEmpty(header) && packet.CurrentData.StartsWith(header + " ", StringComparison.Ordinal))
            packet.CurrentData = packet.CurrentData[(header.Length + 1)..];
        var (hex, bin, byteCount, bitCount) = Packet.EncodeFormats(packet.CurrentData);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, linkProto, Pdu, "DECAPSULATE", header,
            Truncate(packet.CurrentData), Truncate(packet.CurrentData, 320), hex, bin,
            byteCount, bitCount,
            new[] { new HeaderField("אימות MAC יעד", packet.DestinationMac, packet.DestinationMac.Replace(":", " ")), new HeaderField("בדיקת CRC-32", "תקין", "00") },
            new[] { "Ethernet II", "IEEE 802.11" },
            new[] { "Switch (מתג)", "NIC (כרטיס רשת)" },
            "כרטיס הרשת מאמת את כתובת ה-MAC ואת שלמות המסגרת (FCS) ומסיר את כותרת השכבה."));
    }
}

public sealed class PhysicalLayer : OsiLayer
{
    public PhysicalLayer() : base(1, "Physical (פיזית)", "Binary Signal", "Bits") { }

    private static string ResolveSignalType(string medium) => medium switch
    {
        "Wi-Fi" => "גלי רדיו 2.4/5GHz (OFDM)",
        "Fiber" => "פולסי אור (סיב אופטי)",
        "Coaxial" => "אותות חשמל מאופננים (כבל קואקסיאלי)",
        "Radio" => "גלי רדיו אלחוטיים (RF)",
        _ => "אותות חשמליים (כבל נחושת Cat6)"
    };

    public override void Encapsulate(Packet packet)
    {
        byte[] raw = Encoding.UTF8.GetBytes(packet.CurrentData);
        string bitsPreview = string.Join(" ", raw.Take(8).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        if (raw.Length > 8) bitsPreview += $" ... (+{raw.Length - 8} בתים)";

        string fullBinaryWave = string.Join("", raw.Take(64).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        string hexPreview = string.Join(" ", raw.Take(48).Select(b => b.ToString("X2")));
        if (raw.Length > 48) hexPreview += $" ... (+{raw.Length - 48} בתים)";

        string signalDesc = ResolveSignalType(packet.Medium);
        string hexFrame = Convert.ToHexString(raw);
        packet.PushHeader("[L1:BITS]");
        packet.CurrentData = hexFrame;

        var fields = new List<HeaderField>
        {
            new("תווך פיזי", packet.Medium, Packet.ToHex(packet.Medium)),
            new("סוג אות", signalDesc, "01 00"),
            new("כמות סיביות", $"{raw.Length * 8} bits ({raw.Length} bytes)", (raw.Length * 8).ToString("X4"))
        };

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, signalDesc, Pdu, "ENCAPSULATE", $"{raw.Length * 8} bits",
            bitsPreview, bitsPreview, hexPreview, fullBinaryWave,
            raw.Length, raw.Length * 8, fields,
            new[] { "IEEE 802.3", "802.11 PHY", "Fiber Optics" },
            new[] { "כבל Cat6", "סיב אופטי", "אנטנת Wi-Fi", "Hub / Repeater" },
            $"המסגרת מומרת לזרם סיביות (0 ו-1) ומשודרת כ-{signalDesc}."));
    }

    public override void Decapsulate(Packet packet)
    {
        string signalDesc = ResolveSignalType(packet.Medium);
        string header = packet.PopHeader();
        byte[] raw = Convert.FromHexString(packet.CurrentData);
        string bitsPreview = string.Join(" ", raw.Take(8).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        string fullBinaryWave = string.Join("", raw.Take(64).Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
        string hexPreview = string.Join(" ", raw.Take(48).Select(b => b.ToString("X2")));
        packet.CurrentData = Encoding.UTF8.GetString(raw);

        packet.RecordStep(new PacketLayerStep(
            LayerNumber, LayerName, signalDesc, Pdu, "DECAPSULATE", header,
            bitsPreview, bitsPreview, hexPreview, fullBinaryWave,
            raw.Length, raw.Length * 8,
            new[] { new HeaderField("קליטה מהתווך", packet.Medium, "01"), new HeaderField("סיביות ששוחזרו", $"{raw.Length * 8} bits", (raw.Length * 8).ToString("X4")) },
            new[] { "IEEE 802.3", "802.11 PHY" },
            new[] { "NIC (מקלט פיזי)", "Modem" },
            "כרטיס הרשת קולט את הסיביות מהתווך הפיזי ומשחזר אותן חזרה למסגרת בתים."));
    }
}

/// <summary>
/// מעבד הסימולציה: מריץ את החבילה באופן פולימורפי דרך 7 השכבות בעטיפה (7→1) ובפתיחה (1→7).
/// </summary>
public sealed class OsiSimulatorProcessor
{
    private static readonly Dictionary<string, int> ProtocolPorts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["HTTPS"] = 443,
        ["HTTP"] = 80,
        ["SMTP"] = 25,
        ["DNS"] = 53,
        ["FTP"] = 21
    };

    private static readonly HashSet<string> AllowedMediums = new(StringComparer.OrdinalIgnoreCase)
    {
        "Ethernet", "Wi-Fi", "Fiber", "Coaxial", "Radio"
    };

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
        return RunSimulation(inputData, new OsiSimulationOptions(SessionId: sessionId));
    }

    public OsiSimulationResult RunSimulation(string inputData, OsiSimulationOptions options)
    {
        if (string.IsNullOrWhiteSpace(inputData))
            throw new ArgumentException("תוכן ההודעה לסימולציה אינו יכול להיות ריק.", nameof(inputData));

        string proto = ProtocolPorts.ContainsKey(options.Protocol ?? "")
            ? options.Protocol!.ToUpperInvariant()
            : "HTTPS";
        int dstPort = ProtocolPorts[proto];
        string medium = AllowedMediums.FirstOrDefault(m => m.Equals(options.Medium, StringComparison.OrdinalIgnoreCase))
            ?? "Ethernet";

        string srcIp = IPAddress.TryParse(options.SourceIp, out _) ? options.SourceIp.Trim() : "192.168.1.10";
        string dstIp = IPAddress.TryParse(options.DestinationIp, out _) ? options.DestinationIp.Trim() : "93.184.216.34";

        var handshakeSteps = new List<HandshakeStep>();
        if (options.UseHandshake && !proto.Equals("DNS", StringComparison.OrdinalIgnoreCase))
        {
            handshakeSteps.Add(new HandshakeStep(1, "CLIENT_TO_SERVER", "SYN", 1000, 0, "הלקוח מבקש לפתוח חיבור TCP ושולח מספר רצף התחלתי (Seq=1000)."));
            handshakeSteps.Add(new HandshakeStep(2, "SERVER_TO_CLIENT", "SYN-ACK", 2000, 1001, "השרת מאשר את בקשת הלקוח (Ack=1001) ושולח מספר רצף משלו (Seq=2000)."));
            handshakeSteps.Add(new HandshakeStep(3, "CLIENT_TO_SERVER", "ACK", 1001, 2001, "הלקוח מאשר קבלה (Ack=2001) – החיבור הדו-כיווני מוקם ומתחילה העברת הנתונים."));
        }

        var packet = new Packet(
            data: inputData.Trim(),
            appProtocol: proto,
            medium: medium,
            sourceIp: srcIp,
            destinationIp: dstIp,
            destinationPort: dstPort,
            sessionId: options.SessionId);

        foreach (OsiLayer layer in _layers)
        {
            layer.Encapsulate(packet);
        }

        for (int i = _layers.Count - 1; i >= 0; i--)
        {
            _layers[i].Decapsulate(packet);
        }

        return new OsiSimulationResult(
            OriginalData: packet.OriginalData,
            FinalRecoveredData: packet.CurrentData,
            IntegrityVerified: string.Equals(packet.OriginalData, packet.CurrentData, StringComparison.Ordinal),
            Protocol: proto,
            Medium: medium,
            UsedHandshake: handshakeSteps.Count > 0,
            SourceIp: srcIp,
            DestinationIp: dstIp,
            HandshakeSteps: handshakeSteps,
            EncapsulationSteps: packet.EncapsulationSteps,
            DecapsulationSteps: packet.DecapsulationSteps,
            ExecutedAt: DateTimeOffset.UtcNow
        );
    }
}
