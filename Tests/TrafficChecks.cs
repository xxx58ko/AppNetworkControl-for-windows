using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using AppNetworkControl;

internal static class TrafficChecks
{
    private static int checks;
    private static void Equal(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException(what);
        checks++;
    }

    private static void Decoder()
    {
        int[] ids = { 10, 11, 26, 27, 42, 43, 58, 59 };
        foreach (int id in ids)
        {
            bool v6 = id == 26 || id == 27 || id == 58 || id == 59;
            IPAddress source = IPAddress.Parse(v6 ? "2001:db8::2" : "192.0.2.2");
            IPAddress target = IPAddress.Parse(v6 ? "2001:db8:1::99" : "198.51.100.99");
            int width = source.GetAddressBytes().Length;
            byte[] wire = new byte[8 + width * 2 + 4];
            Buffer.BlockCopy(BitConverter.GetBytes(123456u), 0, wire, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(4000000000u), 0, wire, 4, 4);
            Buffer.BlockCopy(target.GetAddressBytes(), 0, wire, 8, width);
            Buffer.BlockCopy(source.GetAddressBytes(), 0, wire, 8 + width, width);
            int ports = 8 + 2 * width;
            wire[ports] = 1; wire[ports + 1] = 187;
            wire[ports + 2] = 0xc0; wire[ports + 3] = 0x01;
            NetworkObservation read;
            Equal(KernelNetworkEvent.Decode(KernelNetworkEvent.Provider, id, 0, wire, out read) == DecodeResult.Payload, "Known layout");
            Equal(read.ProcessId == 123456 && read.Bytes == 4000000000u, "PID and unsigned byte count");
            Equal(read.Source.Equals(source) && read.Destination.Equals(target), "Address order");
            Equal(read.SourcePort == 49153 && read.DestinationPort == 443, "Network-order ports");
            Equal(read.Direction == (id % 2 == 0 ? TransferDirection.Upload : TransferDirection.Download), "Transfer direction");
            Equal(read.Protocol == (id < 40 ? ProtocolType.Tcp : ProtocolType.Udp), "Transport");
            Equal(KernelNetworkEvent.Decode(KernelNetworkEvent.Provider, id, 1, wire, out read) ==
                DecodeResult.UnsupportedLayout && read == null, "Unknown version");
            Array.Resize(ref wire, wire.Length - 1);
            Equal(KernelNetworkEvent.Decode(KernelNetworkEvent.Provider, id, 0, wire, out read) ==
                DecodeResult.UnsupportedLayout && read == null, "Short event");
        }
        foreach (int id in new[] { 12, 13, 14, 16, 18, 28, 29, 30, 32, 34 })
        {
            NetworkObservation ignored;
            Equal(KernelNetworkEvent.Decode(KernelNetworkEvent.Provider, id, 0, null, out ignored) ==
                DecodeResult.Ignored && ignored == null, "Connection, retransmit and copy records must not add bytes.");
        }
        NetworkObservation none;
        Equal(KernelNetworkEvent.Decode(Guid.Empty, 10, 0, null, out none) == DecodeResult.Ignored, "Wrong provider");
    }

    // Number of non-negative multiples of period in [start,end).
    private static long Count(long start, long end, int period)
    {
        start = Math.Max(0, start);
        return (end + period - 1) / period - (start + period - 1) / period;
    }

    private static void CheckTotals(TrafficTotals data, long start, long end)
    {
        Equal(data.Internet.Upload == Count(start, end, 2) * 300, "Internet upload");
        Equal(data.Internet.Download == Count(start, end, 7) * 4096, "Internet download");
        Equal(data.LocalNetwork.Upload == Count(start, end, 11) * 17 && data.LocalNetwork.Download == 0, "Local bytes");
        Equal(data.Unclassified.Download == Count(start, end, 13) * 201 && data.Unclassified.Upload == 0, "Unknown bytes");
    }

    private static void SlidingWindows()
    {
        long now = 0;
        TrafficWindow window = new TrafficWindow(delegate { return now; });
        Guid app = Guid.NewGuid(), idle = Guid.NewGuid();
        window.Record(idle, DestinationKind.LocalNetwork, TransferDirection.Download, 9);
        for (now = 0; now < 190000; now++)
        {
            if (now % 2 == 0)
            {
                window.Record(app, DestinationKind.Internet, TransferDirection.Upload, 100);
                window.Record(app, DestinationKind.Internet, TransferDirection.Upload, 200);
            }
            if (now % 7 == 0) window.Record(app, DestinationKind.Internet, TransferDirection.Download, 4096);
            if (now % 11 == 0) window.Record(app, DestinationKind.LocalNetwork, TransferDirection.Upload, 17);
            if (now % 13 == 0) window.Record(app, DestinationKind.Unclassified, TransferDirection.Download, 201);
            if (now > 0 && (now % 1499 == 0 || now == 59 || now == 60 || now == 61 ||
                now == 86399 || now == 86400 || now == 86401 || now == 189999))
            {
                foreach (int minutes in new[] { 1, 30, 1439, 1440 })
                {
                    Dictionary<Guid, AppTraffic> snapshot = window.Snapshot(minutes);
                    CheckTotals(snapshot[app].WindowBytes, now - minutes * 60, now);
                    CheckTotals(snapshot[app].BytesInLastCompleteSecond, now - 1, now);
                    Equal(snapshot.ContainsKey(idle) == (now <= 60 * minutes), "Expired idle history");
                }
            }
        }
        Parallel.For(0, 4096, delegate(int i) {
            window.Record(Guid.Empty, DestinationKind.Internet, TransferDirection.Upload, 700000u);
        });
        now++;
        AppTraffic anonymous = window.Snapshot(1)[Guid.Empty];
        Equal(anonymous.WindowBytes.Internet.Upload == 0 && anonymous.WindowBytes.Unclassified.Upload == 4096L * 700000,
            "Multiple writers, 64-bit sums and unknown process");
        Equal(anonymous.BytesInLastCompleteSecond.Unclassified.Upload == anonymous.WindowBytes.Unclassified.Upload, "Rate");
        now += 86401;
        Equal(window.Snapshot(1440).Count == 0, "No records past the retention limit");
        Equal(new TrafficWindow(delegate { return now; }).Snapshot(30).Count == 0, "Independent collector lifetime");
        foreach (int invalid in new[] { -2, 0, 1441 })
        {
            try { window.Snapshot(invalid); throw new Exception("Invalid time range was accepted."); }
            catch (ArgumentOutOfRangeException) { checks++; }
        }
    }

    private static void ComponentTotals()
    {
        long now=2;
        var window=new TrafficWindow(delegate{return now;});
        Guid app=Guid.NewGuid();
        string helper=@"C:\App\Helper.exe",main=@"C:\App\Main.exe";
        window.Record(app,helper,DestinationKind.Internet,TransferDirection.Upload,20);
        window.Record(app,helper.ToLowerInvariant(),DestinationKind.Internet,TransferDirection.Upload,5);
        window.Record(app,main,DestinationKind.Internet,TransferDirection.Download,30);
        window.Record(app,null,DestinationKind.Internet,TransferDirection.Upload,4);
        window.Record(app,main,DestinationKind.LocalNetwork,TransferDirection.Download,101);
        now++;
        Dictionary<string,Dictionary<string,AppTraffic>> byApp;
        var total=window.Snapshot(1,out byApp)[app];
        var parts=byApp[app.ToString("D")];
        Equal(parts.Count==2 && parts[helper.ToUpperInvariant()].WindowBytes.Internet.Upload==25,"One component per normalized path");
        Equal(total.WindowBytes.Internet.Upload==29 && total.WindowBytes.Internet.Download==30 && total.WindowBytes.LocalNetwork.Download==101,"Every byte is counted once in its scope");
        var known=new AppTraffic();foreach(var part in parts.Values)known.Add(part);
        Equal(total.Except(known).BytesInLastCompleteSecond.Internet.Upload==4,"Residual reconciles the live rate");
        now+=61;
        Equal(window.Snapshot(1,out byApp).Count==0 && byApp.Count==0,"Totals and components observe the same rolling window");
    }

    public static void Main()
    {
        Decoder();
        SlidingWindows();
        ComponentTotals();
        Console.WriteLine("PASS: " + checks + " decoder and retention assertions using deterministic input.");
    }
}
