using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace AppNetworkControl { public sealed class NetworkRoutes
{
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct SocketAddress
    {
        public ushort Family, Port;
        public uint V4OrFlow, A, B, C, D, Scope;
        public bool Unspecified
        {
            get { return Family == 2 ? V4OrFlow == 0 : Family == 23 && (A | B | C | D) == 0; }
        }
        public IPAddress AsAddress()
        {
            if (Family == 2) return new IPAddress(BitConverter.GetBytes(V4OrFlow));
            if (Family != 23) throw new InvalidOperationException("Unexpected sockaddr family.");
            byte[] bytes = new byte[16];
            Buffer.BlockCopy(new uint[] { A, B, C, D }, 0, bytes, 0, bytes.Length);
            return new IPAddress(bytes, Scope);
        }
        public static SocketAddress From(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4) return new SocketAddress { Family = 2, V4OrFlow = BitConverter.ToUInt32(b, 0) };
            return new SocketAddress { Family = 23, A = BitConverter.ToUInt32(b, 0), B = BitConverter.ToUInt32(b, 4),
                C = BitConverter.ToUInt32(b, 8), D = BitConverter.ToUInt32(b, 12), Scope = checked((uint)ip.ScopeId) };
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Prefix { public SocketAddress Address; public byte Length; }
    [StructLayout(LayoutKind.Sequential)]
    private struct Route
    {
        public ulong Luid;
        public uint IfIndex;
        public Prefix Destination;
        public SocketAddress NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
        public byte Loopback, AutoconfigureAddress, Publish, Immortal;
        public uint Age, Origin;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TableHeader { public uint Count; public Route FirstRow; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct InterfaceInfo
    {
        public ulong Luid;
        public uint Index;
        public Guid Id;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Alias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Description;
        public uint AddressLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] Address;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] Permanent;
        public uint Mtu, Type, TunnelType, MediaType, PhysicalMediumType, AccessType, DirectionType;
        public byte Flags;
        public uint OperStatus, AdminStatus, MediaState;
        public Guid NetworkId;
        public uint ConnectionType;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 20)] public ulong[] Statistics;
    }
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern void FreeMibTable(IntPtr table);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetIfEntry2(ref InterfaceInfo row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetBestRoute2(IntPtr luid, uint index,
        IntPtr source, ref SocketAddress destination, uint sortOptions, out Route best, out SocketAddress bestSource);

    private static List<Route> Routes()
    {
        IntPtr table;
        uint rc = GetIpForwardTable2(0, out table);
        if (rc != 0) throw new Win32Exception((int)rc);
        try
        {
            int count = Marshal.ReadInt32(table);
            int rowSize = Marshal.SizeOf(typeof(Route));
            int offset = Marshal.OffsetOf(typeof(TableHeader), "FirstRow").ToInt32();
            if (count < 0 || count > 1000000 || rowSize != 104 || offset != 8)
                throw new InvalidOperationException("Unexpected native route table layout or count.");
            List<Route> rows = new List<Route>(count);
            for (int i = 0; i < count; i++)
            {
                Route row = (Route)Marshal.PtrToStructure(IntPtr.Add(table, checked(offset + i * rowSize)), typeof(Route));
                ushort family = row.Destination.Address.Family;
                if ((family != 2 && family != 23) || row.NextHop.Family != family ||
                    row.Destination.Length > (family == 2 ? 32 : 128) || row.IfIndex == 0)
                    throw new InvalidOperationException("Invalid route row.");
                rows.Add(row);
            }
            return rows;
        }
        finally { FreeMibTable(table); }
    }

    private static InterfaceInfo Interface(uint index)
    {
        InterfaceInfo row = new InterfaceInfo { Index = index, Address = new byte[32], Permanent = new byte[32],
            Statistics = new ulong[20] };
        uint rc = GetIfEntry2(ref row);
        if (rc != 0) throw new Win32Exception((int)rc);
        if (row.Index != index || row.Id == Guid.Empty) throw new InvalidOperationException("Invalid interface identity.");
        return row;
    }

    private static bool Contains(IPAddress prefix, byte length, IPAddress address)
    {
        byte[] left = prefix.GetAddressBytes(), right = address.GetAddressBytes();
        if (left.Length != right.Length) return false;
        for (int i = 0; i < length; i++)
            if (((left[i / 8] ^ right[i / 8]) & (128 >> (i % 8))) != 0) return false;
        return true;
    }


    public sealed class Link
    {
        public Guid Id;
        public uint Index;
        public string Alias;
        public bool Physical, Loopback;
        public readonly List<string> Prefixes = new List<string>();
        public readonly List<IPAddress> Addresses = new List<IPAddress>();
        public override string ToString() { return Alias + "  " + Id.ToString("D"); }
    }
    public Link[] Links { get; private set; }
    public string Error { get; private set; }
    private readonly Dictionary<string, DestinationKind> cache = new Dictionary<string, DestinationKind>();

    private static HashSet<Guid> HardwareAdapters()
    {
        var ids=new HashSet<Guid>();
        using(var entries=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"))
        {
            if(entries==null)return ids;
            foreach(string name in entries.GetSubKeyNames().Where(s=>s.Length==4 && s.All(Char.IsDigit)))
            using(var item=entries.OpenSubKey(name))
            {
                if(item==null)continue;
                string bus=(item.GetValue("MatchingDeviceId") as string??"").Split('\\')[0];
                Guid id;int flags;
                if(new[]{"PCI","USB","PCMCIA","SD"}.Contains(bus,StringComparer.OrdinalIgnoreCase) &&
                    Int32.TryParse(Convert.ToString(item.GetValue("Characteristics")),out flags) && (flags&7)==4 &&
                    Guid.TryParse(item.GetValue("NetCfgInstanceId") as string,out id))ids.Add(id);
            }
        }
        return ids;
    }

    public static NetworkRoutes Capture()
    {
        NetworkRoutes snapshot = new NetworkRoutes { Links = new Link[0] };
        try
        {
            List<Route> routes = Routes();
            var hardware = HardwareAdapters();
            Dictionary<Guid, NetworkInterface> managed = new Dictionary<Guid, NetworkInterface>();
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                Guid id;
                if (Guid.TryParse(nic.Id, out id) && nic.OperationalStatus == OperationalStatus.Up) managed[id] = nic;
            }
            List<Link> links = new List<Link>();
            foreach (IGrouping<uint, Route> group in routes.GroupBy(r => r.IfIndex))
            {
                InterfaceInfo native = Interface(group.Key);
                if (native.OperStatus != 1) continue;
                Link link = new Link { Id = native.Id, Index = group.Key, Alias = native.Alias, Loopback = native.Type == 24,
                    Physical = (native.Flags & 1) != 0 && (native.Type == 6 || native.Type == 71) && hardware.Contains(native.Id) };
                NetworkInterface nic;
                if (managed.TryGetValue(native.Id, out nic))
                {
                    foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
                    {
                        IPAddress address = unicast.Address;
                        link.Addresses.Add(new IPAddress(address.GetAddressBytes()));
                        if (!link.Physical || unicast.PrefixLength <= 0) continue;
                        foreach (Route route in group)
                        {
                            if (!route.NextHop.Unspecified || route.Destination.Length != unicast.PrefixLength) continue;
                            IPAddress network = route.Destination.Address.AsAddress();
                            if (!Contains(network, route.Destination.Length, address)) continue;
                            string prefix = new IPAddress(network.GetAddressBytes()) + "/" + route.Destination.Length;
                            if (!link.Prefixes.Contains(prefix)) link.Prefixes.Add(prefix);
                        }
                    }
                }
                links.Add(link);
            }
            snapshot.Links = links.ToArray();
        }
        catch (Exception e) { snapshot.Error = e.Message; }
        return snapshot;
    }

    private static bool IsPublicEndpoint(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        if (b.Length == 16) return (b[0] & 0xe0) == 0x20 && !(b[0] == 0x20 && b[1] == 1 && b[2] == 0x0d && b[3] == 0xb8) &&
            !ip.IsIPv6Teredo && !(b[0] == 0x20 && b[1] == 2);
        return b[0] != 0 && b[0] != 10 && b[0] != 127 && b[0] < 224 &&
            !(b[0] == 100 && b[1] >= 64 && b[1] < 128) && !(b[0] == 169 && b[1] == 254) &&
            !(b[0] == 172 && b[1] >= 16 && b[1] < 32) && !(b[0] == 192 && (b[1] == 168 || b[1] == 0 || (b[1] == 88 && b[2] == 99))) &&
            !(b[0] == 198 && (b[1] == 18 || b[1] == 19 || (b[1] == 51 && b[2] == 100))) &&
            !(b[0] == 203 && b[1] == 0 && b[2] == 113);
    }

    public DestinationKind Classify(NetworkObservation observation, IList<VpnNetwork> vpn)
    {
        if (Error != null) return DestinationKind.Unclassified;
        string key = observation.Source + "|" + observation.Destination;
        lock (cache)
        {
            DestinationKind result;
            if (cache.TryGetValue(key, out result)) return result;
            result = ClassifyEndpoints(observation.Source, observation.Destination, vpn);
            if (cache.Count >= 4096) cache.Clear();
            cache[key] = result;
            return result;
        }
    }

    private DestinationKind ClassifyEndpoints(IPAddress source, IPAddress destination, IList<VpnNetwork> vpn)
    {
        Link[] first = Links.Where(l => l.Addresses.Contains(source)).ToArray();
        Link[] second = Links.Where(l => l.Addresses.Contains(destination)).ToArray();
        if (first.Length + second.Length != 1) return DestinationKind.Unclassified;
        Link local = first.Length == 1 ? first[0] : second[0];
        if (local.Loopback) return DestinationKind.Unclassified;
        IPAddress remote = first.Length == 1 ? destination : source;
        SocketAddress target = SocketAddress.From(remote), selectedSource;
        Route route;
        if (GetBestRoute2(IntPtr.Zero, local.Index, IntPtr.Zero, ref target, 0, out route, out selectedSource) != 0 ||
            route.IfIndex != local.Index) return DestinationKind.Unclassified;
        if (vpn.Any(v => v.Matches(local.Id, remote))) return DestinationKind.LocalNetwork;
        if (vpn.Any(v => v.AdapterId == local.Id)) return DestinationKind.Unclassified;
        if (!local.Physical) return DestinationKind.Unclassified;
        if (route.NextHop.Unspecified && local.Prefixes.Any(s => {
            string[] parts = s.Split('/'); return Contains(IPAddress.Parse(parts[0]), Byte.Parse(parts[1]), remote);
        })) return DestinationKind.LocalNetwork;
        if (!route.NextHop.Unspecified && IsPublicEndpoint(remote) && !Links.Any(l => !l.Physical && !l.Loopback))
            return DestinationKind.Internet;
        return DestinationKind.Unclassified;
    }
} }
