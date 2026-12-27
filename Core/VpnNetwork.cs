using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace AppNetworkControl
{
    public sealed class VpnNetwork
    {
        private readonly byte[] addressBytes;
        public Guid AdapterId { get; private set; }
        public string Prefix { get; private set; }
        public int Length { get; private set; }
        public int AddressBits { get { return addressBytes.Length * 8; } }

        public VpnNetwork(Guid adapterId, string prefix)
        {
            if (adapterId == Guid.Empty) throw new ArgumentException("A VPN adapter identity is required.");
            string[] parts = (prefix ?? "").Trim().Split('/');
            IPAddress address;
            int length;
            if (parts.Length != 2 || parts[0].Contains("%") || !IPAddress.TryParse(parts[0], out address) ||
                !Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out length))
                throw new ArgumentException("Enter a network address and prefix length, for example 10.20.0.0/16.");
            if (address.AddressFamily == AddressFamily.InterNetwork &&
                !String.Equals(parts[0], address.ToString(), StringComparison.Ordinal))
                throw new ArgumentException("An IPv4 address must contain four unambiguous decimal octets.");
            if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
                throw new ArgumentException("Use an IPv4 prefix for IPv4-mapped addresses.");
            addressBytes = address.GetAddressBytes();
            if (length <= 0 || length > AddressBits)
                throw new ArgumentException("A VPN intranet prefix cannot be the default route.");
            byte[] network = (byte[])addressBytes.Clone();
            for (int bit = length; bit < AddressBits; bit++) network[bit / 8] &= (byte)~(128 >> (bit % 8));
            string canonical = new IPAddress(network) + "/" + length.ToString(CultureInfo.InvariantCulture);
            if (!new IPAddress(network).Equals(address))
                throw new ArgumentException("Confirm the network address explicitly: " + canonical);
            AdapterId = adapterId;
            Prefix = canonical;
            Length = length;
        }

        public bool Matches(Guid outgoingAdapterId, IPAddress remote)
        {
            if (outgoingAdapterId != AdapterId || remote == null) return false;
            byte[] bytes = remote.GetAddressBytes();
            if (bytes.Length != addressBytes.Length) return false;
            int complete = Length / 8;
            for (int i = 0; i < complete; i++) if (bytes[i] != addressBytes[i]) return false;
            int tail = Length % 8;
            return tail == 0 || ((bytes[complete] ^ addressBytes[complete]) & (255 << (8 - tail))) == 0;
        }
    }
}
