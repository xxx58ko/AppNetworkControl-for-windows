using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

// Arithmetic prototype only. It does not query interfaces or install firewall rules.
public static class SubnetMath
{
    private sealed class Range
    {
        public BigInteger Start;
        public BigInteger End;
        public Range(BigInteger start, BigInteger end) { Start = start; End = end; }
    }

    private static BigInteger Number(byte[] networkOrder)
    {
        byte[] little = new byte[networkOrder.Length + 1];
        for (int i = 0; i < networkOrder.Length; i++) little[i] = networkOrder[networkOrder.Length - i - 1];
        return new BigInteger(little);
    }

    private static IPAddress Address(BigInteger value, int bits)
    {
        byte[] little = value.ToByteArray();
        byte[] network = new byte[bits / 8];
        for (int i = 0; i < network.Length; i++)
            if (i < little.Length) network[network.Length - 1 - i] = little[i];
        return new IPAddress(network);
    }

    private static Range Parse(string cidr, int familyBits)
    {
        string[] parts = cidr.Split('/');
        if (parts.Length != 2) throw new ArgumentException("CIDR must include a prefix.");
        IPAddress address;
        int prefix;
        if (!IPAddress.TryParse(parts[0], out address) || !int.TryParse(parts[1], out prefix))
            throw new ArgumentException("Invalid CIDR.");
        int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 :
            address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 0;
        if (bits == 0 || prefix < 0 || prefix > bits) throw new ArgumentException("Invalid prefix length.");
        if (bits == 128 && address.ScopeId != 0) throw new ArgumentException("Scoped IPv6 requires interface-aware handling.");
        if (bits != familyBits) return null;
        int hostBits = bits - prefix;
        BigInteger start = (Number(address.GetAddressBytes()) >> hostBits) << hostBits;
        return new Range(start, start + (BigInteger.One << hostBits) - BigInteger.One);
    }

    private static List<Range> Merge(List<Range> ranges)
    {
        ranges.Sort(delegate(Range x, Range y) { return x.Start.CompareTo(y.Start); });
        List<Range> result = new List<Range>();
        foreach (Range current in ranges)
        {
            if (result.Count == 0 || current.Start > result[result.Count - 1].End + BigInteger.One)
                result.Add(new Range(current.Start, current.End));
            else if (current.End > result[result.Count - 1].End)
                result[result.Count - 1].End = current.End;
        }
        return result;
    }

    private static void ToCidrs(Range range, int bits, List<string> output)
    {
        BigInteger start = range.Start;
        while (start <= range.End)
        {
            int alignment = 0;
            if (start.IsZero) alignment = bits;
            else while (alignment < bits && ((start >> alignment) & BigInteger.One).IsZero) alignment++;
            BigInteger remaining = range.End - start + BigInteger.One;
            int fit = 0;
            while (fit < bits && (BigInteger.One << (fit + 1)) <= remaining) fit++;
            int power = Math.Min(alignment, fit);
            output.Add(Address(start, bits).ToString() + "/" + (bits - power));
            start += BigInteger.One << power;
        }
    }

    public static List<string> Complement(IEnumerable<string> localCidrs, int bits)
    {
        if (bits != 32 && bits != 128) throw new ArgumentException("Address family must be IPv4 or IPv6.");
        List<Range> ranges = new List<Range>();
        foreach (string cidr in localCidrs)
        {
            Range parsed = Parse(cidr, bits);
            if (parsed != null) ranges.Add(parsed);
        }
        List<string> result = new List<string>();
        BigInteger cursor = BigInteger.Zero;
        BigInteger maximum = (BigInteger.One << bits) - BigInteger.One;
        foreach (Range range in Merge(ranges))
        {
            if (range.Start > cursor) ToCidrs(new Range(cursor, range.Start - BigInteger.One), bits, result);
            if (range.End >= cursor) cursor = range.End + BigInteger.One;
        }
        if (cursor <= maximum) ToCidrs(new Range(cursor, maximum), bits, result);
        return result;
    }
}
