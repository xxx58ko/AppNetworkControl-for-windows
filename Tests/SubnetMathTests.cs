using System;
using System.Collections.Generic;
using System.Net;

public static class SubnetMathTests
{
    private static void Assert(bool value, string message) { if (!value) throw new Exception(message); }

    // Separate byte-wise membership check, independent of the range algorithm.
    private static bool Contains(string cidr, byte[] candidate)
    {
        string[] parts = cidr.Split('/');
        byte[] network = IPAddress.Parse(parts[0]).GetAddressBytes();
        if (network.Length != candidate.Length) return false;
        int prefix = int.Parse(parts[1]);
        for (int i = 0; i < network.Length; i++)
        {
            int n = Math.Max(0, Math.Min(8, prefix - (i * 8)));
            int mask = n == 0 ? 0 : (0xff << (8 - n)) & 0xff;
            if ((network[i] & mask) != (candidate[i] & mask)) return false;
        }
        return true;
    }

    private static bool Any(IEnumerable<string> cidrs, byte[] candidate)
    {
        foreach (string cidr in cidrs) if (Contains(cidr, candidate)) return true;
        return false;
    }

    private static void CheckAddress(List<string> locals, List<string> blocked, byte[] address)
    {
        bool local = Any(locals, address), denied = Any(blocked, address);
        Assert(local != denied, "Incorrect complement for " + new IPAddress(address));
    }

    public static int Main()
    {
        Assert(SubnetMath.Complement(new string[0], 32)[0] == "0.0.0.0/0", "Empty IPv4 input");
        Assert(SubnetMath.Complement(new string[0], 128)[0] == "::/0", "Empty IPv6 input");
        Assert(SubnetMath.Complement(new[] { "0.0.0.0/0" }, 32).Count == 0, "Full IPv4 input");
        Assert(SubnetMath.Complement(new[] { "::/0" }, 128).Count == 0, "Full IPv6 input");

        List<string> locals = new List<string> {
            "10.0.0.0/8", "10.1.2.3/32", "192.168.1.123/24", "192.168.2.0/24",
            "2001:db8:abcd::/48", "fd12:3456:789a::/64", "fd12:3456:789a::1/128"
        };
        List<string> ipv4 = SubnetMath.Complement(locals, 32);
        List<string> ipv6 = SubnetMath.Complement(locals, 128);
        foreach (string address in new[] { "0.0.0.0", "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0", "192.168.0.255", "192.168.1.0", "192.168.2.255", "192.168.3.0", "255.255.255.255", "::", "2001:db8:abcd::", "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", "fd12:3456:789a::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" })
        {
            byte[] bytes = IPAddress.Parse(address).GetAddressBytes();
            CheckAddress(locals, bytes.Length == 4 ? ipv4 : ipv6, bytes);
        }
        Random rng = new Random(20261206);
        for (int i = 0; i < 12000; i++)
        {
            byte[] bytes = new byte[i % 2 == 0 ? 4 : 16];
            rng.NextBytes(bytes);
            CheckAddress(locals, bytes.Length == 4 ? ipv4 : ipv6, bytes);
        }
        bool rejected = false;
        try { SubnetMath.Complement(new[] { "192.0.2.1/33" }, 32); }
        catch (ArgumentException) { rejected = true; }
        Assert(rejected, "Invalid prefix was accepted");
        rejected = false;
        try { SubnetMath.Complement(new[] { "fe80::1%3/64" }, 128); }
        catch (ArgumentException) { rejected = true; }
        Assert(rejected, "Scoped IPv6 was silently generalized");
        Console.WriteLine("PASS: IPv4/IPv6 empty, universal, overlaps, boundary and 12,000 sampled addresses");
        Console.WriteLine("IPv4 complement prefixes: " + ipv4.Count + "; IPv6 complement prefixes: " + ipv6.Count);
        Console.WriteLine("No firewall rule was created; interface/VPN detection and firewall acceptance remain unverified.");
        return 0;
    }
}
