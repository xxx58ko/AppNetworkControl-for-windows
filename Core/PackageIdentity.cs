using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace AppNetworkControl
{
    public static class PackageIdentity
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PackageId
        {
            public uint Reserved;
            public uint Architecture;
            public ulong Version;
            public string Name;
            public string Publisher;
            public string ResourceId;
            public string PublisherId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int PackageFamilyNameFromId(ref PackageId package, ref uint length, StringBuilder name);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int DeriveAppContainerSidFromAppContainerName(string family, out IntPtr sid);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern IntPtr FreeSid(IntPtr sid);

        public static string Family(string name, string publisher, string version, string architecture, string resource)
        {
            Version v = new Version(version);
            PackageId package = new PackageId();
            package.Name = name;
            package.Publisher = publisher;
            package.ResourceId = resource ?? "";
            switch ((architecture ?? "neutral").ToLowerInvariant())
            {
                case "neutral": package.Architecture = 11; break;
                case "x86": package.Architecture = 0; break;
                case "x64": package.Architecture = 9; break;
                case "arm": package.Architecture = 5; break;
                case "arm64": package.Architecture = 12; break;
                default: throw new ArgumentException("Unsupported manifest architecture.");
            }
            package.Version = ((ulong)checked((ushort)v.Major) << 48) |
                ((ulong)checked((ushort)v.Minor) << 32) |
                ((ulong)checked((ushort)v.Build) << 16) | checked((ushort)v.Revision);
            uint length = 0;
            int rc = PackageFamilyNameFromId(ref package, ref length, null);
            if (rc != 122) throw new Win32Exception(rc);
            StringBuilder family = new StringBuilder(checked((int)length));
            rc = PackageFamilyNameFromId(ref package, ref length, family);
            if (rc != 0) throw new Win32Exception(rc);
            return family.ToString();
        }

        public static string Sid(string family)
        {
            IntPtr sid;
            int hr = DeriveAppContainerSidFromAppContainerName(family, out sid);
            Marshal.ThrowExceptionForHR(hr);
            try { return new SecurityIdentifier(sid).Value; }
            finally { FreeSid(sid); }
        }
    }
}
