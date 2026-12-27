using System;
using System.Net;
using System.Net.Sockets;

namespace AppNetworkControl
{
    public enum TransferDirection { Upload, Download }
    public enum DecodeResult { Payload, Ignored, UnsupportedLayout }

    public sealed class NetworkObservation
    {
        public uint ProcessId, Bytes;
        public IPAddress Source, Destination;
        public int SourcePort, DestinationPort;
        public TransferDirection Direction;
        public ProtocolType Protocol;
    }

    public static class KernelNetworkEvent
    {
        public static readonly Guid Provider = new Guid("7dd42a49-5329-4832-8dfd-43d979153a88");

        // The first six fields are checked against this machine's installed provider manifest.
        public static DecodeResult Decode(Guid provider, int id, int version, byte[] data,
            out NetworkObservation observation)
        {
            observation = null;
            if (provider != Provider) return DecodeResult.Ignored;
            bool ipv6, upload, tcp;
            switch (id)
            {
                case 10: ipv6 = false; upload = true;  tcp = true; break;
                case 11: ipv6 = false; upload = false; tcp = true; break;
                case 26: ipv6 = true;  upload = true;  tcp = true; break;
                case 27: ipv6 = true;  upload = false; tcp = true; break;
                case 42: ipv6 = false; upload = true;  tcp = false; break;
                case 43: ipv6 = false; upload = false; tcp = false; break;
                case 58: ipv6 = true;  upload = true;  tcp = false; break;
                case 59: ipv6 = true;  upload = false; tcp = false; break;
                default: return DecodeResult.Ignored;
            }
            int addressBytes = ipv6 ? 16 : 4;
            int ports = 8 + 2 * addressBytes;
            if (version != 0 || data == null || data.Length < ports + 4)
                return DecodeResult.UnsupportedLayout;
            byte[] destination = new byte[addressBytes];
            byte[] source = new byte[addressBytes];
            Buffer.BlockCopy(data, 8, destination, 0, addressBytes);
            Buffer.BlockCopy(data, 8 + addressBytes, source, 0, addressBytes);
            observation = new NetworkObservation {
                ProcessId = BitConverter.ToUInt32(data, 0),
                Bytes = BitConverter.ToUInt32(data, 4),
                Source = new IPAddress(source), Destination = new IPAddress(destination),
                DestinationPort = (data[ports] << 8) | data[ports + 1],
                SourcePort = (data[ports + 2] << 8) | data[ports + 3],
                Direction = upload ? TransferDirection.Upload : TransferDirection.Download,
                Protocol = tcp ? ProtocolType.Tcp : ProtocolType.Udp
            };
            return DecodeResult.Payload;
        }
    }
}
