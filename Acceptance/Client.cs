using System;
using System.IO;
using System.Net;
using System.Net.Sockets;

// A dedicated, short-lived client, so an acceptance rule never targets a browser or PowerShell.
internal static class Client
{
    public static int Main(string[] args)
    {
        try
        {
            if(args.Length!=3 || (args[0]!="connect" && args[0]!="transfer"))return 64;
            var ip=IPAddress.Parse(args[1]);int port=Int32.Parse(args[2]);
            if(port<1 || port>65535 || (args[0]=="transfer" && !IPAddress.IsLoopback(ip)))return 64;
            using(var client=new TcpClient(ip.AddressFamily))
            {
                var result=client.BeginConnect(ip,port,null,null);
                using(var ready=result.AsyncWaitHandle){if(!ready.WaitOne(4500)){Console.WriteLine("TIMEOUT");return 2;}client.EndConnect(result);}
                if(args[0]=="transfer")
                {
                    var stream=client.GetStream();stream.ReadTimeout=6000;stream.WriteTimeout=6000;stream.Write(new byte[32768],0,32768);
                    byte[] reply=new byte[2048];int pos=0;while(pos<reply.Length){int n=stream.Read(reply,pos,reply.Length-pos);if(n==0)throw new EndOfStreamException();pos+=n;}
                    // Keep the dedicated PID queryable across the real-time ETW buffer flush.
                    System.Threading.Thread.Sleep(2400);
                }
                Console.WriteLine("CONNECTED");return 0;
            }
        }catch(SocketException e){Console.WriteLine("SOCKET "+e.NativeErrorCode);return 3;}
        catch(Exception e){Console.WriteLine(e.GetType().Name+" "+e.Message);return 4;}
    }
}
