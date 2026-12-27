using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using AppNetworkControl;

// Exercises the actual product's real-time ETW reader. Only a loopback client PID
// contributes to the counters. No ETL, remote endpoints or other process IDs are saved.
internal static class VerifyCollector
{
    private const int Sent=32768,Received=2048;
    private static void ReadExactly(Stream stream,int count)
    {
        byte[] data=new byte[count];int offset=0;
        while(offset<data.Length){int n=stream.Read(data,offset,data.Length-offset);if(n==0)throw new EndOfStreamException();offset+=n;}
    }
    private static int LoopbackClient(int port)
    {
        if(Console.ReadLine()!="start")return 2;
        using(var client=new TcpClient(AddressFamily.InterNetwork))
        {
            client.Connect(IPAddress.Loopback,port);
            using(var stream=client.GetStream()){stream.ReadTimeout=6000;stream.WriteTimeout=6000;stream.Write(new byte[Sent],0,Sent);ReadExactly(stream,Received);}
        }
        return 0;
    }
    private static int Test()
    {
        int pid=0;long up=0,down=0;
        using(var collector=new NetworkTrace(delegate(NetworkObservation e,long when){
            if(e.ProcessId!=(uint)Volatile.Read(ref pid) || !IPAddress.IsLoopback(e.Source) || !IPAddress.IsLoopback(e.Destination))return;
            if(e.Direction==TransferDirection.Upload)Interlocked.Add(ref up,e.Bytes);else Interlocked.Add(ref down,e.Bytes);
        },true))
        {
            collector.Start();
            var listener=new TcpListener(IPAddress.Loopback,0);
            try
            {
                listener.Start();
                int port=((IPEndPoint)listener.LocalEndpoint).Port;
                var start=new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,"--client "+port)
                    {UseShellExecute=false,RedirectStandardInput=true,CreateNoWindow=true};
                using(var child=Process.Start(start))
                {
                    Volatile.Write(ref pid,child.Id);child.StandardInput.WriteLine("start");child.StandardInput.Close();
                    var accepted=listener.AcceptTcpClientAsync();
                    if(!accepted.Wait(6500))throw new TimeoutException("Loopback accept");
                    using(var incoming=accepted.Result)using(var stream=incoming.GetStream())
                    {stream.ReadTimeout=6000;stream.WriteTimeout=6000;ReadExactly(stream,Sent);stream.Write(new byte[Received],0,Received);}
                    if(!child.WaitForExit(6500) || child.ExitCode!=0)throw new IOException("Loopback client did not complete");
                }
                var wait=Stopwatch.StartNew();
                while(wait.ElapsedMilliseconds<6000 && (Interlocked.Read(ref up)<Sent || Interlocked.Read(ref down)<Received))Thread.Sleep(100);
                Console.WriteLine(Product.Json().Serialize(new{observedUpload=up,observedDownload=down,expectedUpload=Sent,expectedDownload=Received,
                    eventSource=collector.Health(),match=(up==Sent && down==Received),traffic="IPv4 TCP loopback, one dedicated client"}));
                return up==Sent && down==Received ? 0 : 1;
            }finally{listener.Stop();}
        }
    }
    public static int Main(string[] args)
    {
        try
        {
            int port;
            if(args.Length==2 && args[0]=="--client" && Int32.TryParse(args[1],out port) && port>0 && port<=65535)return LoopbackClient(port);
            if(args.Length==1 && args[0]=="--local-etw")return Test();
            return 64;
        }catch(Win32Exception e){Console.Error.WriteLine("Windows status "+e.NativeErrorCode+" · "+e.Message);return e.NativeErrorCode==5?5:1;}
        catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}
