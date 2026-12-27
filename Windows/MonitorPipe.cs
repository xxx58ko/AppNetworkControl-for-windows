using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace AppNetworkControl
{
    public sealed class MonitorSnapshot
    {
        public string Started, Trace, Alerts, Discovery, Policy, Closure;
        public Guid[] Attempts=new Guid[0];
        public Dictionary<string,AppTraffic> Traffic=new Dictionary<string,AppTraffic>();
        public Dictionary<string,Dictionary<string,AppTraffic>> ComponentTraffic;
    }
    // The only requests are a bounded history snapshot and receipt of one pending reminder.
    public sealed class MonitorPipe : IDisposable
    {
        private const string Name="AppNetworkControl.8F29DB9D.Monitor";
        private const int Limit=8*1024*1024;
        private const int RequestAlert=0x4000;
        private readonly Func<int,MonitorSnapshot> make;
        private readonly Action<Guid> delivered;
        private readonly string pipeName;
        private readonly object gate=new object();
        private NamedPipeServerStream active;
        private volatile bool stopped;
        private Thread thread;
        public MonitorPipe(Func<int,MonitorSnapshot> read,Action<Guid> acknowledge):this(Name,read,acknowledge){}
        internal MonitorPipe(string channel,Func<int,MonitorSnapshot> read,Action<Guid> acknowledge){pipeName=channel;make=read;delivered=acknowledge;}
        public void Start()
        { thread=new Thread(Serve){IsBackground=true,Name="Local traffic snapshots"};thread.Start();}
        private static PipeSecurity Grants()
        {
            var acl=new PipeSecurity();
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
            foreach(var type in new[]{WellKnownSidType.BuiltinAdministratorsSid,WellKnownSidType.LocalSystemSid})
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(type,null),PipeAccessRights.FullControl,AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid,null),PipeAccessRights.ReadWrite,AccessControlType.Allow));
            // Also permit the producer's own account to read a snapshot in an isolated session.
            using(var identity=WindowsIdentity.GetCurrent())
                if(!identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
                    acl.AddAccessRule(new PipeAccessRule(identity.User,PipeAccessRights.ReadWrite,AccessControlType.Allow));
            return acl;
        }
        private void Serve()
        {
            while(!stopped)
            {
                try
                {
                    using(var stream=new NamedPipeServerStream(pipeName,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,65536,Grants()))
                    {
                        lock(gate){if(stopped)return;active=stream;}
                        stream.WaitForConnection();
                        int request=BitConverter.ToInt32(Receive(stream,4),0);
                        int minutes=request & ~RequestAlert;
                        if(minutes<1 || minutes>TrafficWindow.MaximumMinutes)continue;
                        var snapshot=make(minutes);
                        bool offer=(request & RequestAlert)!=0 && snapshot.Attempts!=null && snapshot.Attempts.Length>0;
                        snapshot.Attempts=offer ? new[]{snapshot.Attempts[0]} : new Guid[0];
                        byte[] bytes=Encoding.UTF8.GetBytes(Product.Json().Serialize(snapshot));
                        if(bytes.Length>Limit)continue;
                        Send(stream,BitConverter.GetBytes(bytes.Length));Send(stream,bytes);
                        // A reader may acknowledge only the ID this service just offered.
                        if(offer && Receive(stream,1)[0]==1)delivered(snapshot.Attempts[0]);
                    }
                }catch(Exception){if(!stopped)Thread.Sleep(150);}
                finally{lock(gate){active=null;}}
            }
        }
        private static byte[] Receive(Stream stream,int count)
        {
            byte[] data=new byte[count];int read=0;
            var clock=Stopwatch.StartNew();
            while(read<count)
            {
                IAsyncResult op=stream.BeginRead(data,read,count-read,null,null);
                using(WaitHandle handle=op.AsyncWaitHandle)
                {
                    if(!handle.WaitOne(Math.Max(0,5000-(int)clock.ElapsedMilliseconds)))throw new TimeoutException("读取后台超时");
                    int n=stream.EndRead(op);if(n==0)throw new EndOfStreamException();read+=n;
                }
            }
            return data;
        }
        private static void Send(Stream stream,byte[] data)
        {
            IAsyncResult op=stream.BeginWrite(data,0,data.Length,null,null);
            using(WaitHandle h=op.AsyncWaitHandle){if(!h.WaitOne(5000))throw new TimeoutException("写入后台超时");stream.EndWrite(op);}
        }
        public static MonitorSnapshot Read(int minutes)
        {return Read(Name,minutes);}
        public static MonitorSnapshot ReadForTray(int minutes,Func<Guid,bool> saveToInbox)
        {return Read(Name,minutes,saveToInbox);}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        private static extern SafePipeHandle CreateFileW(string name,uint access,uint sharing,IntPtr security,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        private static extern bool WaitNamedPipeW(string name,uint timeout);
        private static NamedPipeClientStream Connect(string channel)
        {
            string path=@"\\.\pipe\"+channel;
            var clock=Stopwatch.StartNew();
            do
            {
                // Generic write includes FILE_CREATE_PIPE_INSTANCE. Request data access only.
                // SECURITY_IDENTIFICATION avoids lending an impersonation token to a server.
                var handle=CreateFileW(path,0x100003,0,IntPtr.Zero,3,0x40110000,IntPtr.Zero);
                if(!handle.IsInvalid)
                {
                    try{return new NamedPipeClientStream(PipeDirection.InOut,true,true,handle);}
                    catch{handle.Dispose();throw;}
                }
                int error=Marshal.GetLastWin32Error();handle.Dispose();
                if(error==231)WaitNamedPipeW(path,100);
                else if(error==2)Thread.Sleep(25);
                else throw new Win32Exception(error);
            }while(clock.ElapsedMilliseconds<750);
            throw new TimeoutException("后台服务未连接");
        }
        internal static MonitorSnapshot Read(string channel,int minutes,Func<Guid,bool> saveToInbox=null)
        {
            if(minutes<1 || minutes>TrafficWindow.MaximumMinutes)throw new ArgumentOutOfRangeException("minutes");
            using(var stream=Connect(channel))
            {
                if(channel==Name && !ServiceIdentity.IsMonitor(stream))throw new InvalidDataException("未能核实后台服务进程");
                Send(stream,BitConverter.GetBytes(minutes | (saveToInbox==null?0:RequestAlert)));
                int count=BitConverter.ToInt32(Receive(stream,4),0);
                if(count<2 || count>Limit)throw new InvalidDataException("后台响应长度无效");
                var result=Product.Json().Deserialize<MonitorSnapshot>(Encoding.UTF8.GetString(Receive(stream,count)));
                if(saveToInbox!=null && result.Attempts!=null && result.Attempts.Length==1)
                    Send(stream,new[]{saveToInbox(result.Attempts[0])?(byte)1:(byte)0});
                return result;
            }
        }
        public void Dispose(){stopped=true;lock(gate){if(active!=null)active.Dispose();}if(thread!=null)thread.Join(1500);}
    }
}
