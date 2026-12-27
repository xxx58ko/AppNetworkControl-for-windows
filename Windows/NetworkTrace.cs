using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;

namespace AppNetworkControl
{
    // x64 Windows, EVENT_RECORD consumer. No ETL file is written by the installed collector.
    public sealed class NetworkTrace : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Wnode { public uint Size, Provider; public ulong Historical; public long Time; public Guid Guid; public uint Clock, Flags; }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        private struct Properties
        {
            public Wnode Header;
            public uint BufferSize, Minimum, Maximum, FileSize, Mode, Flush, Flags, Age;
            public uint Buffers, Free, Lost, Written, LogLost, RealLost;
            public IntPtr ThreadId;
            public uint FileOffset, NameOffset;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=1025)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=1025)] public string File;
        }
        [StructLayout(LayoutKind.Sequential, Size=88)] private struct EventTraceHeaderAndData { }
        [StructLayout(LayoutKind.Sequential, Size=280)] private struct LogfileHeader { }
        [StructLayout(LayoutKind.Sequential)]
        private struct Logfile
        {
            public IntPtr File, Name;
            public long CurrentTime;
            public uint BuffersRead, Mode;
            public EventTraceHeaderAndData Current;
            public LogfileHeader Header;
            public IntPtr BufferCallback;
            public uint BufferSize, Filled, Lost;
            public IntPtr Callback;
            public uint Kernel;
            public IntPtr Context;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Descriptor { public ushort Id; public byte Version, Channel, Level, Opcode; public ushort Task; public ulong Keywords; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Record
        {
            public ushort Size, Type, Flags, Property;
            public uint Thread, Process;
            public long Time;
            public Guid Provider;
            public Descriptor Event;
            public ulong CpuTime;
            public Guid Activity;
            public uint Context;
            public ushort ExtendedCount, Length;
            public IntPtr Extended, Data, User;
        }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Callback(ref Record record);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern uint StartTraceW(out ulong trace,string name,ref Properties properties);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern uint ControlTraceW(ulong trace,string name,ref Properties properties,uint operation);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint EnableTraceEx2(ulong trace, ref Guid provider,uint control,byte level,ulong any,ulong all,uint timeout,IntPtr parameters);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] private static extern ulong OpenTraceW(ref Logfile file);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint ProcessTrace(ref ulong trace,uint count,IntPtr start,IntPtr end);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint CloseTrace(ulong trace);
        private readonly Guid owner;
        private readonly string name;
        private readonly Action<NetworkObservation,long> sink;
        public Action<OutboundTuple> Connected;
        public Action<uint,long> Attempted;
        private Callback callback;
        private ulong session, consumer=UInt64.MaxValue;
        private IntPtr nameBuffer;
        private Thread reader;
        private volatile bool stopping;
        private long invalid;
        public string Error { get; private set; }
        public long InvalidRecords {get{return Interlocked.Read(ref invalid);}}
        public NetworkTrace(Action<NetworkObservation,long> onEvent,bool test)
        {sink=onEvent;owner=test?Guid.NewGuid():new Guid("144E3B26-C573-4FB1-8A84-95F614AA3636");
            name=test?"AppNetworkControl.Acceptance."+owner.ToString("N"):"AppNetworkControl.Live.144E3B26";}
        private Properties NewProperties()
        {
            var p=new Properties();
            p.Header.Size=(uint)Marshal.SizeOf(typeof(Properties));p.Header.Guid=owner;p.Header.Flags=0x20000;p.Header.Clock=1;
            p.NameOffset=(uint)Marshal.OffsetOf(typeof(Properties),"Name").ToInt32();
            return p;
        }
        public static void VerifyLayout()
        {
            if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(Logfile))!=448 || Marshal.SizeOf(typeof(Record))!=112 ||
                Marshal.OffsetOf(typeof(Logfile),"Callback").ToInt32()!=424 || Marshal.OffsetOf(typeof(Record),"Data").ToInt32()!=96)
                throw new PlatformNotSupportedException("不支持当前 ETW 数据结构布局");
        }
        public void Start()
        {
            VerifyLayout();
            Properties properties=NewProperties();
            properties.BufferSize=64;properties.Minimum=4;properties.Maximum=64;properties.Mode=0x100;properties.Flush=1;
            uint rc=StartTraceW(out session,name,ref properties);
            if(rc==183 && name=="AppNetworkControl.Live.144E3B26")
            {
                var existing=NewProperties();
                if(ControlTraceW(0,name,ref existing,0)==0 && existing.Header.Guid==owner)
                {
                    var end=NewProperties();
                    if(ControlTraceW(0,name,ref end,1)==0)rc=StartTraceW(out session,name,ref properties);
                }
            }
            if(rc!=0){session=0;throw new Win32Exception((int)rc);}
            try
            {
                nameBuffer=Marshal.StringToHGlobalUni(name);
                callback=Receive;
                var file=new Logfile {Name=nameBuffer,Mode=0x10000100,Callback=Marshal.GetFunctionPointerForDelegate(callback)};
                consumer=OpenTraceW(ref file);
                if(consumer==UInt64.MaxValue)throw new Win32Exception(Marshal.GetLastWin32Error());
                Guid provider=KernelNetworkEvent.Provider;
                rc=EnableTraceEx2(session,ref provider,1,0xff,0x30,0,5000,IntPtr.Zero);
                if(rc!=0)throw new Win32Exception((int)rc);
                reader=new Thread(delegate(){
                    ulong handle=consumer;
                    uint status=ProcessTrace(ref handle,1,IntPtr.Zero,IntPtr.Zero);
                    if(!stopping)Error="实时采集意外结束，系统状态码 "+status;
                }) {IsBackground=true,Name="Network ETW"};
                reader.Start();
            }catch{Dispose();throw;}
        }
        private void Receive(ref Record record)
        {
            try
            {
                if(record.Provider!=KernelNetworkEvent.Provider)return;
                int id=record.Event.Id;
                if((id==12 || id==28) && record.Event.Version==0 && record.Length>=20 && record.Data!=IntPtr.Zero && Attempted!=null)
                    Attempted(unchecked((uint)Marshal.ReadInt32(record.Data,0)),record.Time);
                if(id==12 && record.Event.Version==0 && record.Length>=20 && record.Data!=IntPtr.Zero && Connected!=null)
                {
                    Connected(new OutboundTuple{Pid=unchecked((uint)Marshal.ReadInt32(record.Data,0)),Time=record.Time,
                        Remote=unchecked((uint)Marshal.ReadInt32(record.Data,8)),Local=unchecked((uint)Marshal.ReadInt32(record.Data,12)),
                        RemotePort=unchecked((ushort)Marshal.ReadInt16(record.Data,16)),LocalPort=unchecked((ushort)Marshal.ReadInt16(record.Data,18))});
                    return;
                }
                if(id!=10&&id!=11&&id!=26&&id!=27&&id!=42&&id!=43&&id!=58&&id!=59)return;
                int length=Math.Min((int)record.Length,44);
                if(record.Data==IntPtr.Zero||length==0){Interlocked.Increment(ref invalid);return;}
                byte[] data=new byte[length]; Marshal.Copy(record.Data,data,0,length);
                NetworkObservation observation;
                DecodeResult result=KernelNetworkEvent.Decode(record.Provider,id,record.Event.Version,data,out observation);
                if(result==DecodeResult.Payload)sink(observation,record.Time);
                else if(result==DecodeResult.UnsupportedLayout)Interlocked.Increment(ref invalid);
            }catch(Exception){Interlocked.Increment(ref invalid);}
        }
        public string Health()
        {
            if(Error!=null)return Error;
            if(session==0)return "采集未运行";
            Properties p=NewProperties();uint rc=ControlTraceW(session,null,ref p,0);
            return rc!=0?"无法读取采集状态 "+rc:"ETW 正在采集，丢失事件 "+p.Lost+"，丢失缓冲区 "+(p.LogLost+p.RealLost)+"，无法解码或处理 "+InvalidRecords;
        }
        public void Dispose()
        {
            stopping=true;
            if(session!=0){Properties p=NewProperties();uint rc=ControlTraceW(session,null,ref p,1);if(rc!=0&&rc!=4201)Error="停止会话失败 "+rc;session=0;}
            if(consumer!=UInt64.MaxValue){CloseTrace(consumer);consumer=UInt64.MaxValue;}
            if(reader!=null && !reader.Join(8000)){Error="采集线程仍在退出";return;}
            if(nameBuffer!=IntPtr.Zero){Marshal.FreeHGlobal(nameBuffer);nameBuffer=IntPtr.Zero;}
            GC.KeepAlive(callback);
        }
    }
}
