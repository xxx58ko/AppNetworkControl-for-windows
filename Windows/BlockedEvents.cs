using System;
using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;

namespace AppNetworkControl
{
    // Subscribes to existing OS sources. No auditing or filtering option is changed.
    public sealed class BlockedEvents : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Subscription { public IntPtr Template; public uint Flags; public Guid Key; }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void Notify(IntPtr context, IntPtr record);
        [DllImport("fwpuclnt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        private static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineGetOption0(IntPtr engine,uint option,out IntPtr value);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmNetEventSubscribe2(IntPtr engine,ref Subscription sub,Notify fn,IntPtr context,out IntPtr handle);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmNetEventUnsubscribe0(IntPtr engine,IntPtr handle);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr memory);
        [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
        [return:MarshalAs(UnmanagedType.U1)] private static extern bool AuditQuerySystemPolicy(ref Guid category,uint count,out IntPtr policy);
        [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr policy);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern uint QueryDosDevice(string drive,StringBuilder path,int length);
        private IntPtr engine, subscription;
        private Notify callback;
        private EventLogWatcher watcher;
        private readonly Action<string,string,long> blocked;
        public string Status { get; private set; }
        public BlockedEvents(Action<string,string,long> sink) { blocked=sink; }

        internal static string FilePath(string path)
        {
            if(String.IsNullOrEmpty(path))return null;
            if(path.StartsWith(@"\??\",StringComparison.Ordinal))path=path.Substring(4);
            if(path.StartsWith(@"\Device\",StringComparison.OrdinalIgnoreCase))
            {
                foreach(string drive in Environment.GetLogicalDrives())
                {
                    var buffer=new StringBuilder(32768);
                    if(QueryDosDevice(drive.Substring(0,2),buffer,buffer.Capacity)==0)continue;
                    string prefix=buffer.ToString().Split('\0')[0]+"\\";
                    if(path.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))
                    {path=drive+path.Substring(prefix.Length);break;}
                }
            }
            return Inventory.IsLocalExe(path)?Path.GetFullPath(path):null;
        }
        // FWPM_NET_EVENT3 / FWPM_NET_EVENT_HEADER3 on x64. Unused optional fields are zero per SDK.
        internal static bool ReadDrop(IntPtr record,out string path,out string sid)
        {
            path=null;sid=null;
            if(IntPtr.Size!=8 || record==IntPtr.Zero || Marshal.ReadInt32(record,136)!=3)return false;
            IntPtr detail=Marshal.ReadIntPtr(record,144);
            if(detail==IntPtr.Zero || Marshal.ReadInt32(detail,24)!=0x3901)return false;
            int size=Marshal.ReadInt32(record,64);
            IntPtr app=Marshal.ReadIntPtr(record,72), package=Marshal.ReadIntPtr(record,96);
            if(package!=IntPtr.Zero)
            {
                string value=new SecurityIdentifier(package).Value;
                if(value.StartsWith("S-1-15-2-",StringComparison.Ordinal) && value.Split('-').Length==11)sid=value;
            }
            if(app!=IntPtr.Zero && size>0 && size<=65536 && (size&1)==0)
                path=FilePath(Marshal.PtrToStringUni(app,size/2).TrimEnd('\0'));
            return path!=null || sid!=null;
        }
        private void OnEvent(IntPtr context,IntPtr record)
        {
            try {string path,sid;if(ReadDrop(record,out path,out sid))blocked(path,sid,Marshal.ReadInt64(record));}
            catch(Exception e){Status="WFP 事件解析不完整 · "+e.Message;}
        }
        private static void Check(uint status)
        {if(status!=0)throw new Win32Exception(unchecked((int)status),"WFP 0x"+status.ToString("X8"));}
        public void Start()
        {
            try
            {
                Check(FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine));
                IntPtr value;Check(FwpmEngineGetOption0(engine,0,out value));
                try {if(Marshal.ReadInt32(value)!=3 || Marshal.ReadInt32(value,8)==0)throw new InvalidOperationException("系统未开启 WFP 网络事件");}
                finally{FwpmFreeMemory0(ref value);}
                var settings=new Subscription();callback=OnEvent;
                Check(FwpmNetEventSubscribe2(engine,ref settings,callback,IntPtr.Zero,out subscription));
                Status="已订阅 WFP 出站阻止事件，等待系统投递";return;
            }
            catch(Exception e){Status=e.Message;Dispose();}
            try
            {
                Guid category=new Guid("0CCE9226-69AE-11D9-BED3-505054503030");
                IntPtr audit;
                if(!AuditQuerySystemPolicy(ref category,1,out audit))throw new Win32Exception(Marshal.GetLastWin32Error());
                if(audit==IntPtr.Zero)throw new InvalidOperationException("审计策略没有返回数据");
                try{if((Guid)Marshal.PtrToStructure(audit,typeof(Guid))!=category || (Marshal.ReadInt32(audit,16)&2)==0)
                    throw new InvalidOperationException("筛选平台连接的失败审计未开启");}
                finally{AuditFree(audit);}
                watcher=new EventLogWatcher(new EventLogQuery("Security",PathType.LogName,"*[System[(EventID=5157)]]"));
                watcher.EventRecordWritten+=OnSecurityEvent;watcher.Enabled=true;
                Status="已订阅安全日志 5157 出站阻止事件";
            }catch(Exception e){Dispose();Status="首次连接提醒不可用 · "+Status+" · "+e.Message;}
        }
        private void OnSecurityEvent(object sender,EventRecordWrittenEventArgs args)
        {
            if(args.EventException!=null){Status="安全日志订阅出错 · "+args.EventException.Message;return;}
            using(EventRecord row=args.EventRecord)
            {
                try
                {
                    if(row==null)return;
                    XElement xml=Product.ReadXml(row.ToXml());XNamespace ns=xml.Name.Namespace;
                    var fields=xml.Descendants(ns+"Data").ToDictionary(x=>(string)x.Attribute("Name"),x=>x.Value);
                    string direction,path;
                    if(fields.TryGetValue("Direction",out direction) && direction=="%%14593" && fields.TryGetValue("Application",out path))
                    {path=FilePath(path);if(path!=null && row.TimeCreated.HasValue)blocked(path,null,row.TimeCreated.Value.ToUniversalTime().ToFileTimeUtc());}
                }catch(Exception e){Status="安全日志事件解析不完整 · "+e.Message;}
            }
        }
        public void Dispose()
        {
            if(watcher!=null){watcher.Dispose();watcher=null;}
            if(subscription!=IntPtr.Zero){FwpmNetEventUnsubscribe0(engine,subscription);subscription=IntPtr.Zero;}
            if(engine!=IntPtr.Zero){FwpmEngineClose0(engine);engine=IntPtr.Zero;}
            GC.KeepAlive(callback);
        }
    }
}
