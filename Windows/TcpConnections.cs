using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace AppNetworkControl
{
    public static class TcpConnections
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct TcpRow {public uint State,Local,LocalPort,Remote,RemotePort;}
        [StructLayout(LayoutKind.Sequential)]
        private struct Owner {public TcpRow Row;public uint Pid;}
        [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(IntPtr buffer,ref int size,bool sorted,int family,int table,uint reserved);
        [DllImport("iphlpapi.dll")] private static extern uint SetTcpEntry(ref TcpRow row);
        private static Owner[] Rows()
        {
            int size=0;uint rc=GetExtendedTcpTable(IntPtr.Zero,ref size,false,2,4,0);
            for(int attempt=0;rc==122 && attempt<4 && size>=4 && size<64000000;attempt++)
            {
                IntPtr data=Marshal.AllocHGlobal(size);
                try
                {
                    int capacity=size;rc=GetExtendedTcpTable(data,ref size,false,2,4,0);
                    if(rc!=0)continue;
                    int count=Marshal.ReadInt32(data),width=Marshal.SizeOf(typeof(Owner));
                    if(count<0 || count>(capacity-4)/width)throw new InvalidOperationException("TCP 表长度异常");
                    var rows=new Owner[count];
                    for(int i=0;i<count;i++)rows[i]=(Owner)Marshal.PtrToStructure(IntPtr.Add(data,4+i*width),typeof(Owner));
                    return rows;
                }finally{Marshal.FreeHGlobal(data);}
            }
            throw new InvalidOperationException("无法读取 IPv4 TCP 表，系统状态码 "+rc);
        }
        private static bool Same(Owner a,Owner b)
        {return a.Pid==b.Pid && a.Row.Local==b.Row.Local && a.Row.Remote==b.Row.Remote && a.Row.LocalPort==b.Row.LocalPort && a.Row.RemotePort==b.Row.RemotePort;}
        // Only remove established outbound tuples witnessed by the service. The TCP table alone
        // does not distinguish inbound accept from outbound connect. Unproven tuples stay intact.
        public static string CloseConfirmed(ApplicationEntry app,OutboundTuple[] observed)
        {
            if(app.ServiceName!=null || app.PackageSid!=null || observed==null || observed.Length==0)
                return "未取得可安全断开的独占 IPv4 TCP 出站连接。其他已有连接的状态无法确认。";
            int requested=0,removed=0,failed=0;
            var paths=new HashSet<string>(app.Executables.Where(p=>!Inventory.SharedHost(p)),StringComparer.OrdinalIgnoreCase);
            try
            {
                using(var identities=new ProcessIdentity())
                foreach(Owner row in Rows().Where(r=>r.Row.State==5))
                {
                    var witness=observed.FirstOrDefault(t=>t.Pid==row.Pid && t.Local==row.Row.Local && t.Remote==row.Row.Remote &&
                        t.LocalPort==row.Row.LocalPort && t.RemotePort==row.Row.RemotePort && DateTime.UtcNow.ToFileTimeUtc()-t.Time<TimeSpan.FromMinutes(2).Ticks);
                    if(witness==null)continue;
                    string path,family;
                    if(!identities.Resolve(row.Pid,witness.Time,out path,out family) || family!=null || !paths.Contains(path) ||
                       !Rows().Any(r=>Same(r,row)&&r.Row.State==5))continue;
                    requested++;TcpRow entry=row.Row;entry.State=12;
                    if(SetTcpEntry(ref entry)==0 && !Rows().Any(r=>Same(r,row)&&r.Row.State==5))removed++;else failed++;
                }
                return String.Format("已核对 {0} 条 IPv4 TCP 出站连接，已断开 {1} 条，未确认断开 {2} 条。其他协议及未捕获的已有连接状态未知。",requested,removed,failed);
            }catch(Exception e){return "已有连接处理不完整 · "+e.Message;}
        }
    }
    public sealed class OutboundTuple {public uint Pid,Local,Remote,LocalPort,RemotePort;public long Time;}
}
