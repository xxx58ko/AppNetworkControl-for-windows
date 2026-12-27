using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace AppNetworkControl
{
    internal static class ServiceIdentity
    {
        [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus
        {public uint Type,State,Accepted,Exit,Specific,Checkpoint,Wait,Pid,Flags;}
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr OpenServiceW(IntPtr manager,string name,uint access);
        [DllImport("advapi32.dll")] static extern bool QueryServiceStatusEx(IntPtr service,int level,out ServiceStatus status,uint size,out uint needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
        [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
        public static bool IsMonitor(NamedPipeClientStream client)
        {
            uint pid;if(!GetNamedPipeServerProcessId(client.SafePipeHandle,out pid)||pid==0)return false;
            IntPtr manager=OpenSCManagerW(null,null,1);if(manager==IntPtr.Zero)return false;
            try
            {
                IntPtr service=OpenServiceW(manager,Product.Service,4);if(service==IntPtr.Zero)return false;
                try {ServiceStatus status;uint needed;return QueryServiceStatusEx(service,0,out status,(uint)Marshal.SizeOf(typeof(ServiceStatus)),out needed)
                    && status.State==4 && status.Pid==pid;}
                finally{CloseServiceHandle(service);}
            }finally{CloseServiceHandle(manager);}
        }
    }
}
