using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace AppNetworkControl
{
    public sealed class RouteChanges : IDisposable
    {
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Changed(IntPtr context,IntPtr row,int type);
        [DllImport("iphlpapi.dll")] private static extern uint NotifyRouteChange2(ushort family,Changed callback,IntPtr context,byte initial,out IntPtr handle);
        [DllImport("iphlpapi.dll")] private static extern uint CancelMibChangeNotify2(IntPtr handle);
        private IntPtr handle;
        private readonly Changed callback;
        public RouteChanges(Action invalidate)
        {
            callback=delegate{invalidate();};uint code=NotifyRouteChange2(0,callback,IntPtr.Zero,0,out handle);
            if(code!=0)throw new Win32Exception((int)code);
        }
        public void Dispose(){if(handle!=IntPtr.Zero){CancelMibChangeNotify2(handle);handle=IntPtr.Zero;}GC.KeepAlive(callback);}
    }
}
