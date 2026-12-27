using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AppNetworkControl
{
    public sealed class ProcessIdentity : IDisposable
    {
        private sealed class Item { public SafeWaitHandle Handle;public long Born;public string Path,Family; }
        private readonly Dictionary<uint,Item> items=new Dictionary<uint,Item>();
        [DllImport("kernel32.dll",SetLastError=true)] private static extern SafeWaitHandle OpenProcess(uint access,bool inherit,uint pid);
        [DllImport("kernel32.dll",SetLastError=true)] private static extern bool GetProcessTimes(SafeWaitHandle h,out long created,out long exited,out long kernel,out long user);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern bool QueryFullProcessImageName(SafeWaitHandle h,uint flags,StringBuilder path,ref uint length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern int GetPackageFamilyName(SafeWaitHandle h,ref uint length,StringBuilder value);
        [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(SafeWaitHandle h,uint timeout);
        public bool Resolve(uint pid,long eventTime,out string path,out string family)
        {
            path=null;family=null;
            if(pid==0 || eventTime<=0)return false;
            Item item;
            if(items.TryGetValue(pid,out item) && WaitForSingleObject(item.Handle,0)!=258)
            {
                long born,dead,k,u;
                if(GetProcessTimes(item.Handle,out born,out dead,out k,out u) && eventTime>=born && dead>0 && eventTime<=dead)
                {path=item.Path;family=item.Family;return true;}
                item.Handle.Dispose();items.Remove(pid);item=null;
            }
            if(item==null)
            {
                if(items.Count>=768)Dispose();
                var handle=OpenProcess(0x101000,false,pid);
                if(handle.IsInvalid){handle.Dispose();return false;}
                long born,exit,k,u;uint length=32768;
                var text=new StringBuilder((int)length);
                if(!GetProcessTimes(handle,out born,out exit,out k,out u) || !QueryFullProcessImageName(handle,0,text,ref length))
                {handle.Dispose();return false;}
                item=new Item {Handle=handle,Born=born,Path=text.ToString()};
                uint size=0;
                if(GetPackageFamilyName(handle,ref size,null)==122 && size>0 && size<512)
                {var pkg=new StringBuilder((int)size);if(GetPackageFamilyName(handle,ref size,pkg)==0)item.Family=pkg.ToString();}
                items.Add(pid,item);
            }
            if(eventTime<item.Born)return false;
            path=item.Path;family=item.Family;return true;
        }
        public void Dispose(){foreach(Item item in items.Values)item.Handle.Dispose();items.Clear();}
    }
}
