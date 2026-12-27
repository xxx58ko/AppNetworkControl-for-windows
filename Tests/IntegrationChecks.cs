using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using AppNetworkControl;

internal static class IntegrationChecks
{
    private static int checks;
    private static void Check(bool value,string message){if(!value)throw new InvalidDataException(message);checks++;}
    private static NetworkRoutes Routes(params NetworkRoutes.Link[] links)
    {
        var r=new NetworkRoutes();
        typeof(NetworkRoutes).GetProperty("Links").GetSetMethod(true).Invoke(r,new object[]{links});return r;
    }
    private static NetworkRoutes.Link Link(string alias,bool physical,string local,string subnet)
    {
        var l=new NetworkRoutes.Link{Id=Guid.NewGuid(),Physical=physical,Alias=alias};l.Addresses.Add(IPAddress.Parse(local));if(subnet!=null)l.Prefixes.Add(subnet);return l;
    }
    private static bool Covers(string cidr,string ip)
    {
        if(cidr=="Any")return true;string[] parts=cidr.Split('/');byte[] a=IPAddress.Parse(parts[0]).GetAddressBytes(),b=IPAddress.Parse(ip).GetAddressBytes();
        if(a.Length!=b.Length)return false;int bits=parts.Length==2?Int32.Parse(parts[1]):a.Length*8;
        for(int i=0;i<bits;i++){int mask=128>>(i%8);if((a[i/8]&mask)!=(b[i/8]&mask))return false;}return true;
    }
    private static bool Permits(FirewallPlan plan,ListMode mode,string alias,string local,string remote)
    {
        var applicable=plan.Rules.Where(r=>(r.Interface==null||r.Interface==alias) && r.Addresses.Any(p=>Covers(p,r.AddressSide=="Local"?local:remote))).ToArray();
        return !applicable.Any(r=>r.Action=="Block") && (applicable.Any(r=>r.Action=="Allow")||mode==ListMode.Blacklist);
    }
    private static void PolicyAndDiscovery()
    {
        var physical=Link("Ethernet",true,"192.168.3.4","192.168.3.0/24");
        var tunnel=Link("VPN",false,"10.70.0.7",null);var routes=Routes(physical,tunnel);
        var c=new PolicyCatalog();var app=c.Create("Example");c.Attach(app.Id,@"C:\Example\client.exe");
        Check(FirewallPlan.Build(c,routes).Rules.Count==0,"Fresh black catalog created a rule");
        foreach(ListMode mode in Enum.GetValues(typeof(ListMode)))
        {
            c.SwitchMode(mode);c.ConfirmVpnNetwork(tunnel.Id,"10.60.0.0/16");
            foreach(bool vpn in new[]{false,true})
            {
                c.Configure(app.Id,Access.LanOnly,vpn);var plan=FirewallPlan.Build(c,routes);
                Check(Permits(plan,mode,"Ethernet","192.168.3.4","192.168.3.88"),"Physical LAN");
                Check(!Permits(plan,mode,"Ethernet","192.168.3.4","8.8.8.8"),"Physical Internet");
                Check(!Permits(plan,mode,"Ethernet","192.168.3.4","10.60.0.5"),"VPN range on wrong interface");
                Check(Permits(plan,mode,"VPN","10.70.0.7","10.60.0.5")==vpn,"VPN opt-in");
                Check(!Permits(plan,mode,"VPN","10.70.0.7","192.168.3.9"),"Physical range over tunnel");
                Check(!Permits(plan,mode,"Other","172.16.5.9","192.168.3.9"),"New local source excluded");
                Check(!Permits(plan,mode,"VPN","2001:db8::1","2001:db8::2"),"Unsupported IPv6 excluded");
                Check(plan.Rules.All(x=>x.Kind=="Program" && x.Value.EndsWith("client.exe")),"All rules scoped");
                Check(plan.Rules.Select(x=>x.Name).Distinct().Count()==plan.Rules.Count,"Rule identities");
            }
        }
        Check(FirewallPlan.Build(c,Routes()).Rules.Single().Action=="Block","No known interface fails closed");
        var catalog=new PolicyCatalog();var inventory=new Inventory();
        var one=new FoundApp{Key="test:1",Title="One"};var two=new FoundApp{Key="test:2",Title="Two"};
        string shared=@"C:\test\shared.exe",own=@"C:\test\unique.exe";
        one.Certain.Add(shared);two.Certain.Add(shared);one.Certain.Add(own);inventory.Apps.AddRange(new[]{one,two});
        var pending=inventory.Merge(catalog);Check(pending.Length==1 && pending[0].Owners.Length==2 && catalog.FindPath(shared)==null,"Shared excluded");
        var owner=catalog.FindPath(own);Check(owner!=null && owner.Name=="One","Unique ownership");
        inventory.Apps.Remove(two);Check(inventory.Merge(catalog).Length==1 && catalog.FindPath(shared)==null,"Partial rescan preserves need for confirmation");
        catalog.Attach(owner.Id,shared);catalog.ManualPaths.Add(shared);inventory.Apps.Add(two);Check(inventory.Merge(catalog).Length==0,"Explicit choice survives rescan");
        var sid="S-1-15-2-1-2-3-4-5-6-7";var provisional=catalog.Register("sid:"+sid,sid,false,sid,null);
        catalog.Configure(provisional.Id,Access.Block,false);
        var package=catalog.Register("package:Test_pub","Test",false,sid,null);Check(package.Id==provisional.Id && package.Name=="Test","Package retains policy and acquires the registered name after inventory");
        var broad=new Conflict{Title="Broad",Program="Any",Service="Any",Package="Any"};
        Check(PolicyOperations.Affects(broad,owner),"Unscoped conflict visible");
        Check(!PolicyOperations.Affects(new Conflict{Program=@"C:\Other\tool.exe"},owner),"Unrelated conflict");
        var roots=new[]{new InstallationRoot{Directory=@"C:\Example\",Owner=owner.Id}};
        string nested=@"C:\Example\v2\bin\updater.exe";
        var hint=Inventory.RuntimeCandidate(catalog,roots,nested);
        Check(hint!=null && hint.Owners.Single()==owner.Id && catalog.FindPath(nested)==null,"Nested running component proposed without attaching");
        Check(Inventory.RuntimeCandidate(catalog,roots,@"C:\ExampleOther\bin\tool.exe")==null,"Directory boundary is respected");
        catalog.ManualPaths.Add(nested);Check(Inventory.RuntimeCandidate(catalog,roots,nested)==null,"Manual decision wins over directory evidence");
        Check(PolicyOperations.Risks(owner,new FirewallResult{Conflicts=new[]{broad}},ListMode.Whitelist).Length==1,"Whitelist risks shown");
    }
    private static void NativeLayout()
    {
        NetworkTrace.VerifyLayout();checks++;
        using(var identity=new ProcessIdentity())
        {
            string path,family;using(var proc=Process.GetCurrentProcess()){
                Check(identity.Resolve((uint)proc.Id,DateTime.UtcNow.ToFileTimeUtc(),out path,out family) && File.Exists(path),"Actual process path");
                Check(!identity.Resolve((uint)proc.Id,1,out path,out family),"PID predates process");}
        }
        IntPtr header=Marshal.AllocHGlobal(152),drop=Marshal.AllocHGlobal(72);
        const string exe=@"C:\test\accepted.exe";string sid="S-1-15-2-1-2-3-4-5-6-7";
        var identitySid=new SecurityIdentifier(sid);byte[] bytes=new byte[identitySid.BinaryLength];identitySid.GetBinaryForm(bytes,0);
        IntPtr name=Marshal.StringToHGlobalUni(exe),package=Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(new byte[152],0,header,152);Marshal.Copy(new byte[72],0,drop,72);Marshal.Copy(bytes,0,package,bytes.Length);
            Marshal.WriteInt32(header,136,3);Marshal.WriteIntPtr(header,144,drop);Marshal.WriteInt32(drop,24,0x3901);
            Marshal.WriteInt32(header,64,2*(exe.Length+1));Marshal.WriteIntPtr(header,72,name);Marshal.WriteIntPtr(header,96,package);
            string file,readSid;Check(BlockedEvents.ReadDrop(header,out file,out readSid) && file==exe && readSid==sid,"Outbound net event packet");
            Marshal.WriteInt32(drop,24,0x3900);Check(!BlockedEvents.ReadDrop(header,out file,out readSid),"Inbound rejection");
            Marshal.WriteInt32(drop,24,0x3901);Marshal.WriteInt32(header,136,6);Check(!BlockedEvents.ReadDrop(header,out file,out readSid),"Other event rejection");
        }finally{Marshal.FreeHGlobal(name);Marshal.FreeHGlobal(package);Marshal.FreeHGlobal(drop);Marshal.FreeHGlobal(header);}
        var routes=NetworkRoutes.Capture();Check(routes.Links!=null,"Host route result");
        Console.WriteLine("Host read-only route capture: "+(routes.Error??(routes.Links.Length+" active interfaces")));
        using(var feed=new BlockedEvents(delegate{}))
        {
            feed.Start();Check(!String.IsNullOrWhiteSpace(feed.Status) && !feed.Status.Contains("protected memory"),"Read-only event subscription status");
            Console.WriteLine("Host read-only notification source: "+feed.Status);
        }
    }
    private static void SnapshotTransport()
    {
        string channel="AppNetworkControl.Test."+Guid.NewGuid().ToString("N");
        Guid pending=Guid.NewGuid();bool delivered=false;
        using(var server=new MonitorPipe(channel,n=>new MonitorSnapshot {Trace="fixture",Policy=n.ToString(),Attempts=delivered?new Guid[0]:new[]{pending}},
            id=>{if(id==pending)delivered=true;}))
        {
            server.Start();foreach(int n in new[]{1,30,1440}){var s=MonitorPipe.Read(channel,n);Check(s.Policy==n.ToString() && s.Trace=="fixture" && s.Attempts.Length==0,"Passive snapshot cannot consume a reminder");}
            var retry=MonitorPipe.Read(channel,30,id=>false);Check(retry.Attempts.Single()==pending,"Delivery offered");
            var accepted=MonitorPipe.Read(channel,30,id=>id==pending);Check(accepted.Attempts.Single()==pending,"Unacknowledged delivery retried");
            var next=MonitorPipe.Read(channel,30,id=>true);Check(next.Attempts.Length==0,"Next client cannot claim an acknowledged alert");
            bool rejected=false;try{MonitorPipe.Read(channel,1441);}catch(ArgumentOutOfRangeException){rejected=true;}Check(rejected,"Invalid history rejected");
        }
    }
    public static int Main(string[] args)
    {
        try{
            if(args.Length==1 && args[0]=="--host-inventory")
            {
                var clock=Stopwatch.StartNew();var scan=Inventory.Scan(true);var catalog=new PolicyCatalog();var pending=scan.Merge(catalog);
                Console.WriteLine(Product.Json().Serialize(new{registered=catalog.Entries.Count(),system=catalog.Entries.Count(a=>a.SystemComponent),
                    exePaths=catalog.Entries.Sum(a=>a.Executables.Count),uncertain=pending.Length,errors=scan.Errors.Distinct().Take(6).ToArray(),
                    elapsedSeconds=(int)clock.Elapsed.TotalSeconds}));return 0;
            }
            PolicyAndDiscovery();NativeLayout();SnapshotTransport();Console.WriteLine("PASS: "+checks+" integration checks for rules, ownership, identities, x64 event layout and local snapshots.");return 0;}
        catch(Exception e){Console.Error.WriteLine(e);return 1;}
    }
}
