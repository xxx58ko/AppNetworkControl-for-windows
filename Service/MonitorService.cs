using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Threading;

namespace AppNetworkControl
{
    public sealed class MonitorService : ServiceBase
    {
        private sealed class Index
        {
            public PolicyCatalog Catalog;
            public NetworkRoutes Routes;
            public Dictionary<string,ApplicationEntry> Families, Sids;
            public Candidate[] Candidates;
            public HashSet<string> Uncertain;
            public IList<VpnNetwork> Vpn;
            public Guid[] Attempts;
            public static Index From(PolicyCatalog catalog,NetworkRoutes routes,Candidate[] pending)
            {
                return new Index{
                    Catalog=catalog, Routes=routes, Vpn=catalog.ConfirmedVpnNetworks, Candidates=pending,
                    Uncertain=new HashSet<string>(pending.Select(p=>p.Path),StringComparer.OrdinalIgnoreCase),
                    Families=catalog.Entries.Where(a=>a.DiscoveryKey!=null && a.DiscoveryKey.StartsWith("package:",StringComparison.OrdinalIgnoreCase))
                        .ToDictionary(a=>a.DiscoveryKey.Substring(8),StringComparer.OrdinalIgnoreCase),
                    Sids=catalog.Entries.Where(a=>a.PackageSid!=null).GroupBy(a=>a.PackageSid,StringComparer.OrdinalIgnoreCase)
                        .ToDictionary(g=>g.Key,g=>g.First(),StringComparer.OrdinalIgnoreCase),
                    Attempts=catalog.Entries.Where(a=>catalog.Mode==ListMode.Whitelist && catalog.NotificationsEnabled &&
                        a.SavedSetting(catalog.Mode)==null && catalog.Dismissed.Contains("attempt:"+a.Id.ToString("D"))).Select(a=>a.Id).ToArray()
                };
            }
        }
        private sealed class Observation {public string Path,Family,Sid;public long AttemptTime;}
        private readonly ManualResetEvent quit=new ManualResetEvent(false);
        private readonly AutoResetEvent wake=new AutoResetEvent(false);
        private readonly object queueGate=new object(),tupleGate=new object();
        private readonly Queue<OutboundTuple> connections=new Queue<OutboundTuple>();
        private Dictionary<string,Observation> queue=new Dictionary<string,Observation>(StringComparer.OrdinalIgnoreCase);
        private readonly TrafficWindow window=new TrafficWindow();
        private HashSet<Guid> deliveredAlerts;
        private readonly ProcessIdentity identities=new ProcessIdentity();
        private readonly string started=DateTime.UtcNow.ToString("o");
        private volatile Index index;
        private volatile string traceStatus="正在启动",alertsStatus="正在启动",scanStatus="正在读取安装记录",policyStatus="正在读取配置",closure="";
        private int topologyChanged=1,dropped;
        private Thread owner,scanner;
        private MonitorPipe pipe;
        private NetworkTrace trace;
        private RouteChanges routeChanges;
        private BlockedEvents blocks;
        private volatile Inventory scanResult;
        private long lastScanPulse;
        private DateTime nextInspection=DateTime.UtcNow.AddMinutes(10);
        public MonitorService(){ServiceName=Product.Service;CanShutdown=true;AutoLog=false;}
        public static void Main(){ServiceBase.Run(new MonitorService());}
        protected override void OnStart(string[] args)
        {
            owner=new Thread(Work){IsBackground=true,Name="Policy and inventory"};owner.Start();
        }
        protected override void OnStop()
        {
            quit.Set();wake.Set();
            if(owner!=null)while(!owner.Join(1000)){try{RequestAdditionalTime(15000);}catch(InvalidOperationException){}}
        }
        protected override void OnShutdown(){OnStop();}
        private void NetworkChanged(object sender,EventArgs e){Interlocked.Exchange(ref topologyChanged,1);wake.Set();}
        private void Observe(string path,string family,string sid,long attemptTime)
        {
            var state=index;
            if(state!=null)
            {
                ApplicationEntry app=null;
                if(sid!=null)state.Sids.TryGetValue(sid,out app);
                else if(family!=null)state.Families.TryGetValue(family,out app);
                else app=state.Catalog.FindPath(path);
                if(app!=null && (attemptTime==0 || app.SavedSetting(ListMode.Whitelist)!=null ||
                    state.Catalog.Dismissed.Contains("attempt:"+app.Id.ToString("D"))))return;
            }
            string key=(sid??family??"")+"|"+path;
            lock(queueGate)
            {
                Observation existing;
                if(queue.TryGetValue(key,out existing)){existing.AttemptTime=Math.Max(existing.AttemptTime,attemptTime);return;}
                if(queue.Count>=2048){Interlocked.Increment(ref dropped);return;}
                queue[key]=new Observation{Path=path,Family=family,Sid=sid,AttemptTime=attemptTime};
            }
        }
        private void Transfer(NetworkObservation o,long time)
        {
            Index current=index;if(current==null)return;
            string path,family; ApplicationEntry app=null;string component=null;
            if(identities.Resolve(o.ProcessId,time,out path,out family))
            {
                if(family!=null)current.Families.TryGetValue(family,out app);
                else if(!Inventory.SharedHost(path))app=current.Catalog.FindPath(path);
                if(app!=null && family==null)component=path;
                if(current.Catalog.Mode==ListMode.Whitelist && o.Protocol==System.Net.Sockets.ProtocolType.Udp && o.Direction==TransferDirection.Upload &&
                    (app==null || (app.SavedSetting(ListMode.Whitelist)==null && !current.Catalog.Dismissed.Contains("attempt:"+app.Id.ToString("D")))))
                    Observe(path,family,null,time);
                else if(app==null && Inventory.IsLocalExe(path) && !current.Uncertain.Contains(path) && !Inventory.SharedHost(path))
                    Observe(path,family,null,0);
            }
            window.Record(app==null?Guid.Empty:app.Id,component,current.Routes.Classify(o,current.Vpn),o.Direction,o.Bytes);
        }
        private void CaptureConnection(OutboundTuple row)
        {lock(tupleGate){if(connections.Count>=8192)connections.Dequeue();connections.Enqueue(row);}}
        private void Attempt(uint pid,long time)
        {
            Index current=index;if(current==null || current.Catalog.Mode!=ListMode.Whitelist)return;
            string path,family;if(identities.Resolve(pid,time,out path,out family))Observe(path,family,null,time);
        }
        private MonitorSnapshot Snapshot(int minutes)
        {
            Index current=index;
            Dictionary<string,Dictionary<string,AppTraffic>> components;
            var totals=window.Snapshot(minutes,out components);
            return new MonitorSnapshot{Started=started,Trace=traceStatus,Alerts=alertsStatus,Discovery=scanStatus,Policy=policyStatus,
                Closure=closure,Attempts=current==null?new Guid[0]:current.Attempts.Where(id=>!deliveredAlerts.Contains(id)).Take(1).ToArray(),
                Traffic=totals.ToDictionary(p=>p.Key.ToString("D"),p=>p.Value),ComponentTraffic=components};
        }
        private void StartScan()
        {
            if(scanner!=null && scanner.IsAlive)return;
            scanner=new Thread(delegate(){
                try{scanResult=Inventory.Scan(true);}
                catch(Exception e){scanStatus="发现失败 · "+e.Message;}
                finally{wake.Set();}
            }){IsBackground=true,Name="Installed software discovery"};
            scanStatus="正在核对安装记录、软件包和 MSI 组件";scanner.Start();
        }
        private bool MergeEvents(PolicyCatalog catalog,Candidate[] candidates,IEnumerable<Observation> events)
        {
            bool changed=false;
            DateTime switched;
            long since=DateTime.TryParse(Product.Read("ModeSinceUtc"),null,System.Globalization.DateTimeStyles.RoundtripKind,out switched)
                ? switched.ToUniversalTime().ToFileTimeUtc() : 0;
            foreach(var item in events)
            {
                bool whiteAttempt=catalog.Mode==ListMode.Whitelist && item.AttemptTime>0 && item.AttemptTime>=since;
                ApplicationEntry app=null;
                if(item.Sid!=null)app=catalog.Entries.FirstOrDefault(a=>String.Equals(a.PackageSid,item.Sid,StringComparison.OrdinalIgnoreCase));
                else if(item.Family!=null)app=catalog.Entries.FirstOrDefault(a=>String.Equals(a.DiscoveryKey,"package:"+item.Family,StringComparison.OrdinalIgnoreCase));
                if(app==null && (item.Sid!=null || item.Family!=null))
                {
                    string sid=item.Sid??PackageIdentity.Sid(item.Family);
                    string key=item.Family==null?"sid:"+sid:"package:"+item.Family;
                    if(catalog.Dismissed.Contains("removed:"+key))continue;
                    app=catalog.Register(key,item.Family??sid,Inventory.InWindows(item.Path),sid,null);changed=true;
                }
                if(app==null && Inventory.IsLocalExe(item.Path))
                {
                    app=catalog.FindPath(item.Path);
                    if(app==null)
                    {
                        string key="observed:"+item.Path;
                        if(catalog.Dismissed.Contains("removed:"+key) || catalog.ManualPaths.Contains(item.Path))continue;
                        bool uncertain=Inventory.SharedHost(item.Path) || candidates.Any(c=>String.Equals(c.Path,item.Path,StringComparison.OrdinalIgnoreCase));
                        if(uncertain)
                        {
                            if(!whiteAttempt)continue;
                            key="unresolved:"+item.Path;
                            if(catalog.Dismissed.Contains("removed:"+key))continue;
                        }
                        app=catalog.Entries.FirstOrDefault(a=>String.Equals(a.DiscoveryKey,key,StringComparison.OrdinalIgnoreCase));
                        if(app==null){app=catalog.Register(key,Path.GetFileName(item.Path)+(uncertain?"（归属待确认）":""),Inventory.InWindows(item.Path),null,null);changed=true;}
                        if(!uncertain){catalog.Attach(app.Id,item.Path);changed=true;}
                    }
                }
                if(whiteAttempt && app!=null && app.SavedSetting(catalog.Mode)==null)
                    changed|=catalog.Dismissed.Add("attempt:"+app.Id.ToString("D"));
            }
            return changed;
        }
        private void Tick(bool periodic)
        {
            var scan=scanResult;
            Dictionary<string,Observation> found;
            int queued;lock(queueGate){queued=queue.Count;}
            bool network=Interlocked.Exchange(ref topologyChanged,0)!=0;
            if(!network && !periodic && scan==null && queued==0 && Product.Read("Revision")==revision && Product.Read("CloseRequest")==null)return;
            using(Product.Lock(quit))
            {
                if(quit.WaitOne(0))return;
                var catalog=Product.Load();
                if(Product.Read("CleanupPending")!=null)
                {policyStatus="卸载清理尚未完成，自动核对已暂停。可重试卸载，或在管理界面重新核对规则。";return;}
                scan=scanResult;scanResult=null;
                lock(queueGate){found=queue;queue=new Dictionary<string,Observation>(StringComparer.OrdinalIgnoreCase);}
                Candidate[] candidates=PolicyOperations.ReadJson("Candidates",new Candidate[0]);
                var roots=PolicyOperations.ReadJson("InstallationRoots",new InstallationRoot[0]);
                bool changed=false;
                if(scan!=null)
                {
                    candidates=scan.Merge(catalog);changed=true;
                    roots=scan.RegisteredRoots(catalog);
                    Product.Write("InstallationRoots",Product.Json().Serialize(roots));
                    Product.Write("InstalledKeys",Product.Json().Serialize(scan.Apps.Select(a=>a.Key).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()));
                    Product.Write("ScanErrors",Product.Json().Serialize(scan.Errors.ToArray()));
                    scanStatus=DateTime.Now.ToString("HH:mm")+" 已发现 "+scan.Apps.Select(a=>a.Key).Distinct(StringComparer.OrdinalIgnoreCase).Count()+
                        " 个登记身份，"+candidates.Length+" 个待确认组件"+(scan.Errors.Count==0?"":"，部分来源不可读");
                }
                var proposals=candidates.ToDictionary(c=>c.Path,StringComparer.OrdinalIgnoreCase);
                IEnumerable<string> running=found.Values.Where(x=>x.Family==null && x.Sid==null).Select(x=>x.Path);
                if(scan!=null)
                    running=running.Concat(PolicyOperations.ReadJson("RuntimeCandidates",new string[0])).Concat(
                        catalog.Entries.Where(a=>a.DiscoveryKey!=null && a.DiscoveryKey.StartsWith("observed:",StringComparison.OrdinalIgnoreCase)).SelectMany(a=>a.Executables));
                foreach(string path in running.Where(p=>p!=null).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if(proposals.ContainsKey(path))continue;
                    var proposal=Inventory.RuntimeCandidate(catalog,roots,path);
                    if(proposal!=null){proposals.Add(path,proposal);changed=true;}
                }
                if(changed){
                    candidates=proposals.Values.ToArray();
                    Product.Write("Candidates",Product.Json().Serialize(candidates));
                    Product.Write("RuntimeCandidates",Product.Json().Serialize(candidates.Where(c=>c.FromRuntime).Select(c=>c.Path).ToArray()));
                }
                changed|=MergeEvents(catalog,candidates,found.Values);
                if(changed)Product.Save(catalog);
                revision=Product.Read("Revision");
                var routes=NetworkRoutes.Capture();
                index=Index.From(catalog,routes,candidates);
                string pending=Product.Read("Pending");
                if(PolicyOperations.HasTargets(catalog) || pending!=null || Product.Read("AppliedPlan")!=null)
                {
                    if(pending=="1" || (pending=="retry" && periodic) || Product.Read("AppliedPlan")!=PolicyOperations.Fingerprint(catalog,routes))
                    {
                        var result=PolicyOperations.ApplyLocked(catalog,null);
                        policyStatus=result.Ok?"已读回系统规则":"策略需要检查 · "+String.Join(" · ",result.Messages.Take(2));
                        revision=Product.Read("Revision");
                    }
                    else if(periodic && PolicyOperations.HasTargets(catalog) && DateTime.UtcNow>=nextInspection)
                    {
                        nextInspection=DateTime.UtcNow.AddMinutes(10);
                        var result=WindowsWorker.Policy("Inspect",catalog,null,routes);
                        Product.Write("LastApply",Product.Json().Serialize(result));Product.Write("LastApplyUtc",DateTime.UtcNow.ToString("o"));
                        policyStatus=result.Ok?"已核对活动规则库":"只读核对发现未完成项，可在管理窗口重试";
                    }
                    else policyStatus="最近核对 "+Product.Read("LastApplyUtc");
                }
                else policyStatus="当前模式为默认允许，尚无应用级配置";
                string request=Product.Read("CloseRequest");Guid id;
                if(request!=null)
                {
                    if(Guid.TryParse(request,out id))
                    {
                        var app=catalog.Entries.FirstOrDefault(a=>a.Id==id);
                        if(app!=null && app.EffectiveSetting(catalog.Mode).Access==Access.Block)
                        {
                            OutboundTuple[] rows;lock(tupleGate){rows=connections.ToArray();}
                            closure=app.Name+" · "+TcpConnections.CloseConfirmed(app,rows);
                        }
                    }
                    Product.Write("CloseRequest",null);
                }
            }
        }
        private string revision;
        private void Work()
        {
            try
            {
                index=Index.From(Product.Load(),NetworkRoutes.Capture(),PolicyOperations.ReadJson("Candidates",new Candidate[0]));
                deliveredAlerts=new HashSet<Guid>(PolicyOperations.ReadJson("DeliveredAlerts",new Guid[0]));
                pipe=new MonitorPipe(Snapshot,delegate(Guid id){
                    // The single pipe server serializes delivery across all signed-in accounts.
                    Product.Write("DeliveredAlerts",Product.Json().Serialize(deliveredAlerts.Concat(new[]{id}).ToArray()));
                    deliveredAlerts.Add(id);
                });pipe.Start();
                NetworkChange.NetworkAddressChanged+=NetworkChanged;
                try{routeChanges=new RouteChanges(delegate{NetworkChanged(this,EventArgs.Empty);});}
                catch(System.ComponentModel.Win32Exception){/* Address events and two-minute reconciliation remain active. */}
                StartScan();
                DateTime nextScan=DateTime.UtcNow.AddMinutes(20),nextCheck=DateTime.UtcNow,nextSources=DateTime.MinValue;
                while(!quit.WaitOne(0))
                {
                    try
                    {
                        bool periodic=DateTime.UtcNow>=nextCheck;
                        if(periodic)nextCheck=DateTime.UtcNow.AddMinutes(2);
                        if(DateTime.UtcNow>=nextSources)
                        {
                            nextSources=DateTime.UtcNow.AddMinutes(1);
                            if(trace==null || trace.Error!=null)
                            {
                                if(trace!=null)trace.Dispose();
                                trace=new NetworkTrace(Transfer,false){Connected=CaptureConnection,Attempted=Attempt};
                                try{trace.Start();traceStatus=trace.Health();}catch(Exception e){trace.Dispose();trace=null;traceStatus="实时采集不可用 · "+e.Message;}
                            }
                            if(blocks==null || blocks.Status.StartsWith("首次连接提醒不可用"))
                            {
                                if(blocks!=null)blocks.Dispose();
                                blocks=new BlockedEvents(delegate(string path,string sid,long time){Observe(path,null,sid,time);});blocks.Start();
                            }
                        }
                        if(periodic && trace!=null)traceStatus=trace.Health();
                        if(blocks!=null)alertsStatus=blocks.Status+"，丢弃的待识别记录 "+dropped;
                        long pulse;Int64.TryParse(Product.Read("RefreshInventory"),out pulse);
                        if(DateTime.UtcNow>=nextScan || pulse!=lastScanPulse){lastScanPulse=pulse;nextScan=DateTime.UtcNow.AddMinutes(20);StartScan();}
                        Tick(periodic);
                    }catch(Exception e){policyStatus="后台核对未完成 · "+e.Message;Interlocked.Exchange(ref topologyChanged,1);}
                    WaitHandle.WaitAny(new WaitHandle[]{quit,wake},1800);
                }
            }catch(Exception e){try{Product.Write("ServiceError",e.Message);}catch{}}
            finally
            {
                NetworkChange.NetworkAddressChanged-=NetworkChanged;
                if(routeChanges!=null)routeChanges.Dispose();
                if(blocks!=null)blocks.Dispose();
                if(trace!=null)trace.Dispose();
                identities.Dispose();
                if(pipe!=null)pipe.Dispose();
            }
        }
    }
}
