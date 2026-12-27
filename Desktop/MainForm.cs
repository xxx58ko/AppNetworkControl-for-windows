using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace AppNetworkControl
{
    internal sealed class MainForm : Form
    {
        private sealed class ComponentRef {public Guid Owner;public string Path;}
        private sealed class AppRow
        {
            public Guid Owner;
            public string Key,Path;
            public bool IsRoot,CanExpand,Residual;
        }
        private sealed class OwnerChoice
        {
            public ApplicationEntry App;
            public override string ToString(){return App.Name;}
        }
        private readonly TabControl tabs=new TabControl{Dock=DockStyle.Fill};
        private readonly ListView applications=List();
        private readonly HashSet<Guid> expanded=new HashSet<Guid>();
        private readonly Font groupFont=Dialogs.Ui(9,FontStyle.Bold);
        private readonly TextBox search=new TextBox{Width=160};
        private readonly ComboBox category=Combo(105),access=Combo(135),candidateOwner=Combo(260),adapters=Combo(290);
        private readonly CheckBox vpn=new CheckBox{AutoSize=true,Text="允许已确认的 VPN 内网"};
        private readonly CheckBox notifications=new CheckBox{AutoSize=true,Text="默认阻止时提醒首次连接"};
        private readonly CheckBox openOnLogon=new CheckBox{AutoSize=true,Text="登录后打开主界面"};
        private readonly CheckBox autoService=new CheckBox{AutoSize=true,Text="后台开机自动启动"};
        private readonly Label mode=Dialogs.Label("",12,FontStyle.Bold),name=Dialogs.Label("选择应用",17,FontStyle.Bold);
        private readonly Label sub=Dialogs.Label("",9,FontStyle.Regular),modeHint=Dialogs.Label("",9,FontStyle.Regular);
        private readonly TextBox detail=ReadBox(),systemStatus=ReadBox();
        private readonly NumericUpDown minutes=new NumericUpDown{Minimum=1,Maximum=1440,Value=30,Width=65};
        private readonly ListView metrics=List(),pending=List(),vpnList=List();
        private readonly TextBox prefix=new TextBox{Width=150};
        private readonly Label footer=new Label{Dock=DockStyle.Fill,AutoEllipsis=true,TextAlign=ContentAlignment.MiddleLeft,Padding=new Padding(12,0,6,0)};
        private readonly ToolTip tips=new ToolTip();
        private Button switchButton,savePolicy;
        private string rendered="?",lastFooter="",pendingPath;
        private PolicyCatalog catalog=new PolicyCatalog();
        private Candidate[] candidates=new Candidate[0];
        private HashSet<string> installed;
        private string[] discoveryErrors=new string[0];
        private FirewallResult applied;
        private MonitorSnapshot snapshot;
        private int sampledMinutes;
        private readonly Dictionary<Guid,string[]> risks=new Dictionary<Guid,string[]>();
        private readonly Dictionary<string,string> fileStates=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        private bool working,rebuilding,dragging;
        public Guid InitialSelection;
        public int Minutes {get{return Decimal.ToInt32(minutes.Value);}}

        private static ComboBox Combo(int width){return new ComboBox{Width=width,DropDownStyle=ComboBoxStyle.DropDownList};}
        private static TextBox ReadBox(){return new TextBox{Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,BackColor=SystemColors.Window,BorderStyle=BorderStyle.FixedSingle};}
        private static ListView List(){return new ListView{View=View.Details,FullRowSelect=true,HideSelection=false,Dock=DockStyle.Fill,MultiSelect=false};}
        private static TableLayoutPanel Grid(int rows)
        {return new TableLayoutPanel{ColumnCount=1,RowCount=rows,Dock=DockStyle.Fill,Padding=new Padding(9),BackColor=SystemColors.Window};}
        private static void Auto(TableLayoutPanel panel){panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));}
        private static void Fill(TableLayoutPanel panel){panel.RowStyles.Add(new RowStyle(SizeType.Percent,100));}
        private static void Fixed(TableLayoutPanel panel,int height){panel.RowStyles.Add(new RowStyle(SizeType.Absolute,height));}
        private static FlowLayoutPanel Row(params Control[] items){var row=Dialogs.Row();row.Controls.AddRange(items);return row;}
        private static Label Caption(string text){return Dialogs.Label(text,9,FontStyle.Regular);}
        private static Button Btn(string text,EventHandler click){return Dialogs.Button(text,click);}
        private static TabPage Page(string title){return new TabPage(title){Padding=new Padding(3),UseVisualStyleBackColor=true};}
        public MainForm(bool test)
        {
            Text=Product.Title;Font=Dialogs.Ui(9,FontStyle.Regular);AutoScaleMode=AutoScaleMode.Dpi;
            MinimumSize=new Size(900,650);Size=new Size(1120,770);StartPosition=FormStartPosition.CenterScreen;Icon=SystemIcons.Shield;
            var layout=Grid(3);layout.Padding=new Padding(9);Auto(layout);Fill(layout);Fixed(layout,30);
            switchButton=Btn("",async delegate{await ChangeMode(false);});
            var head=Row(mode,switchButton,Btn("重新核对规则",async delegate{await ChangeMode(true);}),
                Btn("以管理员身份管理",delegate{if(Product.Elevated)Program.Notice("当前窗口已取得管理员权限。");else Program.Elevate("--manage "+SelectedId());}));
            head.Padding=new Padding(6);layout.Controls.Add(head,0,0);layout.Controls.Add(tabs,0,1);layout.Controls.Add(footer,0,2);Controls.Add(layout);
            AddApplications();AddCandidates();AddSettings();
            tabs.SelectedIndexChanged+=delegate{if(tabs.SelectedIndex==2)RefreshAdapters();};
            UpdateModeLabels();modeHint.Text="最近 30 分钟";TextStatus("正在读取后台状态");
        }
        private static ListMode OtherMode(ListMode mode){return mode==ListMode.Blacklist?ListMode.Whitelist:ListMode.Blacklist;}
        private void UpdateModeLabels()
        {
            mode.Text="应用联网："+Program.ModeText(catalog.Mode);
            switchButton.Text="切换为"+Program.ModeText(OtherMode(catalog.Mode));
        }
        private void AddApplications()
        {
            var page=Page("应用");tabs.TabPages.Add(page);
            var split=new SplitContainer{Dock=DockStyle.Fill,Orientation=Orientation.Horizontal,Size=new Size(1000,620),SplitterDistance=305,Panel1MinSize=135,Panel2MinSize=275};
            var left=Grid(3);Auto(left);Fill(left);Auto(left);
            category.Items.AddRange(new object[]{"全部应用","普通应用","系统组件","有冲突","未找到"});category.SelectedIndex=0;
            applications.AllowDrop=true;applications.ShowItemToolTips=true;applications.HeaderStyle=ColumnHeaderStyle.Nonclickable;
            applications.Columns.Add("应用 / 组件",300);
            applications.Columns.Add("互联网上传速度",127,HorizontalAlignment.Right);
            applications.Columns.Add("互联网下载速度",127,HorizontalAlignment.Right);
            applications.Columns.Add("累计上传（近 30 分钟）",145,HorizontalAlignment.Right);
            applications.Columns.Add("累计下载（近 30 分钟）",145,HorizontalAlignment.Right);
            left.Controls.Add(Row(Caption("搜索"),search,category),0,0);left.Controls.Add(applications,0,1);
            left.Controls.Add(Row(Btn("添加 EXE",AddExe),Btn("拆为独立条目",SplitSelected),Btn("删除条目",DeleteApp)),0,2);
            search.TextChanged+=delegate{BuildList(SelectedId());};category.SelectedIndexChanged+=delegate{BuildList(SelectedId());};
            applications.SelectedIndexChanged+=delegate{if(!rebuilding)ShowSelection();};
            applications.MouseClick+=delegate(object sender,MouseEventArgs e){
                var item=applications.GetItemAt(e.X,e.Y);
                if(e.Button==MouseButtons.Left && item!=null && e.X<item.Bounds.Left+25)ToggleGroup((AppRow)item.Tag);
            };
            applications.KeyDown+=delegate(object sender,KeyEventArgs e){
                var row=SelectedRow();
                if(row!=null && row.CanExpand && (e.KeyCode==Keys.Left || e.KeyCode==Keys.Right)){
                    if(expanded.Contains(row.Owner)!=(e.KeyCode==Keys.Right))ToggleGroup(row);
                    e.Handled=true;
                }
            };
            applications.ItemDrag+=delegate(object sender,ItemDragEventArgs e){
                var row=(AppRow)((ListViewItem)e.Item).Tag;
                if(row.Path==null)return;
                dragging=true;
                try{applications.DoDragDrop(new ComponentRef{Owner=row.Owner,Path=row.Path},DragDropEffects.Move);}
                finally{dragging=false;}
            };
            applications.DragOver+=delegate(object s,DragEventArgs e){if(e.Data.GetDataPresent(typeof(ComponentRef)))e.Effect=DragDropEffects.Move;};
            applications.DragDrop+=MoveDropped;
            split.Panel1.Controls.Add(left);
            var right=Grid(4);Auto(right);Auto(right);Auto(right);Fill(right);
            right.Controls.Add(name,0,0);right.Controls.Add(sub,0,1);
            access.Items.AddRange(new object[]{"允许联网","禁止联网","仅允许局域网"});access.SelectedIndexChanged+=delegate{vpn.Enabled=access.SelectedIndex==2;};
            savePolicy=Btn("保存联网设置",SavePolicy);
            right.Controls.Add(Row(access,vpn,savePolicy),0,2);
            var lower=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1};
            lower.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,60));lower.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,40));
            var trafficPanel=Grid(3);Auto(trafficPanel);Auto(trafficPanel);Fill(trafficPanel);
            trafficPanel.Controls.Add(Dialogs.Label("流量统计",12,FontStyle.Bold),0,0);
            trafficPanel.Controls.Add(Row(Caption("最近"),minutes,Caption("分钟"),modeHint),0,1);
            minutes.ValueChanged+=delegate{
                applications.Columns[3].Text="累计上传（近 "+Minutes+" 分钟）";
                applications.Columns[4].Text="累计下载（近 "+Minutes+" 分钟）";
                UpdateListTraffic();UpdateMetrics();
            };
            metrics.Columns.Add("网络范围",104);metrics.Columns.Add("上传 / 秒",95);metrics.Columns.Add("下载 / 秒",95);
            metrics.Columns.Add("累计上传",98);metrics.Columns.Add("累计下载",98);
            trafficPanel.Controls.Add(metrics,0,2);
            var rulesPanel=Grid(2);Auto(rulesPanel);Fill(rulesPanel);
            rulesPanel.Controls.Add(Dialogs.Label("规则与组件状态",12,FontStyle.Bold),0,0);rulesPanel.Controls.Add(detail,0,1);
            lower.Controls.Add(trafficPanel,0,0);lower.Controls.Add(rulesPanel,1,0);right.Controls.Add(lower,0,3);
            split.Panel2.Controls.Add(right);page.Controls.Add(split);
        }
        private void AddCandidates()
        {
            var page=Page("待确认组件");tabs.TabPages.Add(page);var grid=Grid(3);Auto(grid);Fill(grid);Auto(grid);
            grid.Controls.Add(Caption("选择组件查看可能受到影响的应用。确认归属后，该程序会使用目标应用在当前模式下的设置。"),0,0);
            pending.Columns.Add("程序路径",440);pending.Columns.Add("原因",180);pending.Columns.Add("可能的归属",360);
            pending.SelectedIndexChanged+=delegate{BindOwners();};grid.Controls.Add(pending,0,1);
            grid.Controls.Add(Row(Caption("归入"),candidateOwner,Btn("确认归属",AcceptCandidate),Btn("忽略此组件",IgnoreCandidate)),0,2);page.Controls.Add(grid);
        }
        private void AddSettings()
        {
            var page=Page("设置与诊断");tabs.TabPages.Add(page);
            var grid=Grid(8);Auto(grid);Auto(grid);Auto(grid);Auto(grid);Fixed(grid,100);Auto(grid);Fill(grid);Auto(grid);
            grid.Controls.Add(Dialogs.Label("启动与提醒",12,FontStyle.Bold),0,0);
            grid.Controls.Add(Row(notifications,openOnLogon,autoService,Btn("保存选项",SaveOptions)),0,1);
            grid.Controls.Add(Dialogs.Label("当前模式已确认的 VPN 内网",12,FontStyle.Bold),0,2);
            grid.Controls.Add(Row(Caption("网卡"),adapters,Caption("CIDR 网段"),prefix,Btn("确认网段",AddVpn),Btn("移除所选网段",RemoveVpn)),0,3);
            vpnList.Columns.Add("网卡标识",330);vpnList.Columns.Add("已确认网段",240);grid.Controls.Add(vpnList,0,4);
            grid.Controls.Add(Dialogs.Label("系统状态",12,FontStyle.Bold),0,5);grid.Controls.Add(systemStatus,0,6);
            grid.Controls.Add(Row(Btn("重新扫描应用",Rescan),Btn("启动后台",StartBackend),Btn("打开系统服务",delegate{
                try{Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"mmc.exe"),"\""+Path.Combine(Environment.SystemDirectory,"services.msc")+"\""){UseShellExecute=true});}catch(Exception e){Program.Notice(e.Message);}
            }),Btn("卸载…",delegate{Program.Uninstall();})),0,7);page.Controls.Add(grid);
        }
        private void RefreshAdapters()
        {
            Guid last=adapters.SelectedItem is NetworkRoutes.Link?((NetworkRoutes.Link)adapters.SelectedItem).Id:Guid.Empty;
            adapters.Items.Clear();foreach(var link in NetworkRoutes.Capture().Links.Where(l=>!l.Loopback))
            {int i=adapters.Items.Add(link);if(link.Id==last)adapters.SelectedIndex=i;}
            if(adapters.SelectedIndex<0 && adapters.Items.Count>0)adapters.SelectedIndex=0;
        }
        private AppRow SelectedRow(){return applications.SelectedItems.Count==0?null:(AppRow)applications.SelectedItems[0].Tag;}
        private Guid SelectedId(){var row=SelectedRow();return row==null?Guid.Empty:row.Owner;}
        private ApplicationEntry SelectedApp(){Guid id=SelectedId();return catalog.Entries.FirstOrDefault(a=>a.Id==id);}
        private string FileState(string path)
        {
            string cached;if(fileStates.TryGetValue(path,out cached))return cached;
            if(!Inventory.IsLocalExe(path))cached="位置待核实";
            else try{File.GetAttributes(path);cached="";}
                catch(FileNotFoundException){cached="未找到";}catch(DirectoryNotFoundException){cached="未找到";}catch(Exception){cached="位置待核实";}
            fileStates[path]=cached;return cached;
        }
        private string Presence(ApplicationEntry app)
        {
            if(app.Executables.Count>0 && app.Executables.All(p=>FileState(p)=="未找到") && app.ServiceName==null && app.PackageSid==null)return "未找到";
            if(installed!=null && app.DiscoveryKey!=null && !app.DiscoveryKey.StartsWith("observed:") && !app.DiscoveryKey.StartsWith("unresolved:") &&
                !installed.Contains(app.DiscoveryKey) && discoveryErrors.Length==0 && app.Executables.All(p=>FileState(p)=="未找到"))return "未找到";
            if(!app.Executables.Any() && app.PackageSid==null && app.ServiceName==null)return "待确认组件";
            return "";
        }
        private Color NameColor(ApplicationEntry app)
        {return risks.ContainsKey(app.Id)?Dialogs.Red:catalog.Mode==ListMode.Blacklist && DateTime.UtcNow-app.FirstSeenUtc<TimeSpan.FromSeconds(30)?Dialogs.Blue:Dialogs.Ink;}
        private void ToggleGroup(AppRow row)
        {
            if(!row.CanExpand)return;
            if(!expanded.Remove(row.Owner))expanded.Add(row.Owner);
            BuildList(row.Owner);
        }
        private ListViewItem AddAppRow(string title,AppRow row)
        {
            var item=new ListViewItem(title){Tag=row};
            item.SubItems.AddRange(new[]{"—","—","—","—"});
            applications.Items.Add(item);
            return item;
        }
        private void BuildList(Guid selected)
        {
            if(rebuilding || dragging)return;
            var previous=SelectedRow();
            string selection=previous!=null && previous.Owner==selected?previous.Key:null;
            var top=applications.TopItem;
            string topKey=top==null?null:((AppRow)top.Tag).Key;
            rebuilding=true;applications.BeginUpdate();
            try
            {
                applications.Items.Clear();ListViewItem rootPick=null;
                foreach(var app in catalog.Search(search.Text))
                {
                    string state=Presence(app);
                    if((category.SelectedIndex==1 && app.SystemComponent)||(category.SelectedIndex==2 && !app.SystemComponent)||
                        (category.SelectedIndex==3 && !risks.ContainsKey(app.Id))||(category.SelectedIndex==4 && state!="未找到"))continue;
                    var paths=app.Executables;
                    int identities=paths.Count+(app.PackageSid==null?0:1)+(app.ServiceName==null?0:1);
                    bool group=identities>1,open=expanded.Contains(app.Id);
                    string key=app.Id.ToString("D");
                    string marker=identities==0?"    ":open?"▾  ":"▸  ";
                    var root=AddAppRow(marker+app.Name+(group?"（组）":"")+(state.Length==0?"":"  ·  "+state),
                        new AppRow{Owner=app.Id,Key=key,IsRoot=true,CanExpand=identities>0});
                    root.ForeColor=NameColor(app);if(group)root.Font=groupFont;
                    if(app.Id==selected)rootPick=root;
                    if(!open)continue;
                    foreach(string path in paths.OrderBy(p=>p,StringComparer.OrdinalIgnoreCase))
                    {
                        string fileState=FileState(path);
                        AddAppRow("        "+Path.GetFileName(path)+(fileState.Length==0?"":"  ·  "+fileState),
                            new AppRow{Owner=app.Id,Path=path,Key=key+"|"+path}).ToolTipText=path;
                    }
                    string identity=app.PackageSid!=null?"软件包 · "+app.DiscoveryKey:app.ServiceName!=null?"系统服务 · "+app.ServiceName:null;
                    if(identities>0)AddAppRow("        "+(identity!=null && !group?identity:"未细分流量"),
                        new AppRow{Owner=app.Id,Residual=true,Key=key+"|residual"}).ToolTipText="已计入应用总量，无法分到当前列表中的独立 EXE。";
                }
                if(category.SelectedIndex==0 && String.IsNullOrWhiteSpace(search.Text))
                    AddAppRow("无法归属的进程流量",new AppRow{Key="unknown"});
                var items=applications.Items.Cast<ListViewItem>();
                var pick=items.FirstOrDefault(i=>String.Equals(((AppRow)i.Tag).Key,selection,StringComparison.OrdinalIgnoreCase))??rootPick??items.FirstOrDefault();
                if(pick!=null){pick.Selected=true;pick.Focused=true;}
                top=items.FirstOrDefault(i=>String.Equals(((AppRow)i.Tag).Key,topKey,StringComparison.OrdinalIgnoreCase));
                if(top!=null)applications.TopItem=top;
            }finally{applications.EndUpdate();rebuilding=false;}
            UpdateListTraffic();ShowSelection();
        }
        private void ShowSelection()
        {
            var app=SelectedApp();var row=SelectedRow();bool unknown=row!=null && row.Owner==Guid.Empty;
            name.Text=app==null?(unknown?"无法归属的进程流量":"选择应用"):app.Name;
            sub.Text=app==null?"":(app.SystemComponent?"Windows 系统组件":"普通应用")+"   ·   "+
                (app.SavedSetting(catalog.Mode)==null?"使用模式默认值":"已单独配置")+"   ·   "+Program.AccessText(app.EffectiveSetting(catalog.Mode).Access);
            savePolicy.Enabled=access.Enabled=app!=null;
            if(app!=null)
            {
                var setting=app.EffectiveSetting(catalog.Mode);access.SelectedIndex=(int)setting.Access;vpn.Checked=setting.IncludeVpn;
                vpn.Enabled=setting.Access==Access.LanOnly;
                var lines=new List<string>();
                string[] warning;if(risks.TryGetValue(app.Id,out warning))lines.AddRange(warning);
                if(applied==null)lines.Add("尚无系统策略读回记录。");
                else lines.Add("最近一次系统核对详见“设置与诊断”。实际通断取决于活动配置文件、其他规则及网络。");
                if(Presence(app)!="")lines.Add(Presence(app));
                if(app.ServiceName!=null)lines.Add("服务身份  "+app.ServiceName);
                if(app.PackageSid!=null)lines.Add("软件包身份  "+app.DiscoveryKey+"\r\n"+app.PackageSid);
                lines.AddRange(app.Executables.Select(p=>p+(FileState(p).Length>0?"   ["+FileState(p)+"]":"")));
                if(setting.Access==Access.Block)lines.Add("IPv6、UDP 和无法核对归属的已有连接，断开状态无法确认。");
                detail.Text=String.Join("\r\n",lines);detail.ForeColor=risks.ContainsKey(app.Id)?Dialogs.Red:Dialogs.Ink;
            }
            else {vpn.Enabled=false;detail.Text=unknown?"此处汇总无法可靠识别进程归属的流量，包括部分共享宿主进程。":"";detail.ForeColor=Dialogs.Ink;}
            UpdateMetrics();
        }
        private static string Bytes(long bytes)
        {
            string[] unit={"B","KiB","MiB","GiB","TiB"};double n=bytes;int i=0;while(n>=1024 && i<unit.Length-1){n/=1024;i++;}
            return n.ToString(i==0?"0":"0.##")+" "+unit[i];
        }
        private bool TrafficAvailable {get{return snapshot!=null && snapshot.Trace!=null && snapshot.Trace.StartsWith("ETW 正在",StringComparison.Ordinal) && sampledMinutes==Minutes;}}
        private AppTraffic AppSample(Guid id)
        {
            AppTraffic data;
            return snapshot.Traffic!=null && snapshot.Traffic.TryGetValue(id.ToString("D"),out data)?data:new AppTraffic();
        }
        private AppTraffic RowSample(AppRow row)
        {
            if(row.Path==null && !row.Residual)return AppSample(row.Owner);
            if(snapshot.ComponentTraffic==null)return null;
            Dictionary<string,AppTraffic> files;
            snapshot.ComponentTraffic.TryGetValue(row.Owner.ToString("D"),out files);
            AppTraffic value;
            if(row.Path!=null)return files!=null && files.TryGetValue(row.Path.ToUpperInvariant(),out value)?value:new AppTraffic();
            var shown=new AppTraffic();
            if(files!=null)foreach(string path in catalog.Get(row.Owner).Executables)
                if(files.TryGetValue(path.ToUpperInvariant(),out value))shown.Add(value);
            return AppSample(row.Owner).Except(shown);
        }
        private void UpdateListTraffic()
        {
            foreach(ListViewItem item in applications.Items)
            {
                var row=(AppRow)item.Tag;
                if(row.IsRoot)item.ForeColor=NameColor(catalog.Get(row.Owner));
                var sample=TrafficAvailable && row.Owner!=Guid.Empty?RowSample(row):null;
                var values=new[]{"—","—","—","—"};
                if(sample!=null){
                    var speed=sample.BytesInLastCompleteSecond.Internet;var total=sample.WindowBytes.Internet;
                    values=new[]{Bytes(speed.Upload)+"/s",Bytes(speed.Download)+"/s",Bytes(total.Upload),Bytes(total.Download)};
                }
                for(int i=0;i<values.Length;i++)if(item.SubItems[i+1].Text!=values[i])item.SubItems[i+1].Text=values[i];
            }
        }
        private void UpdateMetrics()
        {
            if(metrics.Columns.Count==0)return;
            bool available=TrafficAvailable && SelectedRow()!=null;
            var data=available?AppSample(SelectedId()):new AppTraffic();
            BytePair[] totals={data.WindowBytes.Internet,data.WindowBytes.LocalNetwork,data.WindowBytes.Unclassified};
            BytePair[] speed={data.BytesInLastCompleteSecond.Internet,data.BytesInLastCompleteSecond.LocalNetwork,data.BytesInLastCompleteSecond.Unclassified};
            metrics.BeginUpdate();metrics.Items.Clear();string[] names={"互联网","局域网","无法识别"};
            for(int i=0;i<3;i++){var row=new ListViewItem(names[i]);row.SubItems.AddRange(available?
                new[]{Bytes(speed[i].Upload),Bytes(speed[i].Download),Bytes(totals[i].Upload),Bytes(totals[i].Download)}:new[]{"—","—","—","—"});metrics.Items.Add(row);}
            metrics.EndUpdate();modeHint.Text=available?"速度取上一完整秒":"等待可用采集数据";
        }
        private void BindOwners()
        {
            pendingPath=null;candidateOwner.Items.Clear();if(pending.SelectedItems.Count!=1)return;
            var c=(Candidate)pending.SelectedItems[0].Tag;pendingPath=c.Path;
            foreach(var app in catalog.Entries.Where(a=>c.Owners.Contains(a.Id)))candidateOwner.Items.Add(new OwnerChoice{App=app});
            if(candidateOwner.Items.Count>0)candidateOwner.SelectedIndex=0;
        }
        private void SetCandidates()
        {
            string path=pendingPath;pending.BeginUpdate();pending.Items.Clear();
            foreach(var c in candidates)
            {
                var item=new ListViewItem(c.Path){Tag=c};item.SubItems.Add(c.Reason);item.SubItems.Add(String.Join("、",catalog.Entries.Where(a=>c.Owners.Contains(a.Id)).Select(a=>a.Name)));
                pending.Items.Add(item);if(String.Equals(path,c.Path,StringComparison.OrdinalIgnoreCase))item.Selected=true;
            }
            pending.EndUpdate();BindOwners();tabs.TabPages[1].Text="待确认组件 ("+candidates.Length+")";
        }
        internal void UpdateDisplay(PolicyCatalog next,string version,MonitorSnapshot live,string error,int sampleMinutes)
        {
            if(working || dragging)return;snapshot=live;catalog=next;sampledMinutes=sampleMinutes;
            string readTime=Product.Read("LastApplyUtc")??"";string token=version+"|"+readTime;
            if(rendered!=token)
            {
                rendered=token;fileStates.Clear();
                applied=PolicyOperations.ReadJson<FirewallResult>("LastApply",null);
                candidates=PolicyOperations.ReadJson("Candidates",new Candidate[0]).Where(c=>!catalog.ManualPaths.Contains(c.Path)).ToArray();
                string[] keys=PolicyOperations.ReadJson<string[]>("InstalledKeys",null);installed=keys==null?null:new HashSet<string>(keys,StringComparer.OrdinalIgnoreCase);
                discoveryErrors=PolicyOperations.ReadJson("ScanErrors",new string[0]);
                risks.Clear();foreach(var app in catalog.Entries){var list=PolicyOperations.Risks(app,applied,catalog.Mode);if(list.Length>0)risks[app.Id]=list;}
                UpdateModeLabels();
                notifications.Checked=catalog.NotificationsEnabled;openOnLogon.Checked=catalog.OpenAtLogon;
                using(var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Product.Service))
                    autoService.Checked=key!=null && Convert.ToInt32(key.GetValue("Start",3))==2;
                vpnList.Items.Clear();foreach(var n in catalog.ConfirmedVpnNetworks){var row=new ListViewItem(n.AdapterId.ToString("D")){Tag=n};row.SubItems.Add(n.Prefix);vpnList.Items.Add(row);}
                Guid id=InitialSelection!=Guid.Empty?InitialSelection:SelectedId();InitialSelection=Guid.Empty;BuildList(id);SetCandidates();
            }
            else {UpdateListTraffic();UpdateMetrics();}
            string firewall;
            try{using(var service=new ServiceController("MpsSvc"))firewall=service.Status==ServiceControllerStatus.Running?"正在运行":"未运行，请在系统服务中启动 Windows Defender 防火墙。";}
            catch(Exception e){firewall="无法查询 · "+e.Message;}
            string status=live==null?"后台未连接 · "+error:live.Discovery+"   |   "+live.Trace;
            TextStatus(status);
            var lines=new List<string>{"Windows Defender 防火墙 · "+firewall,"后台 · "+(live==null?"未连接，实时流量和提醒不可用":live.Discovery),
                "采集 · "+(live==null?"不可用":live.Trace),"首次连接提醒 · "+(live==null?"不可用":live.Alerts),
                "采集开始 · "+(live==null?"—":LocalTime(live.Started)),"上次策略读回 · "+LocalTime(readTime)};
            if(Product.Read("Pending")=="1")lines.Add("本次写入尚未完成，当前效果待核对。");
            if(applied!=null)lines.Add(applied.Ok?"上次已完成系统规则读回。":"上次核对存在未完成项。");
            if(applied!=null){lines.AddRange(applied.Messages??new string[0]);lines.Add("仍存在的外部允许规则 · "+(applied.Conflicts??new Conflict[0]).Length);}
            if(live!=null){lines.Add(live.Policy);if(!String.IsNullOrEmpty(live.Closure))lines.Add(live.Closure);}
            lines.AddRange(discoveryErrors);string cleanup=Product.Read("LastCleanup");if(cleanup!=null)lines.Add("上次卸载清理 · "+cleanup);
            string report=String.Join("\r\n",lines.Where(s=>!String.IsNullOrEmpty(s)));if(systemStatus.Text!=report)systemStatus.Text=report;
        }
        private static string LocalTime(string text){DateTime utc;return DateTime.TryParse(text,null,System.Globalization.DateTimeStyles.RoundtripKind,out utc)?utc.ToLocalTime().ToString("G"):"尚无记录";}
        public void ReadError(string info){TextStatus("读取失败 · "+info);}
        private void TextStatus(string value){if(lastFooter!=value){lastFooter=value;footer.Text=value;tips.SetToolTip(footer,value);}}
        private bool Admin()
        {
            if(working)return false;if(Product.Elevated)return true;
            Program.Elevate("--manage "+SelectedId());return false;
        }
        private async Task Run(string label,Action action)
        {
            if(working)return;working=true;tabs.Enabled=false;switchButton.Enabled=false;UseWaitCursor=true;TextStatus(label);
            try{await Task.Run(action);rendered="?";TextStatus("操作已完成，正在读取结果");}
            catch(Exception e){Program.Notice(e.Message);TextStatus(e.Message);}
            finally{if(!IsDisposed){UseWaitCursor=false;tabs.Enabled=true;switchButton.Enabled=true;}working=false;}
        }
        private async Task Change(Action<PolicyCatalog> edit,bool apply,Conflict[] approvals,Guid close)
        {
            if(!Admin())return;ListMode expected=catalog.Mode;FirewallResult result=null;
            await Run("正在保存并核对系统状态…",delegate{
                using(Product.Lock()){
                    var latest=Product.Load();if(latest.Mode!=expected)throw new InvalidOperationException("另一窗口已改变模式，请按当前模式重新操作。");
                    edit(latest);
                    if(apply)result=PolicyOperations.ApplyLocked(latest,approvals);else Product.Save(latest);
                    if(close!=Guid.Empty)Product.Write("CloseRequest",close.ToString("D"));
                }
            });
            if(result!=null && !result.Ok && !IsDisposed)Program.Notice("设置已保存，系统核对存在未完成项。\r\n"+String.Join("\r\n",result.Messages.Take(6)));
        }
        private async Task ChangeMode(bool retry)
        {
            if(!Admin())return;
            ListMode target=retry?catalog.Mode:OtherMode(catalog.Mode);
            Conflict[] approvals=null;
            if(target==ListMode.Whitelist)
            {
                if(!retry && !Program.Confirm("切换为“默认阻止”后，未单独设置的应用将无法联网，系统组件也适用。现有允许规则可能影响实际结果。\r\n\r\n继续检查现有规则并切换？"))return;
                var proposed=PolicyCatalog.Import(catalog.Export());proposed.SwitchMode(target);FirewallResult preview=null;
                await Run("正在读取三种网络配置及现有允许规则…",delegate{
                    try{preview=WindowsWorker.Policy("Preview",proposed,null);}
                    catch(Exception e){preview=new FirewallResult{GlobalRisk=true,Messages=new[]{e.Message}};}
                });
                if(preview==null || IsDisposed)return;bool proceed;approvals=Dialogs.Conflicts(preview,out proceed);if(!proceed)return;
            }
            await Change(delegate(PolicyCatalog c){Product.Write("CleanupPending",null);if(c.Mode!=target)Product.Write("ModeSinceUtc",DateTime.UtcNow.ToString("o"));c.SwitchMode(target);},true,approvals,Guid.Empty);
        }
        private async void SavePolicy(object sender,EventArgs e)
        {
            if(!Admin())return;var app=SelectedApp();if(app==null || access.SelectedIndex<0)return;Access value=(Access)access.SelectedIndex;
            if(!Dialogs.ValidTarget(app,value))return;
            if(value!=Access.Allow && (app.SystemComponent || app.Executables.Any(Inventory.InWindows)) && !Program.Confirm("限制 "+app.Name+" 可能影响 Windows 登录、更新或网络服务。继续应用此设置？"))return;
            bool include=value==Access.LanOnly && vpn.Checked;
            await Change(c=>c.Configure(app.Id,value,include),true,null,value==Access.Block?app.Id:Guid.Empty);
        }
        private async void AddExe(object sender,EventArgs e)
        {
            if(!Admin())return;
            using(var dialog=new OpenFileDialog{Filter="Windows 程序 (*.exe)|*.exe",CheckFileExists=true,Multiselect=false})
            {
                if(dialog.ShowDialog(this)!=DialogResult.OK)return;string path=dialog.FileName;
                if(!Inventory.IsLocalExe(path)){Program.Notice("请选择本机磁盘上的 EXE。");return;}
                var target=SelectedApp();int choice=target==null?0:Dialogs.Choose("添加 EXE",path,"作为独立应用","归入 "+target.Name);
                if(choice<0)return;
                if((Inventory.SharedHost(path)||Inventory.InWindows(path)||catalog.FindPath(path)!=null) && !Program.Confirm("此路径属于 Windows、共享宿主或已登记应用。针对该路径的设置可能影响其他使用方。\r\n"+path))return;
                await Change(delegate(PolicyCatalog c){
                    var existing=c.FindPath(path);if(choice==0 && existing!=null){c.Split(existing.Id,path);return;}
                    var dest=choice==0?c.Register("manual:"+Guid.NewGuid(),Path.GetFileNameWithoutExtension(path),Inventory.InWindows(path),null,null):c.Get(target.Id);
                    if(existing!=null)c.Move(existing.Id,dest.Id,path);else c.Attach(dest.Id,path);c.ManualPaths.Add(path);
                },true,null,Guid.Empty);
            }
        }
        private async void MoveDropped(object sender,DragEventArgs e)
        {
            var c=e.Data.GetData(typeof(ComponentRef)) as ComponentRef;if(c==null || !Admin())return;
            Point point=applications.PointToClient(new Point(e.X,e.Y));
            var dest=applications.GetItemAt(point.X,point.Y);
            Guid target=dest==null?Guid.Empty:((AppRow)dest.Tag).Owner;
            if(target==c.Owner)return;
            if(target!=Guid.Empty && !Program.Confirm("将 "+Path.GetFileName(c.Path)+" 归入 "+catalog.Get(target).Name+"？此组件将使用目标应用的设置。"))return;
            await Change(delegate(PolicyCatalog model){if(target==Guid.Empty)model.Split(c.Owner,c.Path);else model.Move(c.Owner,target,c.Path);},true,null,Guid.Empty);
        }
        private async void SplitSelected(object sender,EventArgs e)
        {
            var c=SelectedRow();
            if(c==null || c.Path==null){Program.Notice("先展开应用并选择一个 EXE 组件。");return;}
            await Change(model=>model.Split(c.Owner,c.Path),true,null,Guid.Empty);
        }
        private async void DeleteApp(object sender,EventArgs e)
        {
            var app=SelectedApp();if(app==null || !Admin())return;
            if(!Program.Confirm("删除 "+app.Name+" 的登记、两个模式的设置及本工具的对应规则？磁盘中的文件会保留。"))return;
            await Change(c=>c.Delete(app.Id),true,null,Guid.Empty);
        }
        private async void AcceptCandidate(object sender,EventArgs e)
        {
            var owner=candidateOwner.SelectedItem as OwnerChoice;
            if(owner==null||pending.SelectedItems.Count!=1||!Admin())return;
            var candidate=(Candidate)pending.SelectedItems[0].Tag;
            if(!Program.Confirm("将此 EXE 的规则归入 "+owner.App.Name+"。可能同时影响以下应用或共享宿主。\r\n"+
                pending.SelectedItems[0].SubItems[2].Text+"\r\n"+candidate.Path))return;
            await Change(delegate(PolicyCatalog c){
                var current=c.FindPath(candidate.Path);if(current==null)c.Attach(owner.App.Id,candidate.Path);else c.Move(current.Id,owner.App.Id,candidate.Path);
                c.ManualPaths.Add(candidate.Path);
            },true,null,Guid.Empty);
        }
        private async void IgnoreCandidate(object sender,EventArgs e)
        {string path=pendingPath;if(path!=null)await Change(c=>c.ManualPaths.Add(path),false,null,Guid.Empty);}
        private async void AddVpn(object sender,EventArgs e)
        {
            var link=adapters.SelectedItem as NetworkRoutes.Link;string range=prefix.Text.Trim();
            if(link==null){Program.Notice("请选择当前连接的 VPN 网卡。");return;}
            if(!Admin() || !Program.Confirm("确认 "+range+" 是 "+link.Alias+" 上的 VPN 内网？此范围仅供当前模式中开启 VPN 的应用使用。"))return;
            await Change(c=>c.ConfirmVpnNetwork(link.Id,range),true,null,Guid.Empty);
        }
        private async void RemoveVpn(object sender,EventArgs e)
        {if(vpnList.SelectedItems.Count==1){var n=(VpnNetwork)vpnList.SelectedItems[0].Tag;await Change(c=>c.ForgetVpnNetwork(n.AdapterId,n.Prefix),true,null,Guid.Empty);}}
        private async void SaveOptions(object sender,EventArgs e)
        {
            if(!Admin())return;bool remind=notifications.Checked,open=openOnLogon.Checked,automatic=autoService.Checked;
            await Change(delegate(PolicyCatalog c){
                using(var proc=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe"),"config "+Product.Service+" start= "+(automatic?"auto":"demand"))
                    {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true})){
                    string report=proc.StandardOutput.ReadToEnd();proc.WaitForExit();if(proc.ExitCode!=0)throw new InvalidOperationException("后台启动设置失败 · "+report);}
                c.NotificationsEnabled=remind;c.OpenAtLogon=open;
            },false,null,Guid.Empty);
        }
        private async void StartBackend(object sender,EventArgs e)
        {if(Admin())await Run("正在启动本工具的后台服务…",delegate{using(var s=new ServiceController(Product.Service)){if(s.Status==ServiceControllerStatus.Stopped)s.Start();s.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(25));}});}
        private async void Rescan(object sender,EventArgs e)
        {if(Admin())await Run("正在提交重新扫描请求…",delegate{Product.Write("RefreshInventory",DateTime.UtcNow.Ticks.ToString());});}
        internal static void Smoke()
        {
            using(var form=new MainForm(true))
            {
                form.ShowInTaskbar=false;form.Opacity=0;form.Show();
                var model=new PolicyCatalog();var app=model.Create("界面测试");
                if(form.mode.Text!="应用联网：默认允许" || form.switchButton.Text!="切换为默认阻止")
                    throw new InvalidDataException("默认允许模式文案不正确");
                form.catalog=model;model.SwitchMode(ListMode.Whitelist);form.UpdateModeLabels();
                if(form.mode.Text!="应用联网：默认阻止" || form.switchButton.Text!="切换为默认允许")
                    throw new InvalidDataException("默认阻止模式文案不正确");
                model.SwitchMode(ListMode.Blacklist);form.UpdateModeLabels();
                string helper=@"C:\missing\helper.exe",main=@"C:\missing\main.exe";
                model.Attach(app.Id,helper);model.Attach(app.Id,main);
                var total=new AppTraffic{WindowBytes=new TrafficTotals{Internet=new BytePair{Upload=100,Download=60}}};
                var first=new AppTraffic{WindowBytes=new TrafficTotals{Internet=new BytePair{Upload=75,Download=40}}};
                var second=new AppTraffic{WindowBytes=new TrafficTotals{Internet=new BytePair{Upload=20,Download=20}}};
                string id=app.Id.ToString("D");
                form.catalog=model;form.sampledMinutes=30;
                form.snapshot=new MonitorSnapshot{Trace="ETW 正在测试",Traffic=new Dictionary<string,AppTraffic>{{id,total}},
                    ComponentTraffic=new Dictionary<string,Dictionary<string,AppTraffic>>{{id,new Dictionary<string,AppTraffic>{{helper.ToUpperInvariant(),first},{main.ToUpperInvariant(),second}}}}};
                form.BuildList(app.Id);form.search.Text="helper";
                var list=form.applications;var root=list.Items[0];
                if(list.Items.Count!=1 || list.Columns.Count!=5 || !root.Font.Bold || root.SubItems[3].Text!="100 B" ||
                    form.SelectedId()!=app.Id || form.name.Text!=app.Name || form.metrics.Items.Count!=3)throw new InvalidDataException("组行、应用选择或流量视图自检失败");
                form.ToggleGroup((AppRow)root.Tag);
                if(list.Items.Count!=4 || list.Items[1].SubItems[3].Text!="75 B" || list.Items[2].SubItems[3].Text!="20 B" ||
                    list.Items[3].SubItems[3].Text!="5 B" || list.Items[0].SubItems[3].Text!="100 B")throw new InvalidDataException("组件和组汇总不一致");
                var selected=list.Items[1];selected.Selected=true;
                first.BytesInLastCompleteSecond.Internet.Upload=3;
                form.UpdateListTraffic();
                if(!selected.Selected || selected.SubItems[1].Text!="3 B/s")throw new InvalidDataException("刷新改变了选择或没有更新速度");
                form.minutes.Value=60;
                if(!selected.Selected || selected.SubItems[3].Text!="—" || !list.Columns[3].Text.Contains("60"))throw new InvalidDataException("统计窗口切换自检失败");
                for(int i=0;i<form.tabs.TabCount;i++){form.tabs.SelectedIndex=i;form.PerformLayout();Application.DoEvents();}
                if(form.tabs.TabCount!=3 || form.access.Items.Count!=3)throw new InvalidDataException("设置或模式选项缺失");
                form.Close();
            }
        }
        protected override void Dispose(bool disposing){base.Dispose(disposing);if(disposing){tips.Dispose();groupFont.Dispose();}}
    }
}
