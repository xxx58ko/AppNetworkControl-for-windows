using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace AppNetworkControl
{
    internal static class Program
    {
        internal const string ProductCode="{B513088F-6CAB-42A2-BCD3-CB7F47670744}";
        internal static string InstalledExe {get{return Path.Combine(Product.InstallDirectory,"AppNet.exe");}}
        internal static string AccessText(Access value){return value==Access.Allow?"允许联网":value==Access.LanOnly?"仅允许局域网":"禁止联网";}
        internal static string ModeText(ListMode value){return value==ListMode.Whitelist?"默认阻止":"默认允许";}
        internal static void Notice(string text){MessageBox.Show(text,Product.Title,MessageBoxButtons.OK,MessageBoxIcon.Information);}
        internal static bool Confirm(string text)
        {return MessageBox.Show(text,Product.Title,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.OK;}
        internal static bool Elevate(string args)
        {
            try
            {
                if(!File.Exists(InstalledExe))throw new FileNotFoundException("请先安装本程序，再以管理员身份管理整机设置。");
                Process.Start(new ProcessStartInfo(InstalledExe,args){UseShellExecute=true,Verb="runas",WorkingDirectory=Product.InstallDirectory});return true;
            }
            catch(Win32Exception e){Notice(e.NativeErrorCode==1223?"已取消管理员授权，本次操作未提交。":e.Message);}
            catch(Exception e){Notice(e.Message);}return false;
        }
        internal static void Uninstall()
        {
            if(!Product.Elevated){Elevate("--uninstall");return;}
            int choice=Dialogs.Choose("卸载应用联网管控","清理会撤销本工具规则，并尝试恢复原来的全局出站设置和临时禁用的规则。"+
                "\r\n\r\n保留后，规则和全局默认阻止可能在卸载后继续影响这台电脑。重新安装可继续管理。","清理规则并卸载","保留规则并卸载");
            if(choice<0)return;
            Product.Write("UninstallUiUtc",DateTime.UtcNow.ToString("o"));
            Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
                "/x "+ProductCode+" ANC_RULES="+(choice==0?"CLEAN":"KEEP")+" /qf /norestart"){UseShellExecute=false});
            Application.Exit();
        }
        private static int Clean()
        {
            if(!Product.Elevated || !String.Equals(Path.GetFullPath(Application.ExecutablePath),InstalledExe,StringComparison.OrdinalIgnoreCase))return 5;
            try
            {
                using(Product.Lock())
                {
                    Product.Write("CleanupPending","1");
                    string journal=Product.Read("Recovery");
                    if(!String.IsNullOrEmpty(journal))
                    {
                        var state=Product.Json().Deserialize<CleanupJournal>(journal);
                        if(state==null || state.Schema!=1 || state.Owned==null || state.Leases==null)throw new InvalidDataException("无法读取原有的防火墙恢复记录。");
                        if(state.Owned.Count+state.Leases.Count!=0)
                        {
                            var result=WindowsWorker.Policy("Clean",new PolicyCatalog(),null);
                            if(!result.Ok){Product.Write("LastCleanup",String.Join("\r\n",result.Messages));return 1;}
                        }
                    }
                    Product.Write("LastCleanup","已完成清理 "+DateTime.Now.ToString("G"));
                    foreach(string name in new[]{"Catalog","Revision","Candidates","InstalledKeys","ScanErrors","LastApply","LastApplyUtc","AppliedPlan",
                        "Pending","Recovery","CloseRequest","RefreshInventory","ServiceError","ModeSinceUtc","CleanupPending","InstallationRoots","RuntimeCandidates","UninstallUiUtc","DeliveredAlerts"})Product.Write(name,null);
                }
                return 0;
            }catch(Exception e){try{Product.Write("LastCleanup",e.ToString());}catch{}return 1;}
        }
        private sealed class CleanupJournal
        {
            public int Schema {get;set;}
            public Dictionary<string,object> Owned {get;set;}
            public Dictionary<string,object> Leases {get;set;}
        }
        private static int Decide(Guid id,Access access)
        {
            if(!Product.Elevated)return Elevate("--decide "+id.ToString("D")+" "+access)?0:1;
            PolicyCatalog catalog=Product.Load();
            var app=catalog.Entries.FirstOrDefault(a=>a.Id==id);
            if(app==null || catalog.Mode!=ListMode.Whitelist || app.SavedSetting(catalog.Mode)!=null){Notice("此提醒已失效或已被处理。");return 1;}
            if(!Dialogs.ValidTarget(app,access))return 1;
            if(!Confirm("将 "+app.Name+" 在“默认阻止”模式下的设置改为“"+AccessText(access)+"”。"+
                (app.SystemComponent || app.Executables.Any(Inventory.InWindows)?"\r\n此条目含系统组件，限制后可能影响登录、更新和其他服务。":"")))return 1;
            using(Product.Lock())
            {
                catalog=Product.Load();
                if(catalog.Mode!=ListMode.Whitelist || catalog.Get(id).SavedSetting(catalog.Mode)!=null)throw new InvalidOperationException("模式或配置已经改变，请刷新。");
                catalog.Configure(id,access,false);
                var r=PolicyOperations.ApplyLocked(catalog,null);
                if(access==Access.Block)Product.Write("CloseRequest",id.ToString("D"));
                if(!r.Ok)Notice("已保存设置，请查看策略状态。\r\n"+String.Join("\r\n",r.Messages));
            }
            return 0;
        }
        [STAThread] public static int Main(string[] args)
        {
            if(args.Length==1 && args[0]=="--cleanup")return Clean();
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            try
            {
                if(args.Length==1 && args[0]=="--uninstall"){Uninstall();return 0;}
                if(args.Length==1 && args[0]=="--ui-smoke"){MainForm.Smoke();return 0;}
                Guid id;Access access;
                if(args.Length==3 && args[0]=="--decide" && Guid.TryParse(args[1],out id) &&
                    Enum.TryParse(args[2],false,out access) && Enum.IsDefined(typeof(Access),access))return Decide(id,access);
                bool tray=args.Length==1 && args[0]=="--tray";
                bool manager=args.Length>=1 && args[0]=="--manage";
                if(args.Length!=0 && !tray && !manager)return 2;
                Guid selected=Guid.Empty;
                if(manager && args.Length==2 && !Guid.TryParse(args[1],out selected))return 2;
                if(manager && !Product.Elevated)return Elevate("--manage "+selected)?0:1;
                using(var context=new DesktopContext(tray,selected))Application.Run(context);
                return 0;
            }catch(Exception e){if(args.Contains("--ui-smoke")){Console.Error.WriteLine(e);return 1;}Notice(e.Message);return 1;}
        }
    }

    internal sealed class DesktopContext : ApplicationContext
    {
        private readonly NotifyIcon icon;
        private readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer { Interval=1100 };
        private readonly Mutex session;
        private readonly bool alertOwner;
        private bool busy,quitting,showing;
        private readonly DateTime opened=DateTime.UtcNow;
        private string revision="#";
        private PolicyCatalog catalog=new PolicyCatalog();
        private readonly HashSet<Guid> seen=new HashSet<Guid>();
        private MainForm form;
        internal DesktopContext(bool tray,Guid selected)
        {
            bool first;
            // Non-elevated tray owns durable per-user notification history. Multiple management windows can coexist.
            session=new Mutex(false,@"Local\AppNetworkControl.Notifications."+WindowsIdentity.GetCurrent().User.Value,out first);
            try{alertOwner=session.WaitOne(0);}catch(AbandonedMutexException){alertOwner=true;}
            icon=new NotifyIcon {Icon=SystemIcons.Shield,Text=Product.Title,Visible=alertOwner};
            var menu=new ContextMenuStrip();menu.Items.Add("打开应用联网管控",null,delegate{ShowMain(Guid.Empty);});
            menu.Items.Add("退出本账户托盘",null,delegate{Shutdown();});icon.ContextMenuStrip=menu;
            icon.DoubleClick+=delegate{ShowMain(Guid.Empty);};
            timer.Tick+=async delegate{await Poll();};
            if(tray && !alertOwner){timer.Interval=10;timer.Tick+=delegate{Shutdown();};}
            else if(!tray || Product.Load().OpenAtLogon)ShowMain(selected);
            timer.Start();
        }
        private void ShowMain(Guid id)
        {
            if(form==null || form.IsDisposed)
            {
                form=new MainForm(false);form.InitialSelection=id;
                form.FormClosed+=delegate{form=null;if(!alertOwner)Shutdown();};
            }
            form.Show();if(form.WindowState==FormWindowState.Minimized)form.WindowState=FormWindowState.Normal;form.Activate();
        }
        private async Task Poll()
        {
            if(busy || quitting)return;busy=true;
            try
            {
                DateTime removing;
                if(DateTime.TryParse(Product.Read("UninstallUiUtc"),null,System.Globalization.DateTimeStyles.RoundtripKind,out removing) &&
                    removing.ToUniversalTime()>=opened){Shutdown();return;}
                bool visible=form!=null && !form.IsDisposed;
                int minutes=visible?form.Minutes:30;
                string version=Product.Read("Revision")??"";
                if(version!=revision){catalog=Product.Load();revision=version;}
                MonitorSnapshot sample=null;string error=null;
                bool offer=alertOwner && !showing && catalog.Mode==ListMode.Whitelist && catalog.NotificationsEnabled && InteractiveSession();
                try{sample=await Task.Run(()=>offer?MonitorPipe.ReadForTray(minutes,QueueAlert):MonitorPipe.Read(minutes));}catch(Exception e){error=e.Message;}
                if(quitting)return;
                if(form!=null && !form.IsDisposed)form.UpdateDisplay(catalog,revision,sample,error,minutes);
                if(offer)ShowAlert();
            }catch(Exception e){if(form!=null && !form.IsDisposed)form.ReadError(e.Message);}
            finally{busy=false;}
        }
        [DllImport("wtsapi32.dll",ExactSpelling=true)]
        private static extern bool WTSQuerySessionInformationW(IntPtr server,int session,int field,out IntPtr buffer,out int bytes);
        [DllImport("wtsapi32.dll")]private static extern void WTSFreeMemory(IntPtr buffer);
        [DllImport("kernel32.dll")]private static extern uint WTSGetActiveConsoleSessionId();
        private static bool InteractiveSession()
        {
            IntPtr result;int bytes;
            if(WTSQuerySessionInformationW(IntPtr.Zero,-1,8,out result,out bytes))
            {
                try{return bytes>=4 && result!=IntPtr.Zero && Marshal.ReadInt32(result)==0;}
                finally{if(result!=IntPtr.Zero)WTSFreeMemory(result);}
            }
            using(var process=Process.GetCurrentProcess())return WTSGetActiveConsoleSessionId()==(uint)process.SessionId;
        }
        private const string Inbox=@"Software\AppNetworkControlDesktop\Inbox";
        private static bool QueueAlert(Guid id)
        {
            using(var queue=Registry.CurrentUser.CreateSubKey(Inbox))
            {queue.SetValue(id.ToString("N"),1,RegistryValueKind.DWord);queue.Flush();return true;}
        }
        private void ShowAlert()
        {
            using(var inbox=Registry.CurrentUser.OpenSubKey(Inbox,true))
            {
            if(inbox==null)return;
            foreach(string key in inbox.GetValueNames())
            {
                Guid id;if(!Guid.TryParseExact(key,"N",out id))continue;
                var app=catalog.Entries.FirstOrDefault(a=>a.Id==id);
                if(app==null)continue;
                if(app.SavedSetting(catalog.Mode)!=null || seen.Contains(id)){inbox.DeleteValue(key,false);continue;}
                using(var reg=Registry.CurrentUser.CreateSubKey(@"Software\AppNetworkControlDesktop\Seen"))
                {
                    if(reg.GetValue(key)!=null){inbox.DeleteValue(key,false);continue;}
                    reg.SetValue(key,1,RegistryValueKind.DWord);reg.Flush();
                }
                inbox.DeleteValue(key,false);seen.Add(id);
                showing=true;
                try
                {
                    int choice=Dialogs.Choose("首次出站连接",app.Name+"\r\n\r\n后台观察到此应用尝试出站连接。当前模式为“默认阻止”。现有允许规则可能影响实际结果。关闭窗口会保留当前设置。",
                        "允许联网","仅允许局域网","继续禁止");
                    if(choice>=0)Program.Elevate("--decide "+id+" "+(choice==0?Access.Allow:choice==1?Access.LanOnly:Access.Block));
                }finally{showing=false;}break;
            }
            }
        }
        private void Shutdown(){if(quitting)return;quitting=true;timer.Stop();if(form!=null && !form.IsDisposed)form.Close();ExitThread();}
        protected override void Dispose(bool disposing)
        {
            if(disposing){quitting=true;timer.Dispose();icon.Visible=false;icon.Dispose();if(alertOwner)session.ReleaseMutex();session.Dispose();}
            base.Dispose(disposing);
        }
    }
}
