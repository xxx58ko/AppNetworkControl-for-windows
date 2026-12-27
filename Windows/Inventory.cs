using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AppNetworkControl
{
    public sealed class FoundApp
    {
        public string Key, Title, Sid, Service, Root, Registration;
        public bool System;
        public HashSet<string> Certain = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Possible = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
    public sealed class Candidate
    {
        public string Path, Reason;
        public Guid[] Owners;
        public bool FromRuntime;
    }
    public sealed class PackageRow { public string Family, Title; public bool System; }
    public sealed class InstallationRoot { public string Directory; public Guid Owner; }
    public sealed class Inventory
    {
        public readonly List<FoundApp> Apps = new List<FoundApp>();
        public readonly List<string> Errors = new List<string>();
        private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        private static readonly char[] Wild = "*?<>|".ToCharArray();
        public static bool IsLocalExe(string path)
        {
            return !String.IsNullOrWhiteSpace(path) && path.Length > 3 && Char.IsLetter(path[0]) && path[1] == ':' &&
                path[2] == '\\' && path.IndexOfAny(Wild) < 0 && path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase);
        }
        public static bool InWindows(string path) { return path != null && path.StartsWith(Windows,StringComparison.OrdinalIgnoreCase); }
        public static bool SharedHost(string path)
        {
            return InWindows(path) && new[] {"svchost.exe","rundll32.exe","dllhost.exe","RuntimeBroker.exe","backgroundTaskHost.exe","ApplicationFrameHost.exe","taskhostw.exe"}
                .Contains(Path.GetFileName(path),StringComparer.OrdinalIgnoreCase);
        }
        private static string DirectoryRoot(string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return null;
            string path = Environment.ExpandEnvironmentVariables(value.Trim().Trim('"')).TrimEnd('\\');
            if (path.Length < 4 || path[1] != ':' || path[2] != '\\' || path.IndexOfAny(Wild) >= 0) return null;
            path = Path.GetFullPath(path).TrimEnd('\\');
            string[] broad = {Windows.TrimEnd('\\'),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)};
            if (broad.Contains(path,StringComparer.OrdinalIgnoreCase) || InWindows(path)) return null;
            return path + "\\";
        }
        private void Uninstall(RegistryKey hive,string sub,bool machineRegistration)
        {
            using (RegistryKey table=hive.OpenSubKey(sub))
            {
                if(table==null)return;
                foreach(string id in table.GetSubKeyNames())
                {
                    try
                    {
                        using(RegistryKey row=table.OpenSubKey(id))
                        {
                            if(row==null)continue;
                            string name=row.GetValue("DisplayName") as string;
                            if(String.IsNullOrWhiteSpace(name))continue;
                            string root=DirectoryRoot(row.GetValue("InstallLocation") as string);
                            string vendor=row.GetValue("Publisher") as string;
                            Guid product;
                            string key=Guid.TryParse(id,out product) ? "msi:"+product.ToString("B") : "win32:"+id+"|"+vendor+"|"+name;
                            // The catalog identity is machine-wide. Per-user registration may propose
                            // another path for the same product, but cannot automatically attach it.
                            var app=new FoundApp {Key=key,Title=name,Root=root,Registration=id};
                            string icon=Environment.ExpandEnvironmentVariables((row.GetValue("DisplayIcon") as string ?? "").Trim());
                            int comma=icon.LastIndexOf(','); int index;
                            if(comma>=0 && Int32.TryParse(icon.Substring(comma+1),out index))icon=icon.Substring(0,comma);
                            icon=icon.Trim().Trim('"');
                            if(IsLocalExe(icon) && !SharedHost(icon) && !Path.GetFileName(icon).StartsWith("unins",StringComparison.OrdinalIgnoreCase))
                            {
                                icon=Path.GetFullPath(icon);
                                if(machineRegistration && root!=null && icon.StartsWith(root,StringComparison.OrdinalIgnoreCase)) app.Certain.Add(Path.GetFullPath(icon));
                                else app.Possible.Add(Path.GetFullPath(icon));
                            }
                            if(machineRegistration && root!=null && Directory.Exists(root) && (File.GetAttributes(root)&FileAttributes.ReparsePoint)==0)
                            {
                                foreach (string file in Directory.EnumerateFiles(root,"*.exe",SearchOption.TopDirectoryOnly).Take(150))
                                    if(!app.Certain.Contains(file))app.Possible.Add(file);
                            }
                            Apps.Add(app);
                        }
                    }
                    catch (Exception e) { Errors.Add("安装登记读取不完整：" + e.Message); }
                }
            }
        }
        public static Inventory Scan(bool includeMsi)
        {
            Inventory scan = new Inventory();
            const string uninstall=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            foreach(RegistryView view in new[]{RegistryView.Registry64,RegistryView.Registry32})
            {
                try
                {
                    using(RegistryKey machine=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view)) scan.Uninstall(machine,uninstall,true);
                    using(RegistryKey users=RegistryKey.OpenBaseKey(RegistryHive.Users,view))
                        foreach(string sid in users.GetSubKeyNames().Where(s=>s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
                            scan.Uninstall(users,sid+"\\"+uninstall,false);
                } catch(Exception e){scan.Errors.Add("注册表：" + e.Message);}
            }
            if(includeMsi)
            {
                try
                {
                    foreach(var pair in MsiInventory.Read())
                        foreach(string owner in pair.Value)
                        {
                            var app=scan.Apps.FirstOrDefault(a=>String.Equals(a.Registration,owner,StringComparison.OrdinalIgnoreCase));
                            if(app==null){app=new FoundApp{Key="msi:"+owner.ToLowerInvariant(),Title="MSI "+owner,Registration=owner};scan.Apps.Add(app);}
                            app.Certain.Add(pair.Key);
                        }
                } catch(Exception e){scan.Errors.Add("MSI 组件：" + e.Message);}
            }
            try
            {
                var packages=Product.Json().Deserialize<PackageRow[]>(WindowsWorker.Invoke("Packages.ps1",new object()));
                foreach(var row in packages) scan.Apps.Add(new FoundApp{Key="package:"+row.Family,Title=row.Title,
                    Sid=PackageIdentity.Sid(row.Family),System=row.System});
            } catch(Exception e){scan.Errors.Add("商店应用：" + e.Message);}
            try
            {
                using(RegistryKey services=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                foreach(var service in ServiceController.GetServices())
                using(service)
                using(RegistryKey row=services.OpenSubKey(service.ServiceName))
                {
                    if(row==null)continue;
                    string image=Environment.ExpandEnvironmentVariables((row.GetValue("ImagePath") as string ?? "").TrimStart('"'));
                    if(InWindows(image))scan.Apps.Add(new FoundApp{Key="service:"+service.ServiceName,Title=service.DisplayName,
                        Service=service.ServiceName,System=true});
                }
            } catch(Exception e){scan.Errors.Add("系统服务：" + e.Message);}
            return scan;
        }
        public Candidate[] Merge(PolicyCatalog catalog)
        {
            var claims=new Dictionary<string, Dictionary<Guid,bool>>(StringComparer.OrdinalIgnoreCase);
            foreach(FoundApp record in Apps)
            {
                if(catalog.Dismissed.Contains("removed:"+record.Key))continue;
                var app=catalog.Register(record.Key,record.Title,record.System,record.Sid,record.Service);
                foreach(string file in record.Certain.Concat(record.Possible))
                {
                    Dictionary<Guid,bool> row;
                    if(!claims.TryGetValue(file,out row))claims.Add(file,row=new Dictionary<Guid,bool>());
                    bool previous;row.TryGetValue(app.Id,out previous);row[app.Id]=previous||record.Certain.Contains(file);
                }
            }
            var pending=new List<Candidate>();
            foreach(var claim in claims)
            {
                if(catalog.ManualPaths.Contains(claim.Key))continue;
                var current=catalog.FindPath(claim.Key);
                bool shared=claim.Value.Count>1 || SharedHost(claim.Key);
                if(shared || (current!=null && !claim.Value.ContainsKey(current.Id)))catalog.Dismissed.Add("review:"+claim.Key);
                bool certain=claim.Value.Count==1 && claim.Value.First().Value && !shared && !catalog.Dismissed.Contains("review:"+claim.Key);
                if(certain && (current==null || current.Id==claim.Value.First().Key))
                { if(current==null)catalog.Attach(claim.Value.First().Key,claim.Key);continue; }
                if(current!=null)catalog.Detach(current.Id,claim.Key);
                pending.Add(new Candidate {Path=claim.Key,Owners=claim.Value.Keys.ToArray(),
                    Reason=claim.Value.Count>1 || SharedHost(claim.Key)?"多个应用或服务可能共用":"归属需要确认"});
            }
            return pending.ToArray();
        }

        public InstallationRoot[] RegisteredRoots(PolicyCatalog catalog)
        {
            var keys=catalog.Entries.Where(a=>a.DiscoveryKey!=null).ToDictionary(a=>a.DiscoveryKey,a=>a.Id,StringComparer.OrdinalIgnoreCase);
            var roots=new List<InstallationRoot>();
            foreach(var app in Apps)
            {
                Guid owner;
                if(app.Root==null || !keys.TryGetValue(app.Key,out owner))continue;
                if(!roots.Any(r=>r.Owner==owner && String.Equals(r.Directory,app.Root,StringComparison.OrdinalIgnoreCase)))
                    roots.Add(new InstallationRoot{Directory=app.Root,Owner=owner});
            }
            return roots.ToArray();
        }
        // An EXE observed under a registered installation directory may be an updater or child
        // process. A directory match is a proposal only, including across versioned subfolders.
        public static Candidate RuntimeCandidate(PolicyCatalog catalog,InstallationRoot[] roots,string path)
        {
            if(!IsLocalExe(path) || catalog.ManualPaths.Contains(path))return null;
            var current=catalog.FindPath(path);
            if(current!=null && (current.DiscoveryKey==null || !current.DiscoveryKey.StartsWith("observed:",StringComparison.OrdinalIgnoreCase)))return null;
            string full=Path.GetFullPath(path);
            Guid[] owners=roots.Where(r=>!String.IsNullOrEmpty(r.Directory) &&
                full.StartsWith(r.Directory.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase)).Select(r=>r.Owner).Distinct().ToArray();
            if(owners.Length==0)return null;
            return new Candidate{Path=full,Owners=owners,FromRuntime=true,Reason=owners.Length==1?"联网程序位于应用安装目录，归属待确认":"同一联网程序位于多个应用的安装目录"};
        }
    }
}
