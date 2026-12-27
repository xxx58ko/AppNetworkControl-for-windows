using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace AppNetworkControl
{
    public sealed class FirewallRule
    {
        public string Name, AppId, Kind, Value, Action, Interface, AddressSide;
        public string[] Addresses;
    }
    public sealed class Conflict
    {
        public string Name, Title, Program, Package, Service, Source, Stamp;
        public bool Writable;
    }
    public sealed class FirewallResult
    {
        public bool Ok, GlobalRisk;
        public string[] Messages = new string[0];
        public Conflict[] Conflicts = new Conflict[0];
        public string[] AtRisk = new string[0];
    }
    public sealed class FirewallPlan
    {
        public List<FirewallRule> Rules = new List<FirewallRule>();
        public List<string> Notes = new List<string>();
        public HashSet<Guid> Unverified = new HashSet<Guid>();
        private static void Add(List<FirewallRule> output, Guid app, string kind, string value, string action,
            string alias, IEnumerable<string> addresses, string side)
        {
            string[] all = addresses == null ? new string[] { "Any" } : addresses.Distinct().OrderBy(x => x, StringComparer.Ordinal).ToArray();
            for (int i = 0; i < all.Length; i += 40)
            {
                string[] batch = all.Skip(i).Take(40).ToArray();
                string key = Product.Json().Serialize(new object[] {app.ToString("N"),kind,value,action,alias,side,batch});
                string hash;
                using (SHA256 sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(key))).Replace("-", "").Substring(0, 32);
                output.Add(new FirewallRule { Name = "ANC-" + hash, AppId = app.ToString("D"), Kind = kind, Value = value,
                    Action = action, Interface = alias, AddressSide = side, Addresses = batch });
            }
        }
        private static IEnumerable<string> Outside(IEnumerable<string> allowed)
        {
            string[] set = allowed.ToArray();
            return SubnetMath.Complement(set, 32).Concat(SubnetMath.Complement(set, 128));
        }
        private void Target(ApplicationEntry app, string kind, string value, PolicyCatalog catalog, NetworkRoutes topology)
        {
            NetworkSetting policy = app.SavedSetting(catalog.Mode);
            if (policy == null || String.IsNullOrWhiteSpace(value)) return;
            if (policy.Access != Access.LanOnly)
            {
                Add(Rules, app.Id, kind, value, policy.Access == Access.Allow ? "Allow" : "Block", null, null, "Remote");
                return;
            }
            var allowed = new Dictionary<NetworkRoutes.Link, string[]>();
            foreach (NetworkRoutes.Link link in topology.Links.Where(n => !n.Loopback))
            {
                string[] explicitVpn = catalog.ConfirmedVpnNetworks.Where(n => n.AdapterId == link.Id).Select(n => n.Prefix).ToArray();
                // Explicitly identified VPNs, including Ethernet-emulating adapters, use only confirmed ranges.
                IEnumerable<string> ranges = explicitVpn.Length != 0 ? (policy.IncludeVpn ? explicitVpn : new string[0]) :
                    link.Physical ? (IEnumerable<string>)link.Prefixes : new string[0];
                allowed[link] = ranges.Distinct().ToArray();
            }
            if (topology.Error != null || !allowed.Values.Any(r => r.Length != 0) ||
                allowed.Keys.Any(l => String.IsNullOrWhiteSpace(l.Alias) || l.Alias.IndexOfAny("*?[]".ToCharArray()) >= 0))
            {
                Add(Rules, app.Id, kind, value, "Block", null, null, "Remote");
                Unverified.Add(app.Id);
                Notes.Add(app.Name + "：未确定可用网卡和范围，使用全阻止规则。");
                return;
            }
            string[] sourceHosts = allowed.Where(p => p.Value.Length != 0).SelectMany(p => p.Key.Addresses)
                .Select(ip => ip + (ip.GetAddressBytes().Length == 4 ? "/32" : "/128")).ToArray();
            if (sourceHosts.Length == 0)
            {
                Add(Rules, app.Id, kind, value, "Block", null, null, "Remote");
                Unverified.Add(app.Id);
                Notes.Add(app.Name + "：未取得本地地址，使用全阻止规则。");
                return;
            }
            Add(Rules, app.Id, kind, value, "Block", null, Outside(allowed.Values.SelectMany(x => x)), "Remote");
            Add(Rules, app.Id, kind, value, "Block", null, Outside(sourceHosts), "Local");
            foreach (var pair in allowed)
            {
                if (pair.Value.Length == 0) Add(Rules, app.Id, kind, value, "Block", pair.Key.Alias, null, "Remote");
                else
                {
                    Add(Rules, app.Id, kind, value, "Block", pair.Key.Alias, Outside(pair.Value), "Remote");
                    Add(Rules, app.Id, kind, value, "Allow", pair.Key.Alias, pair.Value, "Remote");
                }
            }
        }
        public static FirewallPlan Build(PolicyCatalog catalog, NetworkRoutes routes)
        {
            FirewallPlan plan = new FirewallPlan();
            foreach (ApplicationEntry app in catalog.Entries)
            {
                if(app.SavedSetting(catalog.Mode)!=null && app.Executables.Count==0 && app.PackageSid==null && app.ServiceName==null)
                {plan.Unverified.Add(app.Id);plan.Notes.Add(app.Name+"：尚无程序路径、软件包或服务身份，应用专用规则未写入。");}
                foreach (string path in app.Executables) plan.Target(app, "Program", path, catalog, routes);
                if (app.PackageSid != null) plan.Target(app, "Package", app.PackageSid, catalog, routes);
                if (app.ServiceName != null) plan.Target(app, "Service", app.ServiceName, catalog, routes);
            }
            return plan;
        }
    }
    public static class WindowsWorker
    {
        public static string Invoke(string scriptName, object request)
        {
            if (scriptName != "Firewall.ps1" && scriptName != "Packages.ps1") throw new ArgumentException("Unknown worker");
            string script = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, scriptName);
            var start = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + script + "\"",
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true,
                RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
                WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory };
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules");
            using (Process proc = Process.Start(start))
            {
                Task<string> output = proc.StandardOutput.ReadToEndAsync(), error = proc.StandardError.ReadToEndAsync();
                string json = Product.Json().Serialize(request);
                // ASCII transport preserves Unicode regardless of the console's OEM encoding.
                proc.StandardInput.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(json)));
                proc.StandardInput.Close();
                if (!proc.WaitForExit(300000))
                {
                    try { proc.Kill(); } catch (InvalidOperationException) { }
                    throw new TimeoutException("系统接口五分钟内未返回。请查看恢复记录并重试。");
                }
                string value = output.GetAwaiter().GetResult().Trim('\uFEFF','\r','\n',' ');
                string detail = error.GetAwaiter().GetResult().Trim();
                if (proc.ExitCode != 0 || value.Length == 0)
                    throw new InvalidOperationException(detail.Length == 0 ? "系统接口未返回有效结果" : detail);
                return value;
            }
        }
        public static FirewallResult Policy(string operation, PolicyCatalog catalog, Conflict[] approvals)
        {return Policy(operation,catalog,approvals,NetworkRoutes.Capture());}
        public static FirewallResult Policy(string operation, PolicyCatalog catalog, Conflict[] approvals, NetworkRoutes routes)
        {
            FirewallPlan plan = operation == "Clean" ? new FirewallPlan() : FirewallPlan.Build(catalog, routes);
            var request = new { Operation = operation, Mode = catalog.Mode.ToString(), Rules = plan.Rules,
                Approved = approvals ?? new Conflict[0] };
            FirewallResult result = Product.Json().Deserialize<FirewallResult>(Invoke("Firewall.ps1", request));
            if (result == null) throw new InvalidDataException("防火墙接口未返回状态");
            result.Messages = (result.Messages ?? new string[0]).Concat(plan.Notes).ToArray();
            result.Conflicts = result.Conflicts ?? new Conflict[0];
            result.AtRisk = (result.AtRisk ?? new string[0]).Concat(plan.Unverified.Select(id=>id.ToString("D"))).Distinct().ToArray();
            if(plan.Unverified.Count>0)result.Ok=false;
            return result;
        }
    }
}
