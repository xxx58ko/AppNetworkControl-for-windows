using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace AppNetworkControl
{
    public static class PolicyOperations
    {
        public static T ReadJson<T>(string name,T fallback)
        {
            string text=Product.Read(name);
            return String.IsNullOrEmpty(text)?fallback:Product.Json().Deserialize<T>(text);
        }
        public static string Fingerprint(PolicyCatalog catalog,NetworkRoutes routes)
        {
            var names=FirewallPlan.Build(catalog,routes).Rules.Select(r=>r.Name).OrderBy(s=>s,StringComparer.Ordinal);
            using(var hash=SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(Encoding.UTF8.GetBytes(catalog.Mode+"\n"+String.Join("\n",names))));
        }
        public static bool HasTargets(PolicyCatalog catalog)
        {
            return catalog.Mode==ListMode.Whitelist || catalog.Entries.Any(a=>a.SavedSetting(catalog.Mode)!=null);
        }
        public static FirewallResult ApplyLocked(PolicyCatalog catalog,Conflict[] consent)
        {
            // Persist desired state before invoking Windows. After interruption the service can reconcile it.
            Product.Write("Pending","1");
            Product.Save(catalog);
            NetworkRoutes routes=NetworkRoutes.Capture();
            FirewallResult result;
            try{result=WindowsWorker.Policy("Apply",catalog,consent,routes);}
            catch(Exception e){result=new FirewallResult {Ok=false,GlobalRisk=true,Messages=new[]{e.Message}};}
            Product.Write("LastApply",Product.Json().Serialize(result));
            Product.Write("LastApplyUtc",DateTime.UtcNow.ToString("o"));
            Product.Write("AppliedPlan",Fingerprint(catalog,routes));
            Product.Write("Pending",result.Ok ? null : "retry");
            return result;
        }
        public static bool Affects(Conflict rule,ApplicationEntry app)
        {
            bool matchPackage=!Any(rule.Package), matchService=!Any(rule.Service), matchProgram=!Any(rule.Program);
            if(matchPackage && String.Equals(rule.Package,app.PackageSid,StringComparison.OrdinalIgnoreCase))return true;
            if(matchService && String.Equals(rule.Service,app.ServiceName,StringComparison.OrdinalIgnoreCase))return true;
            if(matchProgram && app.Executables.Contains(rule.Program,StringComparer.OrdinalIgnoreCase))return true;
            if(matchProgram && app.ServiceName!=null && Inventory.SharedHost(rule.Program) && !matchService)return true;
            return !matchPackage && !matchService && !matchProgram;
        }
        private static bool Any(string value){return String.IsNullOrWhiteSpace(value)||value=="*"||value.Equals("Any",StringComparison.OrdinalIgnoreCase);}
        public static string[] Risks(ApplicationEntry app,FirewallResult result,ListMode mode)
        {
            if(result==null)return new string[0];
            var warnings=new List<string>();
            if(result.GlobalRisk)warnings.Add("系统策略或写入异常，实际效果无法确认");
            if((result.AtRisk??new string[0]).Contains(app.Id.ToString("D"),StringComparer.OrdinalIgnoreCase))
                warnings.Add("应用规则未完全通过系统读回");
            if(mode==ListMode.Whitelist && app.EffectiveSetting(mode).Access!=Access.Allow)
                foreach(var rule in result.Conflicts??new Conflict[0])
                    if(Affects(rule,app))warnings.Add("现有允许规则 · "+rule.Title+"  ["+rule.Source+"]");
            return warnings.ToArray();
        }
    }
}
