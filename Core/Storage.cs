using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Web.Script.Serialization;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;

namespace AppNetworkControl
{
    public static class Product
    {
        public const string Title = "应用联网管控";
        public const string Service = "AppNetworkControlSvc";
        public const string RegistryPath = @"SOFTWARE\AppNetworkControlDesktop";
        public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AppNetworkControlDesktop";
        public const string RuleGroup = "AppNetworkControlDesktop.0A47CE2F";
        public static string InstallDirectory
        {
            get
            {
                using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey key = machine.OpenSubKey(UninstallKey))
                {
                    string location = key == null ? null : key.GetValue("InstallLocation", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    return String.IsNullOrWhiteSpace(location)
                        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AppNetworkControl")
                        : Path.GetFullPath(location).TrimEnd(Path.DirectorySeparatorChar);
                }
            }
        }
        public static bool Elevated
        {
            get { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        }
        public static string Read(string name)
        {
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = machine.OpenSubKey(RegistryPath))
                return key == null ? null : key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        public static void Write(string name, string value)
        {
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = machine.CreateSubKey(RegistryPath))
            {
                if (value == null) key.DeleteValue(name, false);
                else key.SetValue(name, value, RegistryValueKind.String);
                key.Flush();
            }
        }
        public static XElement ReadXml(string xml)
        {
            using (StringReader text = new StringReader(xml))
            using (XmlReader reader = XmlReader.Create(text, new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 32000000 }))
                return XElement.Load(reader);
        }
        public static PolicyCatalog Load()
        {
            string xml = Read("Catalog");
            return xml == null ? new PolicyCatalog() : PolicyCatalog.Import(ReadXml(xml));
        }
        public static void Save(PolicyCatalog catalog)
        {
            Write("Catalog", catalog.Export().ToString(SaveOptions.DisableFormatting));
            Write("Revision", Guid.NewGuid().ToString("N"));
        }
        public static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength = 32000000, RecursionLimit = 64 }; }
        public static IDisposable Lock(WaitHandle stop = null)
        {
            MutexSecurity acl = new MutexSecurity();
            foreach (WellKnownSidType type in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
                acl.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(type, null), MutexRights.FullControl, AccessControlType.Allow));
            bool created;
            Mutex mutex = new Mutex(false, @"Global\AppNetworkControlDesktop.8C4FE3AA.Write", out created, acl);
            try
            {
                try
                {
                    WaitHandle[] handles=stop==null ? new WaitHandle[]{mutex} : new WaitHandle[]{mutex,stop};
                    int signal=WaitHandle.WaitAny(handles,TimeSpan.FromSeconds(45));
                    if(signal==WaitHandle.WaitTimeout)throw new TimeoutException("正在执行另一项策略操作，请稍后重试。");
                    if(signal!=0)throw new OperationCanceledException();
                }
                catch (AbandonedMutexException) { }
                return new HeldMutex(mutex);
            }
            catch { mutex.Dispose(); throw; }
        }
        private sealed class HeldMutex : IDisposable
        {
            private Mutex value;
            public HeldMutex(Mutex mutex) { value = mutex; }
            public void Dispose() { if (value == null) return; value.ReleaseMutex(); value.Dispose(); value = null; }
        }
    }
}
