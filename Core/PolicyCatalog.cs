using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net;
using System.Xml;
using System.Xml.Linq;

namespace AppNetworkControl
{
    public enum ListMode { Blacklist, Whitelist }
    public enum Access { Allow, Block, LanOnly }

    public sealed class NetworkSetting
    {
        public Access Access { get; private set; }
        public bool IncludeVpn { get; private set; }

        public NetworkSetting(Access access, bool includeVpn)
        {
            if (!Enum.IsDefined(typeof(Access), access))
                throw new ArgumentOutOfRangeException("access");
            if (includeVpn && access != Access.LanOnly)
                throw new ArgumentException("The VPN option applies to LAN-only access.");
            Access = access;
            IncludeVpn = includeVpn;
        }
    }

    public sealed class ApplicationEntry
    {
        private readonly Dictionary<ListMode, NetworkSetting> settings =
            new Dictionary<ListMode, NetworkSetting>();
        internal readonly HashSet<string> Paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public Guid Id { get; private set; }
        public string Name { get; internal set; }
        public ReadOnlyCollection<string> Executables { get { return Paths.ToList().AsReadOnly(); } }
        public string DiscoveryKey { get; internal set; }
        public string PackageSid { get; internal set; }
        public string ServiceName { get; internal set; }
        public bool SystemComponent { get; internal set; }
        public DateTime FirstSeenUtc { get; internal set; }

        internal ApplicationEntry(Guid id, string name)
        {
            if (id == Guid.Empty || String.IsNullOrWhiteSpace(name))
                throw new ArgumentException("An application requires an ID and a name.");
            Id = id;
            Name = name.Trim();
            FirstSeenUtc = DateTime.UtcNow;
        }

        public NetworkSetting SavedSetting(ListMode mode)
        {
            if (!Enum.IsDefined(typeof(ListMode), mode))
                throw new ArgumentOutOfRangeException("mode");
            NetworkSetting saved;
            return settings.TryGetValue(mode, out saved) ? saved : null;
        }

        public NetworkSetting EffectiveSetting(ListMode mode)
        {
            return SavedSetting(mode) ?? new NetworkSetting(
                mode == ListMode.Blacklist ? Access.Allow : Access.Block, false);
        }

        internal void Set(ListMode mode, NetworkSetting setting) { settings[mode] = setting; }
    }

    // Tracks requested application settings. Applying them to Windows is a separate operation.
    public sealed class PolicyCatalog
    {
        private readonly Dictionary<Guid, ApplicationEntry> apps = new Dictionary<Guid, ApplicationEntry>();
        private readonly Dictionary<string, ApplicationEntry> owners =
            new Dictionary<string, ApplicationEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ListMode, List<VpnNetwork>> vpnNetworks =
            new Dictionary<ListMode, List<VpnNetwork>> {
                { ListMode.Blacklist, new List<VpnNetwork>() }, { ListMode.Whitelist, new List<VpnNetwork>() } };

        public ListMode Mode { get; private set; }
        public bool NotificationsEnabled { get; set; }
        public bool OpenAtLogon { get; set; }
        public readonly HashSet<string> Dismissed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> ManualPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public IEnumerable<ApplicationEntry> Entries { get { return apps.Values; } }
        public PolicyCatalog() { Mode = ListMode.Blacklist; NotificationsEnabled = true; }
        public ApplicationEntry Get(Guid id) { return apps[id]; }

        public void SwitchMode(ListMode mode)
        {
            if (!Enum.IsDefined(typeof(ListMode), mode))
                throw new ArgumentOutOfRangeException("mode");
            Mode = mode;
        }

        public ApplicationEntry Create(string name) { return Add(Guid.NewGuid(), name); }
        public ApplicationEntry FindPath(string path)
        {
            ApplicationEntry entry;
            return path != null && owners.TryGetValue(path, out entry) ? entry : null;
        }

        public ApplicationEntry Register(string key, string name, bool system, string packageSid, string serviceName)
        {
            ApplicationEntry entry = apps.Values.FirstOrDefault(a => String.Equals(a.DiscoveryKey, key, StringComparison.OrdinalIgnoreCase));
            if (entry == null && packageSid != null)
                entry = apps.Values.FirstOrDefault(a => String.Equals(a.PackageSid,packageSid,StringComparison.OrdinalIgnoreCase));
            if (entry == null) entry = Create(name);
            else if (!String.IsNullOrWhiteSpace(name)) entry.Name = name.Trim();
            entry.DiscoveryKey = key;
            entry.SystemComponent = system;
            entry.PackageSid = packageSid;
            entry.ServiceName = serviceName;
            return entry;
        }

        public void Detach(Guid id, string path)
        {
            ApplicationEntry entry = Get(id);
            string full = NormalizeExe(path);
            if (!entry.Paths.Remove(full)) throw new InvalidOperationException("找不到所选组件");
            owners.Remove(full);
        }

        public void Delete(Guid id)
        {
            ApplicationEntry entry = Get(id);
            foreach (string path in entry.Executables) { owners.Remove(path); ManualPaths.Add(path); }
            if (!String.IsNullOrEmpty(entry.DiscoveryKey)) Dismissed.Add("removed:" + entry.DiscoveryKey);
            apps.Remove(id);
        }

        private ApplicationEntry Add(Guid id, string name)
        {
            ApplicationEntry app = new ApplicationEntry(id, name);
            apps.Add(id, app);
            return app;
        }

        public void Configure(Guid appId, Access access, bool includeVpn)
        {
            Get(appId).Set(Mode, new NetworkSetting(access, includeVpn));
        }

        public ReadOnlyCollection<VpnNetwork> ConfirmedVpnNetworks { get { return vpnNetworks[Mode].AsReadOnly(); } }

        public void ConfirmVpnNetwork(Guid adapterId, string prefix)
        {
            AddVpnNetwork(Mode, new VpnNetwork(adapterId, prefix));
        }

        private void AddVpnNetwork(ListMode mode, VpnNetwork network)
        {
            List<VpnNetwork> registered = vpnNetworks[mode];
            if (registered.Any(n => n.AdapterId == network.AdapterId && n.Prefix == network.Prefix)) return;
            string[] proposed = registered.Where(n => n.AdapterId == network.AdapterId && n.AddressBits == network.AddressBits)
                .Select(n => n.Prefix).Concat(new[] { network.Prefix }).ToArray();
            if (SubnetMath.Complement(proposed, network.AddressBits).Count == 0)
                throw new ArgumentException("These ranges together grant the entire address family on the VPN.");
            registered.Add(network);
        }

        public bool ForgetVpnNetwork(Guid adapterId, string prefix)
        {
            VpnNetwork network = new VpnNetwork(adapterId, prefix);
            return vpnNetworks[Mode].RemoveAll(n => n.AdapterId == adapterId && n.Prefix == network.Prefix) > 0;
        }

        public bool AllowsVpnException(Guid appId, Guid outgoingVpnAdapter, IPAddress destination)
        {
            NetworkSetting setting = Get(appId).EffectiveSetting(Mode);
            return setting.Access == Access.LanOnly && setting.IncludeVpn &&
                vpnNetworks[Mode].Any(n => n.Matches(outgoingVpnAdapter, destination));
        }

        public static string NormalizeExe(string path)
        {
            if (String.IsNullOrWhiteSpace(path)) throw new ArgumentException("Missing executable path.");
            bool drivePath = path.Length >= 3 && Char.IsLetter(path[0]) && path[1] == ':' &&
                (path[2] == Path.DirectorySeparatorChar || path[2] == Path.AltDirectorySeparatorChar);
            bool sharePath = path.StartsWith(@"\\", StringComparison.Ordinal);
            if (!drivePath && !sharePath) throw new ArgumentException("An absolute executable path is required.");
            string full = Path.GetFullPath(path);
            if (!String.Equals(Path.GetExtension(full), ".exe", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Expected an EXE path.");
            return full;
        }

        public void Attach(Guid appId, string path)
        {
            ApplicationEntry app = Get(appId);
            string key = NormalizeExe(path);
            ApplicationEntry existing;
            if (owners.TryGetValue(key, out existing))
            {
                if (existing.Id == appId) return;
                throw new InvalidOperationException("This component already belongs to " + existing.Name + ".");
            }
            owners.Add(key, app);
            app.Paths.Add(key);
        }

        public void Move(Guid sourceId, Guid targetId, string path)
        {
            ApplicationEntry source = Get(sourceId);
            ApplicationEntry target = Get(targetId);
            string key = NormalizeExe(path);
            if (!source.Paths.Contains(key)) throw new InvalidOperationException("Component is not in the source application.");
            if (sourceId == targetId) return;
            ManualPaths.Add(key);
            target.Paths.Add(key);
            source.Paths.Remove(key);
            owners[key] = target;
        }

        public ApplicationEntry Split(Guid sourceId, string path)
        {
            ApplicationEntry parent = Get(sourceId);
            string key = NormalizeExe(path);
            if (!parent.Paths.Contains(key)) throw new InvalidOperationException("Component is not in the source application.");
            ApplicationEntry created = Create(Path.GetFileName(key));
            created.SystemComponent = parent.SystemComponent;
            NetworkSetting current = parent.SavedSetting(Mode);
            if (current != null) created.Set(Mode, current);
            Move(sourceId, created.Id, key);
            return created;
        }

        public IEnumerable<ApplicationEntry> Search(string text)
        {
            string term = (text ?? "").Trim();
            return apps.Values.Where(app => app.Name.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0 ||
                app.Paths.Any(path => Path.GetFileName(path).IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0))
                .OrderBy(app => app.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(app => app.Id);
        }

        public XElement Export()
        {
            XElement root = new XElement("catalog", new XAttribute("schema", 3), new XAttribute("mode", Mode),
                new XAttribute("notify", NotificationsEnabled), new XAttribute("open", OpenAtLogon));
            foreach (string value in Dismissed.OrderBy(x => x, StringComparer.Ordinal)) root.Add(new XElement("dismissed", value));
            foreach (string value in ManualPaths.OrderBy(x => x, StringComparer.Ordinal)) root.Add(new XElement("manual", value));
            foreach (ListMode mode in Enum.GetValues(typeof(ListMode)))
                foreach (VpnNetwork network in vpnNetworks[mode].OrderBy(n => n.AdapterId).ThenBy(n => n.Prefix, StringComparer.Ordinal))
                    root.Add(new XElement("vpn", new XAttribute("mode", mode), new XAttribute("adapter", network.AdapterId),
                        new XAttribute("prefix", network.Prefix)));
            foreach (ApplicationEntry app in apps.Values.OrderBy(a => a.Id))
            {
                XElement element = new XElement("app", new XAttribute("id", app.Id), new XAttribute("name", app.Name));
                element.SetAttributeValue("key", app.DiscoveryKey);
                element.SetAttributeValue("package", app.PackageSid);
                element.SetAttributeValue("service", app.ServiceName);
                element.SetAttributeValue("system", app.SystemComponent);
                element.SetAttributeValue("first", app.FirstSeenUtc.ToUniversalTime());
                foreach (ListMode mode in Enum.GetValues(typeof(ListMode)))
                {
                    NetworkSetting setting = app.SavedSetting(mode);
                    if (setting != null)
                        element.Add(new XElement("setting", new XAttribute("mode", mode),
                            new XAttribute("access", setting.Access), new XAttribute("vpn", setting.IncludeVpn)));
                }
                foreach (string exe in app.Paths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
                    element.Add(new XElement("exe", new XAttribute("path", exe)));
                root.Add(element);
            }
            return root;
        }

        public void Save(string path)
        {
            XElement root = Export();
            string full = Path.GetFullPath(path);
            string temp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (FileStream stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    new XDocument(root).Save(stream);
                    stream.Flush(true);
                }
                if (File.Exists(full)) File.Replace(temp, full, null);
                else File.Move(temp, full);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }

        public static PolicyCatalog Load(string path)
        {
            XmlReaderSettings readerSettings = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 32 * 1024 * 1024
            };
            XElement root;
            using (XmlReader reader = XmlReader.Create(path, readerSettings)) root = XElement.Load(reader);
            return Import(root);
        }

        public static PolicyCatalog Import(XElement root)
        {
            int? schema = (int?)root.Attribute("schema");
            if (root.Name != "catalog" || (schema != 1 && schema != 2 && schema != 3))
                throw new InvalidDataException("Unknown catalog format.");
            PolicyCatalog result = new PolicyCatalog();
            result.SwitchMode(ReadEnum<ListMode>(root, "mode"));
            result.NotificationsEnabled = (bool?)root.Attribute("notify") ?? true;
            result.OpenAtLogon = (bool?)root.Attribute("open") ?? false;
            foreach (XElement value in root.Elements("dismissed")) result.Dismissed.Add(value.Value);
            foreach (XElement value in root.Elements("manual")) result.ManualPaths.Add(value.Value);
            if (schema >= 2)
                foreach (XElement network in root.Elements("vpn"))
                    result.AddVpnNetwork(ReadEnum<ListMode>(network, "mode"),
                        new VpnNetwork((Guid)network.Attribute("adapter"), (string)network.Attribute("prefix")));
            foreach (XElement element in root.Elements("app"))
            {
                ApplicationEntry app = result.Add((Guid)element.Attribute("id"), (string)element.Attribute("name"));
                app.DiscoveryKey = (string)element.Attribute("key");
                app.PackageSid = (string)element.Attribute("package");
                app.ServiceName = (string)element.Attribute("service");
                app.SystemComponent = (bool?)element.Attribute("system") ?? false;
                app.FirstSeenUtc = ((DateTime?)element.Attribute("first") ?? DateTime.MinValue).ToUniversalTime();
                foreach (XElement setting in element.Elements("setting"))
                {
                    ListMode mode = ReadEnum<ListMode>(setting, "mode");
                    if (app.SavedSetting(mode) != null) throw new InvalidDataException("Duplicate mode setting.");
                    app.Set(mode, new NetworkSetting(ReadEnum<Access>(setting, "access"), (bool)setting.Attribute("vpn")));
                }
                foreach (XElement exe in element.Elements("exe")) result.Attach(app.Id, (string)exe.Attribute("path"));
            }
            return result;
        }

        private static T ReadEnum<T>(XElement node, string name) where T : struct
        {
            T parsed;
            if (!Enum.TryParse((string)node.Attribute(name), out parsed) || !Enum.IsDefined(typeof(T), parsed))
                throw new InvalidDataException("Invalid catalog field: " + name);
            return parsed;
        }
    }
}
