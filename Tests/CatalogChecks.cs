using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Xml.Linq;
using AppNetworkControl;

internal static class CatalogChecks
{
    private static int assertions;
    private static readonly NetworkSetting[] possibilities = {
        null, new NetworkSetting(Access.Allow, false), new NetworkSetting(Access.Block, false),
        new NetworkSetting(Access.LanOnly, false), new NetworkSetting(Access.LanOnly, true)
    };

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        assertions++;
    }

    private static void ExpectError<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { assertions++; return; }
        throw new InvalidOperationException(message);
    }

    private static void ExpectPolicy(NetworkSetting actual, NetworkSetting expected, string message)
    {
        Check(expected == null ? actual == null :
            actual != null && actual.Access == expected.Access && actual.IncludeVpn == expected.IncludeVpn, message);
    }

    private static void SplitBothModes(string directory)
    {
        string main = Path.Combine(directory, "main.exe");
        string helper = Path.Combine(directory, "helper.exe");
        string settingsFile = Path.Combine(directory, "settings.xml");
        foreach (ListMode active in Enum.GetValues(typeof(ListMode)))
        foreach (NetworkSetting current in possibilities)
        foreach (NetworkSetting previous in possibilities)
        {
            ListMode inactive = active == ListMode.Blacklist ? ListMode.Whitelist : ListMode.Blacklist;
            PolicyCatalog catalog = new PolicyCatalog();
            ApplicationEntry parent = catalog.Create("Mail");
            catalog.Attach(parent.Id, main);
            catalog.Attach(parent.Id, helper);
            catalog.SwitchMode(inactive);
            if (previous != null) catalog.Configure(parent.Id, previous.Access, previous.IncludeVpn);
            catalog.SwitchMode(active);
            if (current != null) catalog.Configure(parent.Id, current.Access, current.IncludeVpn);
            ApplicationEntry child = catalog.Split(parent.Id, helper);
            Check(child.Id != parent.Id, "Split must allocate a separate identity.");
            Check(parent.Executables.Single() == main && child.Executables.Single() == helper, "Incorrect split ownership.");
            catalog.Save(settingsFile);
            catalog = PolicyCatalog.Load(settingsFile);
            Check(catalog.Mode == active, "Saved mode changed.");
            parent = catalog.Get(parent.Id);
            child = catalog.Get(child.Id);
            ExpectPolicy(child.SavedSetting(active), current, "Active setting was lost during split.");
            ExpectPolicy(child.SavedSetting(inactive), null, "Split leaked an inactive mode setting.");
            ExpectPolicy(parent.SavedSetting(active), current, "Split altered parent's active mode.");
            ExpectPolicy(parent.SavedSetting(inactive), previous, "Split altered parent's inactive mode.");
            catalog.SwitchMode(inactive);
            Access defaultPolicy = inactive == ListMode.Whitelist ? Access.Block : Access.Allow;
            Check(child.EffectiveSetting(inactive).Access == defaultPolicy, "Incorrect new-entry default.");
            catalog.Configure(child.Id, Access.LanOnly, true);
            ExpectPolicy(parent.SavedSetting(inactive), previous, "Editing child altered parent.");
            ExpectPolicy(child.SavedSetting(active), current, "Editing one mode altered the other.");
        }
    }

    private static void GroupsAndSearch(string directory)
    {
        string helper = Path.Combine(directory, "updater.exe");
        PolicyCatalog catalog = new PolicyCatalog();
        Check(catalog.Mode == ListMode.Blacklist, "First use must select blacklist.");
        ApplicationEntry writer = catalog.Create("Writer");
        ApplicationEntry sheet = catalog.Create("Sheet");
        catalog.Attach(writer.Id, helper);
        catalog.Attach(writer.Id, helper.ToUpperInvariant());
        Check(writer.Executables.Count == 1, "Repeated attachment added an extra owner.");
        Check(catalog.Search("DATE").Single().Id == writer.Id, "Search did not find the owner by partial component name.");
        Check(catalog.Search("sheet").Single().Id == sheet.Id, "Search did not find the app by name.");
        ExpectError<InvalidOperationException>(delegate { catalog.Attach(sheet.Id, helper); }, "Shared path reassigned without approval.");
        ExpectError<InvalidOperationException>(delegate { catalog.Split(sheet.Id, helper); }, "Split from wrong app.");
        Check(catalog.Search("").Count() == 2, "Failed split changed the catalog.");
        catalog.Configure(writer.Id, Access.Block, false);
        catalog.Move(writer.Id, sheet.Id, helper);
        Check(catalog.Search("updater").Single().Id == sheet.Id, "Search index not updated on move.");
        Check(writer.SavedSetting(catalog.Mode).Access == Access.Block, "Move lost source configuration.");
        Check(sheet.SavedSetting(catalog.Mode) == null, "Move leaked source settings to the destination.");

        // A missing path remains searchable and configured across a save/reload.
        string state = Path.Combine(directory, "groups.xml");
        catalog.Save(state);
        PolicyCatalog loaded = PolicyCatalog.Load(state);
        Check(!File.Exists(helper) && loaded.Get(sheet.Id).Executables.Contains(helper), "Missing component was dropped.");
        ExpectError<ArgumentException>(delegate { loaded.Attach(sheet.Id, "relative.exe"); }, "Relative path accepted.");
        ExpectError<ArgumentException>(delegate { loaded.Attach(sheet.Id, Path.Combine(directory, "notes.txt")); }, "Non-EXE accepted.");
        ExpectError<ArgumentException>(delegate { loaded.Configure(sheet.Id, Access.Allow, true); }, "VPN outside LAN-only accepted.");
        ExpectError<ArgumentOutOfRangeException>(delegate { loaded.SwitchMode((ListMode)99); }, "Invalid mode accepted.");
        XDocument duplicate = XDocument.Load(state);
        XElement app = duplicate.Root.Elements("app").Single(e => (string)e.Attribute("name") == "Writer");
        app.Add(new XElement(app.Element("setting")));
        duplicate.Save(state);
        ExpectError<InvalidDataException>(delegate { PolicyCatalog.Load(state); }, "Duplicate mode configuration accepted.");
    }

    private static void VpnConsent(string directory)
    {
        Guid tunnel = Guid.NewGuid(), ethernet = Guid.NewGuid(), otherTunnel = Guid.NewGuid();
        PolicyCatalog catalog = new PolicyCatalog();
        Guid app = catalog.Create("Example").Id;
        Guid second = catalog.Create("Other").Id;
        IPAddress inScope = IPAddress.Parse("10.20.77.9"), outside = IPAddress.Parse("10.21.0.1");
        IPAddress internetAddress = IPAddress.Parse("198.51.100.9");
        catalog.Configure(app, Access.LanOnly, true);
        Check(!catalog.AllowsVpnException(app, tunnel, inScope), "Opt-in alone granted an unconfirmed route.");
        Check(!catalog.AllowsVpnException(app, tunnel, internetAddress), "A default VPN route granted internet access.");
        catalog.ConfirmVpnNetwork(tunnel, "10.20.0.0/16");
        catalog.ConfirmVpnNetwork(tunnel, "10.20.0.0/16");
        catalog.ConfirmVpnNetwork(tunnel, "fd12:abcd::/48");
        Check(catalog.ConfirmedVpnNetworks.Count == 2, "Duplicate confirmation added a second range.");
        Check(catalog.AllowsVpnException(app, tunnel, inScope), "Confirmed range was ignored.");
        Check(!catalog.AllowsVpnException(app, tunnel, outside), "A different private range got a VPN exception.");
        Check(!catalog.AllowsVpnException(app, ethernet, inScope), "An overlapping LAN got the VPN exception.");
        Check(!catalog.AllowsVpnException(app, otherTunnel, inScope), "Another VPN got this tunnel's exception.");
        Check(!catalog.AllowsVpnException(app, Guid.Empty, inScope), "An unresolved interface got the VPN exception.");
        Check(!catalog.AllowsVpnException(app, tunnel, internetAddress), "Full-tunnel routing widened a confirmed range.");
        Check(catalog.AllowsVpnException(app, tunnel, IPAddress.Parse("fd12:abcd:0:1::4")), "IPv6 inside prefix.");
        Check(!catalog.AllowsVpnException(app, tunnel, IPAddress.Parse("fd12:abcd:1::4")), "IPv6 outside prefix.");
        catalog.Configure(second, Access.LanOnly, false);
        Check(!catalog.AllowsVpnException(second, tunnel, inScope), "Another app inherited opt-in.");
        catalog.Configure(app, Access.Block, false);
        Check(!catalog.AllowsVpnException(app, tunnel, inScope), "Blocked app got a VPN exception.");
        catalog.Configure(app, Access.LanOnly, true);
        catalog.SwitchMode(ListMode.Whitelist);
        catalog.Configure(app, Access.LanOnly, true);
        Check(!catalog.AllowsVpnException(app, tunnel, inScope), "VPN approval leaked between modes.");
        catalog.ConfirmVpnNetwork(tunnel, "10.21.0.0/16");
        Check(!catalog.ForgetVpnNetwork(tunnel, "10.20.0.0/16"), "Inactive confirmation was editable.");
        string path = Path.Combine(directory, "vpn.xml");
        catalog.Save(path);
        catalog = PolicyCatalog.Load(path);
        Check(catalog.AllowsVpnException(app, tunnel, outside), "Saved whitelist VPN consent lost.");
        catalog.SwitchMode(ListMode.Blacklist);
        Check(catalog.AllowsVpnException(app, tunnel, inScope) && !catalog.AllowsVpnException(app, tunnel, outside),
            "Saved blacklist VPN consent changed.");
        Check(catalog.ForgetVpnNetwork(tunnel, "10.20.0.0/16"), "Revocation failed.");
        Check(!catalog.AllowsVpnException(app, tunnel, inScope), "Revoked range still active.");
        foreach (string invalid in new[] { "0.0.0.0/0", "::/0", "010.0.0.0/8", "10.20.0.1/16",
                    "fd12::%3/64", "fd12:abcd::1/48", "::ffff:10.0.0.0/104", "10.0.0.0/33" })
        {
            ExpectError<ArgumentException>(delegate { catalog.ConfirmVpnNetwork(tunnel, invalid); }, "Invalid VPN prefix saved: " + invalid);
        }
        catalog.ConfirmVpnNetwork(tunnel, "0.0.0.0/1");
        ExpectError<ArgumentException>(delegate { catalog.ConfirmVpnNetwork(tunnel, "128.0.0.0/1"); }, "Two halves granted all IPv4.");
        ExpectError<ArgumentException>(delegate { catalog.ConfirmVpnNetwork(Guid.Empty, "10.0.0.0/8"); }, "Empty interface accepted.");
        XDocument old = XDocument.Load(path);
        old.Root.SetAttributeValue("schema", 1);
        old.Root.Elements("vpn").Remove();
        old.Save(path);
        PolicyCatalog migrated = PolicyCatalog.Load(path);
        Check(migrated.Get(app).EffectiveSetting(migrated.Mode).IncludeVpn &&
            !migrated.AllowsVpnException(app, tunnel, outside), "Legacy opt-in without an approved range must stay restricted.");
    }

    public static int Main(string[] args)
    {
        string directory = Path.GetFullPath(args[0]);
        Directory.CreateDirectory(directory);
        SplitBothModes(directory);
        GroupsAndSearch(directory);
        VpnConsent(directory);
        Console.WriteLine("PASS: 50 split/persistence scenarios; " + assertions + " assertions.");
        return 0;
    }
}
