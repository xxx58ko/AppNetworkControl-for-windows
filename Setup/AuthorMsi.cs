using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

// Uses the Windows Installer SDK ABI supplied by Windows. All installation and service
// operations are standard MSI actions except the fixed, uninstall-only firewall cleanup.
internal sealed class AuthorMsi
{
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiOpenDatabaseW(string path,IntPtr mode,out uint db);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiDatabaseImportW(uint db,string folder,string file);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiGetSummaryInformationW(uint db,string path,uint changes,out uint summary);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiSummaryInfoSetPropertyW(uint summary,uint property,uint type,int number,IntPtr time,string value);
    [DllImport("msi.dll")] static extern uint MsiSummaryInfoPersist(uint summary);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiDatabaseOpenViewW(uint db,string sql,out uint view);
    [DllImport("msi.dll")] static extern uint MsiViewExecute(uint view,uint parameters);
    [DllImport("msi.dll")] static extern uint MsiDatabaseCommit(uint db);
    [DllImport("msi.dll")] static extern uint MsiCloseHandle(uint handle);
    [DllImport("msi.dll")] static extern uint MsiCreateRecord(uint fields);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiRecordSetStringW(uint record,uint field,string value);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiRecordSetStreamW(uint record,uint field,string path);
    private readonly string stage,bin,guard;
    private uint db;
    private const string Code="{B513088F-6CAB-42A2-BCD3-CB7F47670744}";
    private const string App="AppNetworkControl";
    private static readonly string[][] Payload={
        new[]{"AppExe","AppNet.exe","{B13469B5-C7F9-4B58-B74D-FE95E4617792}"},
        new[]{"ServiceExe","AppNetService.exe","{E0053288-88E9-487A-8479-E1AFA1B143B4}"},
        new[]{"CoreDll","AppNetworkControl.Core.dll","{0E867979-7CDC-4B6A-BDC0-29263F7A0B8C}"},
        new[]{"FwScript","Firewall.ps1","{C35291BD-84CF-4377-A2AD-B2B25FD23833}"},
        new[]{"JournalScript","Recovery.ps1","{2CDD05DE-A74C-48AB-AC5B-3FCE75510900}"},
        new[]{"AppxScript","Packages.ps1","{CD533F6D-3255-47C3-B8A1-BD6240805B47}"}};
    private AuthorMsi(string location,string files,string validator){stage=location;bin=files;guard=validator;}
    private static void Check(uint code,string operation)
    {if(code!=0)throw new InvalidOperationException(operation+" (MSI "+code+")");}
    private static string Id(){return Guid.NewGuid().ToString("B").ToUpperInvariant();}
    private static string[] R(params string[] values){return values;}
    private void Table(string name,string columns,string types,string keys,params string[][] rows)
    {
        int width=columns.Split(' ').Length;
        if(types.Split(' ').Length!=width || rows.Any(r=>r.Length!=width))throw new InvalidDataException("Column count: "+name);
        var lines=new List<string>{columns.Replace(' ','\t'),types.Replace(' ','\t'),name+"\t"+keys.Replace(' ','\t')};
        lines.AddRange(rows.Select(r=>String.Join("\t",r)));
        File.WriteAllText(Path.Combine(stage,name+".idt"),String.Join("\r\n",lines)+"\r\n",Encoding.GetEncoding(936));
        Check(MsiDatabaseImportW(db,stage,name+".idt"),"Import "+name);
    }
    private void Cabinet()
    {
        var lines=new List<string>{".OPTION EXPLICIT",".Set CabinetNameTemplate=payload.cab",".Set DiskDirectoryTemplate=.",
            ".Set DiskDirectory1=.",".Set Cabinet=ON",".Set Compress=ON",".Set CompressionType=MSZIP",".Set MaxDiskSize=0"};
        foreach(var file in Payload)
        {File.Copy(Path.Combine(bin,file[1]),Path.Combine(stage,file[0]+".src"));lines.Add(file[0]+".src "+file[0]);}
        File.WriteAllLines(Path.Combine(stage,"files.ddf"),lines,Encoding.ASCII);
        using(var p=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"makecab.exe"),"/V0 /F files.ddf")
            {WorkingDirectory=stage,UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true}))
        {string log=p.StandardOutput.ReadToEnd();p.WaitForExit();if(p.ExitCode!=0)throw new IOException(log);}
        if(!File.Exists(Path.Combine(stage,"payload.cab")))throw new FileNotFoundException("Missing CAB");
    }
    private void Summary()
    {
        uint s;Check(MsiGetSummaryInformationW(db,null,16,out s),"Summary");
        try
        {
            foreach(var p in new[]{R("2","Installation Database"),R("3","App Network Control"),R("4","App Network Control Project"),
                R("7","x64;2052"),R("9",Id()),R("18","Application Network Control source build")})
                Check(MsiSummaryInfoSetPropertyW(s,UInt32.Parse(p[0]),30,0,IntPtr.Zero,p[1]),"Summary string "+p[0]);
            Check(MsiSummaryInfoSetPropertyW(s,1,2,936,IntPtr.Zero,null),"Codepage");
            Check(MsiSummaryInfoSetPropertyW(s,14,3,500,IntPtr.Zero,null),"Installer version");
            Check(MsiSummaryInfoSetPropertyW(s,15,3,2,IntPtr.Zero,null),"Compressed media");
            Check(MsiSummaryInfoPersist(s),"Persist summary");
        }finally{MsiCloseHandle(s);}
    }
    private void Embed()
    {
        uint view;Check(MsiDatabaseOpenViewW(db,"INSERT INTO \u0060_Streams\u0060 (\u0060Name\u0060,\u0060Data\u0060) VALUES (?,?)",out view),"Open streams");
        uint record=MsiCreateRecord(2);
        try{Check(MsiRecordSetStringW(record,1,"payload.cab"),"CAB name");Check(MsiRecordSetStreamW(record,2,Path.Combine(stage,"payload.cab")),"CAB data");
            Check(MsiViewExecute(view,record),"Embed CAB");}finally{MsiCloseHandle(record);MsiCloseHandle(view);}
    }
    private void EmbedFolderGuard()
    {
        uint view;Check(MsiDatabaseOpenViewW(db,"INSERT INTO Binary (Name,Data) VALUES (?,?)",out view),"Open Binary");
        uint record=MsiCreateRecord(2);
        try{
            Check(MsiRecordSetStringW(record,1,"FolderGuard"),"Guard name");
            Check(MsiRecordSetStreamW(record,2,guard),"Guard file");
            Check(MsiViewExecute(view,record),"Embed folder guard");
        }finally{MsiCloseHandle(record);MsiCloseHandle(view);}
    }
    private void Tables()
    {
        Table("Property","Property Value","s72 l0","Property",R("ProductCode",Code),R("ProductLanguage","2052"),R("ProductName","应用联网管控"),
            R("ProductVersion","0.1.6"),R("Manufacturer","App Network Control Project"),R("UpgradeCode","{2BD6FEF0-6455-4F5B-8748-32B2C3832C83}"),
            R("ALLUSERS","1"),R("ARPSYSTEMCOMPONENT","1"),R("REBOOT","ReallySuppress"),R("SecureCustomProperties","ANC_RULES;INSTALLFOLDER"),R("DefaultUIFont","UiFont"));
        Table("Directory","Directory Directory_Parent DefaultDir","s72 S72 l255","Directory",R("TARGETDIR","","SourceDir"),
            R("ProgramFiles64Folder","TARGETDIR","."),R("INSTALLFOLDER","ProgramFiles64Folder","APPNET~1|"+App),R("ProgramMenuFolder","TARGETDIR","."));
        var components=Payload.Select(f=>R("C"+f[0],f[2],"INSTALLFOLDER","256","",f[0])).ToList();
        components.Add(R("CRegistration","{AF05CB72-A02E-43F9-9FE9-40C43A055AF1}","INSTALLFOLDER","260","","RegName"));
        Table("Component","Component ComponentId Directory_ Attributes Condition KeyPath","s72 S38 s72 i2 S255 S72","Component",components.ToArray());
        Table("Feature","Feature Feature_Parent Title Description Display Level Directory_ Attributes","s38 S38 L64 L255 I2 i2 S72 i2","Feature",R("Main","","应用联网管控","","1","1","INSTALLFOLDER","0"));
        Table("FeatureComponents","Feature_ Component_","s38 s72","Feature_ Component_",components.Select(c=>R("Main",c[0])).ToArray());
        Table("CreateFolder","Directory_ Component_","s72 s72","Directory_ Component_",R("INSTALLFOLDER","CRegistration"));
        int seq=0;
        Table("File","File Component_ FileName FileSize Version Language Attributes Sequence","s72 s72 l255 i4 S72 S20 I2 i2","File",
            Payload.Select(f=>{
                seq++;string path=Path.Combine(bin,f[1]);var info=new FileInfo(path);
                string fname="ANC"+seq.ToString("D4")+Path.GetExtension(f[1]).ToUpperInvariant()+"|"+f[1];
                string version=(f[1].EndsWith(".dll") || f[1].EndsWith(".exe"))?FileVersionInfo.GetVersionInfo(path).FileVersion:"";
                return R(f[0],"C"+f[0],fname,info.Length.ToString(),version,"","512",seq.ToString());
            }).ToArray());
        Table("Media","DiskId LastSequence DiskPrompt Cabinet VolumeLabel Source","i2 i2 L64 S255 S32 S72","DiskId",R("1",seq.ToString(),"","#payload.cab","",""));
        string arp=@"Software\Microsoft\Windows\CurrentVersion\Uninstall\AppNetworkControlDesktop";
        Table("Registry","Registry Root Key Name Value Component_","s72 i2 l255 L255 L0 s72","Registry",
            R("RegName","2",arp,"DisplayName","应用联网管控","CRegistration"),R("RegVersion","2",arp,"DisplayVersion","0.1.6","CRegistration"),
            R("RegLocation","2",arp,"InstallLocation","[INSTALLFOLDER]","CRegistration"),
            R("RegIcon","2",arp,"DisplayIcon","[#AppExe],0","CRegistration"),R("RegPublisher","2",arp,"Publisher","App Network Control Project","CRegistration"),
            R("RegUninstall","2",arp,"UninstallString","\"[#AppExe]\" --uninstall","CRegistration"),
            R("RegNoModify","2",arp,"NoModify","#1","CRegistration"),R("RegNoRepair","2",arp,"NoRepair","#1","CRegistration"),
            R("RunTray","2",@"Software\Microsoft\Windows\CurrentVersion\Run","AppNetworkControlNotify","\"[#AppExe]\" --tray","CRegistration"));
        Table("Shortcut","Shortcut Directory_ Name Component_ Target Arguments Description Hotkey Icon_ IconIndex ShowCmd WkDir",
            "s72 s72 l128 s72 s72 S255 L255 I2 S72 I2 I2 S72","Shortcut",
            R("MainShortcut","ProgramMenuFolder","APPNET|应用联网管控","CAppExe","[#AppExe]","","管理应用出站联网设置","","","","1","INSTALLFOLDER"));
        Table("ServiceInstall","ServiceInstall Name DisplayName ServiceType StartType ErrorControl LoadOrderGroup Dependencies StartName Password Arguments Component_ Description",
            "s72 s255 L255 i4 i4 i4 S255 S255 S255 S255 S255 s72 L255","ServiceInstall",
            R("Monitor","AppNetworkControlSvc","应用联网管控后台","16","2","32769","","","","","","CServiceExe","发现应用，订阅网络事件并核对已保存的出站策略。"));
        Table("ServiceControl","ServiceControl Name Event Arguments Wait Component_","s72 l255 i2 L255 I2 s72","ServiceControl",
            R("MonitorControl","AppNetworkControlSvc","163","","1","CServiceExe"));
        Table("RegLocator","Signature_ Root Key Name Type","s72 i2 s255 S255 i2","Signature_",
            R("FrameworkRelease","2",@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full","Release","18"),
            R("RegisteredFolder","2",arp,"InstallLocation","18"));
        Table("Signature","Signature FileName MinVersion MaxVersion MinSize MaxSize MinDate MaxDate Languages",
            "s72 s255 S20 S20 I4 I4 I4 I4 S255","Signature");
        Table("CompLocator","Signature_ ComponentId Type","s72 s38 I2","Signature_");
        Table("IniLocator","Signature_ FileName Section Key Field Type","s72 l255 s96 s128 I2 I2","Signature_");
        Table("DrLocator","Signature_ Parent Path Depth","s72 S72 L255 I2","Signature_ Parent Path");
        Table("AppSearch","Property Signature_","s72 s72","Property Signature_",R("NET48","FrameworkRelease"),R("ANC_REGISTERED_FOLDER","RegisteredFolder"));
        Table("LaunchCondition","Condition Description","s255 l255","Condition",
            R("Installed OR (VersionNT64 AND NET48 >= \"#528040\")","需要 64 位 Windows 和 .NET Framework 4.8。"));
        Table("CustomAction","Action Type Source Target","s72 i2 S72 L255","Action",
            R("RequireRuleChoice","19","","请在“应用和功能”选择卸载并指定规则处理方式，或指定 ANC_RULES=CLEAN / KEEP。"),
            R("CleanNetworkPolicy","3090","AppExe","--cleanup"),
            R("UseRegisteredFolder","51","INSTALLFOLDER","[ANC_REGISTERED_FOLDER]"),
            R("UseLegacyFolder","51","INSTALLFOLDER","[ProgramFiles64Folder]AppNetworkControl"),
            R("SetNewFolderGuard","51","PrepareInstallFolder","prepare new \"[INSTALLFOLDER].\""),
            R("SetExistingFolderGuard","51","PrepareInstallFolder","prepare existing \"[INSTALLFOLDER].\""),
            R("PrepareInstallFolder","3074","FolderGuard","[CustomActionData]"));
        Table("Binary","Name Data","s72 v0","Name");
        string unset="REMOVE~=\"ALL\" AND NOT (ANC_RULES=\"CLEAN\" OR ANC_RULES=\"KEEP\")";
        Wizard(unset);
        Table("InstallExecuteSequence","Action Condition Sequence","s72 S255 I2","Action",
            R("AppSearch","","50"),R("LaunchConditions","","100"),R("CostInitialize","","800"),R("FileCost","","900"),
            R("UseRegisteredFolder","Installed AND ANC_REGISTERED_FOLDER","920"),R("UseLegacyFolder","Installed AND NOT ANC_REGISTERED_FOLDER","930"),R("CostFinalize","","1000"),
            R("InstallValidate","","1400"),R("RequireRuleChoice",unset,"1450"),R("InstallInitialize","","1500"),
            R("SetNewFolderGuard","NOT Installed AND NOT REMOVE","1510"),R("SetExistingFolderGuard","Installed AND NOT REMOVE","1515"),
            R("PrepareInstallFolder","NOT REMOVE","1520"),R("ProcessComponents","","1600"),
            R("UnpublishFeatures","","1800"),R("StopServices","","1900"),R("CleanNetworkPolicy","REMOVE~=\"ALL\" AND ANC_RULES=\"CLEAN\"","1920"),
            R("DeleteServices","","2000"),R("RemoveRegistryValues","","2600"),R("RemoveShortcuts","","3200"),R("RemoveFiles","","3500"),
            R("RemoveFolders","","3600"),R("CreateFolders","","3700"),
            R("InstallFiles","","4000"),R("CreateShortcuts","","4500"),R("WriteRegistryValues","","5000"),
            R("InstallServices","","5800"),R("StartServices","","5900"),R("RegisterUser","","6000"),R("RegisterProduct","","6100"),
            R("PublishFeatures","","6300"),R("PublishProduct","","6400"),R("InstallFinalize","","6600"));
        Table("AdminUISequence","Action Condition Sequence","s72 S255 I2","Action",R("CostInitialize","","800"),R("FileCost","","900"),R("CostFinalize","","1000"),R("ExecuteAction","","1300"));
        Table("AdminExecuteSequence","Action Condition Sequence","s72 S255 I2","Action",
            R("CostInitialize","","800"),R("FileCost","","900"),R("CostFinalize","","1000"),R("InstallValidate","","1400"),
            R("InstallInitialize","","1500"),R("InstallAdminPackage","","3900"),R("InstallFiles","","4000"),R("InstallFinalize","","6600"));
    }
    private void Wizard(string unset)
    {
        const string proceed="NOT Installed OR REINSTALL OR REMOVE OR ADDLOCAL";
        var pages=new[]{
            R("WelcomeDlg","安装应用联网管控","点击“浏览…”选择安装文件夹，也可以直接编辑路径，例如 F:\\AppNetworkControl。请选择本机固定 NTFS 磁盘上的空目录。","安装"),
            R("UpgradeDlg","更新或修复应用联网管控","覆盖安装会保留原安装位置、分组和联网设置。后台服务会短暂重启，流量统计将重新开始。继续前请退出主窗口和托盘。","继续"),
            R("InstalledDlg","已安装应用联网管控","要更新或修复，请关闭此窗口，然后打开同目录的 Install-AppNetworkControl.exe。日常使用可从开始菜单打开应用。","关闭"),
            R("ExitDialog","操作完成","Windows Installer 已完成操作。安装或更新后，可从开始菜单打开“应用联网管控”。","完成"),
            R("UserExit","操作已取消","安装程序已退出。你可以重新打开安装包开始操作。","关闭"),
            R("FatalError","操作未完成","如果更改过安装位置，请检查磁盘和目录权限，或使用默认目录。若从安装程序启动，关闭后会显示错误代码和日志路径。","关闭")
        };
        var dialogs=new List<string[]>{
            R("RuleChoice","50","50","310","116","3","卸载应用联网管控","CancelBtn","CancelBtn","CancelBtn"),
            R("ProgressDlg","50","50","370","210","1","应用联网管控安装程序","Cancel","Cancel","Cancel"),
            R("BrowseFolderDlg","50","50","370","257","3","选择安装文件夹","Drive","Choose","Cancel")
        };
        var controls=new List<string[]>{
            R("RuleChoice","Explain","Text","12","10","286","55","3","","清理将尝试恢复原有出站策略。保留后，规则和全局默认阻止可能继续影响联网。","",""),
            R("RuleChoice","CleanBtn","PushButton","12","77","93","19","3","","清理并卸载","KeepBtn",""),
            R("RuleChoice","KeepBtn","PushButton","111","77","97","19","3","","保留并卸载","CancelBtn",""),
            R("RuleChoice","CancelBtn","PushButton","214","77","84","19","3","","取消","CleanBtn",""),
            R("ProgressDlg","Heading","Text","20","22","330","27","3","","{\\HeadingFont}正在处理","",""),
            R("ProgressDlg","Body","Text","20","62","330","22","3","","请等待 Windows Installer 完成操作。","",""),
            R("ProgressDlg","Status","Text","20","96","330","30","3","","正在准备…","",""),
            R("ProgressDlg","Progress","ProgressBar","20","133","330","12","3","","","",""),
            R("ProgressDlg","Cancel","PushButton","273","174","77","20","3","","取消","Cancel",""),
            R("BrowseFolderDlg","Heading","Text","20","16","330","29","3","","{\\HeadingFont}选择安装文件夹","",""),
            R("BrowseFolderDlg","LookIn","Text","20","52","62","16","3","","查找位置","",""),
            R("BrowseFolderDlg","Drive","DirectoryCombo","86","49","264","78","131075","ANC_BROWSE_FOLDER","","Folders",""),
            R("BrowseFolderDlg","Folders","DirectoryList","20","78","330","100","3","ANC_BROWSE_FOLDER","","SelectedPath",""),
            R("BrowseFolderDlg","PathLabel","Text","20","187","55","16","3","","文件夹","",""),
            R("BrowseFolderDlg","SelectedPath","PathEdit","78","184","272","19","3","ANC_BROWSE_FOLDER","","Choose",""),
            R("BrowseFolderDlg","Choose","PushButton","187","221","77","20","3","","选择文件夹","Cancel",""),
            R("BrowseFolderDlg","Cancel","PushButton","273","221","77","20","3","","取消","Drive","")
        };
        var events=new List<string[]>{
            R("RuleChoice","CleanBtn","[ANC_RULES]","CLEAN","1","1"),
            R("RuleChoice","CleanBtn","EndDialog","Return","1","2"),
            R("RuleChoice","KeepBtn","[ANC_RULES]","KEEP","1","1"),
            R("RuleChoice","KeepBtn","EndDialog","Return","1","2"),
            R("RuleChoice","CancelBtn","EndDialog","Exit","1","1"),
            R("ProgressDlg","Cancel","EndDialog","Exit","1","1"),
            R("BrowseFolderDlg","Choose","[INSTALLFOLDER]","[ANC_BROWSE_FOLDER]","1","1"),
            R("BrowseFolderDlg","Choose","SetTargetPath","INSTALLFOLDER","1","2"),
            R("BrowseFolderDlg","Choose","NewDialog","WelcomeDlg","1","3"),
            R("BrowseFolderDlg","Cancel","NewDialog","WelcomeDlg","1","1")
        };
        foreach(var page in pages)
        {
            string id=page[0];
            bool confirm=id=="WelcomeDlg" || id=="UpgradeDlg";
            bool chooseLocation=id=="WelcomeDlg";
            dialogs.Add(R(id,"50","50","370","210","3","应用联网管控安装程序","Primary","Primary",confirm?"Cancel":"Primary"));
            controls.Add(R(id,"Heading","Text","20","22","330","29","3","","{\\HeadingFont}"+page[1],"",""));
            controls.Add(R(id,"Body","Text","20","65","330","53","3","",page[2],"",""));
            if(confirm)
            {
                controls.Add(R(id,"Location","Text","20","116","330","16","3","",chooseLocation?"安装位置":"安装位置：[INSTALLFOLDER]","",""));
                if(chooseLocation)
                {
                    controls.Add(R(id,"Path","PathEdit","20","135","250","19","3","INSTALLFOLDER","","Browse",""));
                    controls.Add(R(id,"Browse","PushButton","278","134","72","20","3","","浏览…","Primary",""));
                    events.Add(R(id,"Browse","[ANC_BROWSE_FOLDER]","[INSTALLFOLDER]","1","1"));
                    events.Add(R(id,"Browse","NewDialog","BrowseFolderDlg","1","2"));
                    events.Add(R(id,"Primary","SetTargetPath","INSTALLFOLDER","1","1"));
                }
                controls.Add(R(id,"Cancel","PushButton","273","174","77","20","3","","取消",chooseLocation?"Path":"Primary",""));
                events.Add(R(id,"Cancel","EndDialog","Exit","1","1"));
            }
            controls.Add(R(id,"Primary","PushButton",confirm?"187":"273","174","77","20","3","",page[3],confirm?"Cancel":"Primary",""));
            events.Add(R(id,"Primary","EndDialog","Return","1",chooseLocation?"2":"1"));
        }
        Table("TextStyle","TextStyle FaceName Size Color StyleBits","s72 l32 i2 I4 I2","TextStyle",
            R("UiFont","Microsoft YaHei UI","9","",""),R("HeadingFont","Microsoft YaHei UI","16","","1"));
        Table("Dialog","Dialog HCentering VCentering Width Height Attributes Title Control_First Control_Default Control_Cancel",
            "s72 i2 i2 i2 i2 i4 L128 s50 S50 S50","Dialog",dialogs.ToArray());
        Table("Control","Dialog_ Control Type X Y Width Height Attributes Property Text Control_Next Help",
            "s72 s50 s20 i2 i2 i2 i2 i4 S50 L0 S50 L50","Dialog_ Control",controls.ToArray());
        Table("ControlEvent","Dialog_ Control_ Event Argument Condition Ordering","s72 s50 s50 l255 S255 I2","Dialog_ Control_ Event Argument Condition",
            events.ToArray());
        Table("EventMapping","Dialog_ Control_ Event Attribute","s72 s50 s50 s50","Dialog_ Control_ Event",
            R("ProgressDlg","Progress","SetProgress","Progress"),R("ProgressDlg","Status","ActionText","Text"));
        Table("InstallUISequence","Action Condition Sequence","s72 S255 I2","Action",R("AppSearch","","50"),R("LaunchConditions","","100"),
            R("CostInitialize","","800"),R("FileCost","","900"),
            R("UseRegisteredFolder","Installed AND ANC_REGISTERED_FOLDER","920"),R("UseLegacyFolder","Installed AND NOT ANC_REGISTERED_FOLDER","930"),R("CostFinalize","","1000"),
            R("WelcomeDlg","NOT Installed AND NOT REMOVE AND ANC_LAUNCHER_READY <> \"1\"","1030"),
            R("UpgradeDlg","Installed AND REINSTALL AND NOT REMOVE","1050"),
            R("InstalledDlg","NOT ("+proceed+")","1070"),
            R("RuleChoice",unset,"1100"),R("ProgressDlg",proceed,"1250"),R("ExecuteAction",proceed,"1300"),
            R("ExitDialog",proceed,"-1"),R("UserExit","","-2"),R("FatalError","","-3"));
    }
    private void Build()
    {
        Cabinet();Check(MsiOpenDatabaseW(Path.Combine(stage,"Product.msi"),new IntPtr(3),out db),"Create MSI");
        try
        {
            File.WriteAllText(Path.Combine(stage,"_ForceCodepage.idt"),"\r\n\r\n936\t_ForceCodepage\r\n",Encoding.ASCII);
            Check(MsiDatabaseImportW(db,stage,"_ForceCodepage.idt"),"Set database codepage");
            Summary();Tables();Embed();EmbedFolderGuard();Check(MsiDatabaseCommit(db),"Commit MSI");
        }finally{MsiCloseHandle(db);}
    }
    public static int Main(string[] args)
    {
        try{new AuthorMsi(Path.GetFullPath(args[0]),Path.GetFullPath(args[1]),Path.GetFullPath(args[2])).Build();return 0;}
        catch(Exception e){Console.Error.WriteLine(e);return 1;}
    }
}
