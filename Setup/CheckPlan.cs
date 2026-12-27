using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Runs Windows Installer's search and costing actions without executing an installation.
internal static class CheckPlan
{
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiOpenPackageExW(string file,uint flags,out uint handle);
    [DllImport("msi.dll")]static extern uint MsiSetInternalUI(uint level,IntPtr window);
    [DllImport("msi.dll")]static extern uint MsiCloseHandle(uint handle);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiEnableLogW(uint mode,string file,uint attrs);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiDoActionW(uint session,string action);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiGetPropertyW(uint session,string name,StringBuilder text,ref uint length);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiGetTargetPathW(uint session,string name,StringBuilder text,ref uint length);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiSetTargetPathW(uint session,string name,string path);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern uint MsiSetPropertyW(uint session,string key,string value);
    [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern int MsiEvaluateConditionW(uint session,string expression);
    private static void Check(bool ok,string label){if(!ok)throw new InvalidDataException(label);}
    private static void Win(uint rc,string what){if(rc!=0)throw new InvalidOperationException(what+" · Windows Installer "+rc);}
    public static int Main(string[] args)
    {
        try
        {
            if(args.Length==2)MsiEnableLogW(0x1fff,args[1],0);
            MsiSetInternalUI(2,IntPtr.Zero);uint session;Win(MsiOpenPackageExW(args[0],1,out session),"Open package");
            try
            {
                foreach(string a in new[]{"AppSearch","CostInitialize","FileCost","CostFinalize"})Win(MsiDoActionW(session,a),a);
                uint n=4096;var release=new StringBuilder((int)n);Win(MsiGetPropertyW(session,"NET48",release,ref n),"Read framework");
                Check(MsiEvaluateConditionW(session,"VersionNT64 AND NET48 >= \"#528040\"")==1,"Framework launch condition: "+release);
                n=4096;var path=new StringBuilder((int)n);Win(MsiGetTargetPathW(session,"INSTALLFOLDER",path,ref n),"Resolve target");
                Check(String.Equals(path.ToString().TrimEnd('\\'),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"AppNetworkControl"),StringComparison.OrdinalIgnoreCase),"Install location: "+path);
                if(MsiEvaluateConditionW(session,"Installed AND NOT ANC_REGISTERED_FOLDER")==1)
                {
                    Win(MsiSetPropertyW(session,"INSTALLFOLDER",Path.Combine(Path.GetPathRoot(path.ToString()),"UnexpectedUpgradeLocation")),"Simulate override");
                    Win(MsiDoActionW(session,"UseLegacyFolder"),"Restore legacy path");
                    n=4096;path.Clear();Win(MsiGetPropertyW(session,"INSTALLFOLDER",path,ref n),"Read restored legacy path");
                    Check(String.Equals(path.ToString().TrimEnd('\\'),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"AppNetworkControl"),StringComparison.OrdinalIgnoreCase),"Legacy upgrade location: "+path);
                }
                const string clean="REMOVE~=\"ALL\" AND ANC_RULES=\"CLEAN\"";
                Check(MsiEvaluateConditionW(session,clean)==0,"Fresh install must skip cleanup");
                Win(MsiSetPropertyW(session,"REMOVE","ALL"),"Remove scenario");
                Check(MsiEvaluateConditionW(session,"REMOVE~=\"ALL\" AND NOT (ANC_RULES=\"CLEAN\" OR ANC_RULES=\"KEEP\")")==1,"Removal needs an explicit choice");
                Win(MsiSetPropertyW(session,"ANC_RULES","KEEP"),"Keep choice");Check(MsiEvaluateConditionW(session,clean)==0,"Keep must skip cleanup");
                Win(MsiSetPropertyW(session,"ANC_RULES","CLEAN"),"Clean choice");Check(MsiEvaluateConditionW(session,clean)==1,"Clean must run cleanup");
                Console.WriteLine("PASS: Windows Installer planned the protected x64 location, detected .NET "+release+", and evaluated install/keep/clean conditions.");
            }finally{MsiCloseHandle(session);}return 0;
        }catch(Exception error){Console.Error.WriteLine(error.Message);return 1;}
    }
}
