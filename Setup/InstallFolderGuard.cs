using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

internal static class InstallFolderGuard
{
    private static readonly HashSet<string> Trusted = new HashSet<string>(StringComparer.Ordinal) {
        "S-1-5-18", "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // Windows Modules Installer
    };
    private const int Control = 0x00040000 | 0x00080000 | 0x10000000 | 0x40000000;
    private const int Rewrite = 0x00010000 | 0x00000010 | 0x00000100;

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint QueryDosDeviceW(string device, StringBuilder target, int length);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr attributes,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int informationClass,out ulong data,uint length);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    private static extern uint GetSecurityInfo(SafeFileHandle file,int objectType,uint securityInfo,
        IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll", ExactSpelling=true)]
    private static extern IntPtr LocalFree(IntPtr address);

    private static RawSecurityDescriptor ReadDescriptor(string path)
    {
        // Read the object itself, without following junctions, and exclude renames while inspecting its ACL.
        using(var file=CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
        {
            ulong attributeTag;
            if(file.IsInvalid || !GetFileInformationByHandleEx(file,9,out attributeTag,8))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),path);
            if(((FileAttributes)(uint)attributeTag & FileAttributes.ReparsePoint)!=0)
                throw new IOException("目录或安装文件不能是链接或挂载点：" + path);
            IntPtr native;
            uint code=GetSecurityInfo(file,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out native);
            if(code!=0)throw new System.ComponentModel.Win32Exception((int)code,path);
            try {
                var bytes=new byte[checked((int)GetSecurityDescriptorLength(native))];
                Marshal.Copy(native,bytes,0,bytes.Length);
                return new RawSecurityDescriptor(bytes,0);
            }finally{LocalFree(native);}
        }
    }
    private static void CheckSecurity(string path, bool root, bool parent)
    {
        var descriptor=ReadDescriptor(path);
        if (!Trusted.Contains(descriptor.Owner.Value) || descriptor.DiscretionaryAcl == null)
            throw new UnauthorizedAccessException("安装路径必须由管理员、系统或 Windows Modules Installer 拥有：" + path);
        int unsafeRights = Control | 0x40; // WRITE_DAC, WRITE_OWNER, DELETE_CHILD and generic rights
        if (!root) unsafeRights |= Rewrite;
        if (!parent) unsafeRights |= 0x2 | 0x4;
        foreach (GenericAce rule in descriptor.DiscretionaryAcl)
        {
            var ace = rule as QualifiedAce;
            if (ace == null || ace.AceQualifier != AceQualifier.AccessAllowed || Trusted.Contains(ace.SecurityIdentifier.Value)) continue;
            if ((ace.AceFlags & AceFlags.InheritOnly) != 0 && (parent || ace.SecurityIdentifier.Value=="S-1-3-0")) continue;
            if ((ace.AccessMask & unsafeRights) != 0)
                throw new UnauthorizedAccessException("安装路径的权限允许普通账户修改受保护的程序位置：" + path);
        }
    }

    internal static void Validate(string raw, bool existingInstall, bool prepare)
    {
        if (String.IsNullOrWhiteSpace(raw) || raw.Length < 4 || raw[1] != ':' || raw[2] != '\\' || raw.StartsWith(@"\\", StringComparison.Ordinal))
            throw new IOException("请选择本机固定磁盘上的目录。");
        string path=Path.GetFullPath(raw).TrimEnd('\\');
        if(path.Length<4)throw new IOException("请选择磁盘根目录下的应用文件夹。");
        string root=Path.GetPathRoot(path);
        var drive=new DriveInfo(root);
        var device=new StringBuilder(4096);
        if (drive.DriveType != DriveType.Fixed || !String.Equals(drive.DriveFormat,"NTFS",StringComparison.OrdinalIgnoreCase)
            || QueryDosDeviceW(root.Substring(0,2),device,device.Capacity)==0
            || !device.ToString().StartsWith(@"\Device\HarddiskVolume",StringComparison.OrdinalIgnoreCase))
            throw new IOException("安装目录必须位于本机固定 NTFS 磁盘。");
        var parent=Directory.GetParent(path);
        if (parent == null || !parent.Exists || path.Length > 200)
            throw new IOException("请输入现有父目录下的安装文件夹，例如 F:\\AppNetworkControl。");
        var parents=new Stack<DirectoryInfo>();
        for(var directory=parent;directory!=null;directory=directory.Parent)parents.Push(directory);
        while(parents.Count>0)
        {
            var directory=parents.Pop();
            CheckSecurity(directory.FullName,directory.Parent==null,true);
        }
        if (!Directory.Exists(path) && prepare)
        {
            var acl=new DirectorySecurity();
            acl.SetSecurityDescriptorSddlForm("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");
            Directory.CreateDirectory(path,acl);
        }
        if (Directory.Exists(path))
        {
            CheckSecurity(path,false,false);
            foreach(string child in Directory.EnumerateFileSystemEntries(path))
            {
                if(!existingInstall)throw new IOException("请选择空目录或输入一个新目录。");
                CheckSecurity(child,false,false);
            }
        }
        else if (File.Exists(path))
            throw new IOException("安装位置与现有文件重名。");
    }

    private static int Main(string[] args)
    {
        try
        {
            if(args.Length != 3 || (args[0] != "inspect" && args[0] != "prepare") || (args[1] != "new" && args[1] != "existing"))
                return 2;
            bool prepare=args[0]=="prepare";
            if(prepare && !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                return 5;
            Validate(args[2],args[1]=="existing",prepare);
            return 0;
        }
        catch(Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
