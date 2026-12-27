using System;
using System.IO;
using System.Runtime.InteropServices;

internal static class SystemFolderPicker
{
    private const uint PickFolders = 0x20, ForceFileSystem = 0x40, PathMustExist = 0x800, NoCurrentDirectoryChange = 0x8;
    private const int Canceled = unchecked((int)0x800704C7);
    private static readonly Guid FileOpenDialog = new Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7");

    [ComImport, Guid("42F85136-DB7E-439C-85F1-E4075D135FC8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr owner);
        void SetFileTypes(uint count, IntPtr filters);
        void SetFileTypeIndex(uint index);
        void GetFileTypeIndex(out uint index);
        void Advise(IntPtr events, out uint cookie);
        void Unadvise(uint cookie);
        void SetOptions(uint options);
        void GetOptions(out uint options);
        void SetDefaultFolder(IShellItem item);
        void SetFolder(IShellItem item);
        void GetFolder(out IShellItem item);
        void GetCurrentSelection(out IShellItem item);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetFileName(out IntPtr name);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void GetResult(out IShellItem item);
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr bindContext, ref Guid handler, ref Guid iid, out IntPtr result);
        void GetParent(out IShellItem parent);
        void GetDisplayName(uint nameType, out IntPtr name);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHCreateItemFromParsingName(string path, IntPtr bindContext, ref Guid iid, out IShellItem item);

    internal static string PickParent(IntPtr owner, string installationPath)
    {
        var dialog = (IFileDialog)Activator.CreateInstance(Type.GetTypeFromCLSID(FileOpenDialog));
        try
        {
            uint options;
            dialog.GetOptions(out options);
            dialog.SetOptions(options | PickFolders | ForceFileSystem | PathMustExist | NoCurrentDirectoryChange);
            dialog.SetTitle("选择安装位置的上级文件夹");
            dialog.SetOkButtonLabel("选择文件夹");
            DirectoryInfo parent;
            try { parent = Directory.GetParent(installationPath); }
            catch (ArgumentException) { parent = null; }
            if (parent != null && parent.Exists)
            {
                IShellItem initial;
                Guid iid = typeof(IShellItem).GUID;
                if (SHCreateItemFromParsingName(parent.FullName, IntPtr.Zero, ref iid, out initial) >= 0)
                {
                    try { dialog.SetFolder(initial); }
                    finally { Marshal.FinalReleaseComObject(initial); }
                }
            }
            int result = dialog.Show(owner);
            if (result == Canceled) return null;
            Marshal.ThrowExceptionForHR(result);
            IShellItem selection;
            dialog.GetResult(out selection);
            try
            {
                IntPtr path;
                selection.GetDisplayName(0x80058000, out path); // SIGDN_FILESYSPATH
                try { return Marshal.PtrToStringUni(path); }
                finally { Marshal.FreeCoTaskMem(path); }
            }
            finally { Marshal.FinalReleaseComObject(selection); }
        }
        finally { Marshal.FinalReleaseComObject(dialog); }
    }
}
