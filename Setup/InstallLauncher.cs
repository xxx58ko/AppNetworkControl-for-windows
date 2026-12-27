using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

internal static class InstallLauncher
{
    private const string ProductCode = "{B513088F-6CAB-42A2-BCD3-CB7F47670744}";
    private const string Release = "0.1.6";
    private const string Caption = "应用联网管控安装程序";

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetProductInfoW(string product, string property, StringBuilder value, ref uint length);

    private static string ChooseInstallFolder()
    {
        using (var form = new Form {
            Text = Caption, ClientSize = new Size(570, 224), Font = new Font("Microsoft YaHei UI", 9),
            AutoScaleMode = AutoScaleMode.Dpi, FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterScreen, MaximizeBox = false, MinimizeBox = false
        })
        using (var titleFont = new Font(form.Font.FontFamily, 15, FontStyle.Bold))
        {
            var title = new Label { Text = "安装应用联网管控", Location = new Point(22, 16), AutoSize = true, Font = titleFont };
            var hint = new Label { Text = "浏览并选择上级文件夹，安装程序会在其中使用 AppNetworkControl 子目录。\r\n例如选择 F 盘，程序会装到 F:\\AppNetworkControl。也可直接编辑完整路径。",
                Location = new Point(23, 56), Size = new Size(524, 53) };
            var path = new TextBox { Location = new Point(24, 120), Width = 425, AccessibleName = "安装位置",
                Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AppNetworkControl") };
            var browse = new Button { Text = "浏览…", Location = new Point(461, 117), Size = new Size(85, 29) };
            var next = new Button { Text = "安装", Location = new Point(351, 173), Size = new Size(91, 30) };
            var cancel = new Button { Text = "取消", Location = new Point(454, 173), Size = new Size(92, 30), DialogResult = DialogResult.Cancel };
            string selected = null;
            browse.Click += delegate {
                try
                {
                    string parent = SystemFolderPicker.PickParent(form.Handle, path.Text);
                    if (parent != null) path.Text = Path.Combine(parent, "AppNetworkControl");
                }
                catch (Exception error) { MessageBox.Show(form, error.Message, Caption, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            };
            next.Click += delegate {
                try
                {
                    InstallFolderGuard.Validate(path.Text.Trim(), false, false);
                    selected = Path.GetFullPath(path.Text.Trim()).TrimEnd('\\');
                    form.DialogResult = DialogResult.OK;
                }
                catch (Exception error) { MessageBox.Show(form, error.Message, "安装位置不可用", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            };
            form.Controls.AddRange(new Control[] { title, hint, path, browse, next, cancel });
            form.AcceptButton = next;
            form.CancelButton = cancel;
            return form.ShowDialog() == DialogResult.OK ? selected : null;
        }
    }

    [STAThread]
    private static int Main()
    {
        Application.EnableVisualStyles();
        try
        {
            string package = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "AppNetworkControl-" + Release + "-x64.msi");
            if (!File.Exists(package))
                throw new FileNotFoundException("请完整解压安装包。安装程序和 MSI 须放在同一个目录。");
            var installed = new StringBuilder(64);
            uint length = (uint)installed.Capacity;
            uint status = MsiGetProductInfoW(ProductCode, "VersionString", installed, ref length);
            if (status != 0 && status != 1605)
                throw new Win32Exception((int)status);
            if (status == 0 && new Version(installed.ToString()) > new Version(Release))
                throw new InvalidOperationException("这台电脑已安装更高版本。请使用对应版本的安装程序。");
            string location = status == 1605 ? ChooseInstallFolder() : null;
            if (status == 1605 && location == null) return 1602;

            string log = Path.Combine(Path.GetTempPath(), "AppNetworkControl-" + Guid.NewGuid().ToString("N") + ".log");
            string args = "/i \"" + package + "\" /qf /norestart /l*v \"" + log + "\"";
            if (status == 0) args += " REINSTALL=ALL REINSTALLMODE=vomus";
            else args += " INSTALLFOLDER=\"" + location + "\" ANC_LAUNCHER_READY=1";
            using (var installer = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), args)
                { UseShellExecute = false, CreateNoWindow = true }))
            {
                installer.WaitForExit();
                int code = installer.ExitCode;
                if (code == 3010)
                    MessageBox.Show("安装已完成。请重启 Windows 以替换正在使用的文件。", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                else if (code != 0 && code != 1602 && code != 1223)
                    MessageBox.Show("Windows Installer 返回 " + code + "。\r\n\r\n安装日志：\r\n" + log,
                        Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return code;
            }
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
