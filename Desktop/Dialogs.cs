using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace AppNetworkControl
{
    internal static class Dialogs
    {
        internal static readonly Color Ink=Color.FromArgb(31,45,59),Blue=Color.FromArgb(25,91,156),Red=Color.FromArgb(177,47,52);
        internal static Font Ui(float size,FontStyle style){return new Font("Microsoft YaHei UI",size,style);}
        internal static Button Button(string caption,EventHandler click)
        {
            var button=new Button{Text=caption,AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Padding=new Padding(8,3,8,3),Margin=new Padding(3)};
            button.Click+=click;return button;
        }
        internal static Label Label(string caption,float size,FontStyle style)
        {return new Label{Text=caption,Font=Ui(size,style),ForeColor=Ink,AutoSize=true,Margin=new Padding(4,6,4,6)};}
        internal static FlowLayoutPanel Row(){return new FlowLayoutPanel{AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,WrapContents=true,Padding=new Padding(0,2,0,2)};}
        internal static Form Window(string title,int width,int height)
        {
            return new Form{Text=title,Font=Ui(9,FontStyle.Regular),StartPosition=FormStartPosition.CenterScreen,
                MinimumSize=new Size(width,height),Size=new Size(width,height),AutoScaleMode=AutoScaleMode.Dpi,ShowIcon=false};
        }
        internal static int Choose(string title,string message,params string[] choices)
        {
            using(var form=Window(title,550,270))
            {
                int result=-1;
                var layout=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(18),ColumnCount=1,RowCount=2};
                layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                layout.Controls.Add(new TextBox{Text=message,Multiline=true,ReadOnly=true,BorderStyle=BorderStyle.None,Dock=DockStyle.Fill,BackColor=form.BackColor,ScrollBars=ScrollBars.Vertical,TabStop=false});
                var row=Row();for(int i=0;i<choices.Length;i++){int n=i;row.Controls.Add(Button(choices[i],delegate{result=n;form.Close();}));}
                row.Controls.Add(Button("关闭",delegate{form.Close();}));layout.Controls.Add(row,0,1);form.Controls.Add(layout);form.ShowDialog();return result;
            }
        }
        internal static bool ValidTarget(ApplicationEntry app,Access access)
        {
            if(app.Executables.Count!=0 || app.ServiceName!=null || app.PackageSid!=null || access==Access.Block)return true;
            Program.Notice("此条目还没有能写入系统规则的程序路径、软件包或服务身份。请先添加或确认组件。");return false;
        }
        internal static Conflict[] Conflicts(FirewallResult preview,out bool proceed)
        {
            proceed=false;
            if(preview.Ok && preview.Conflicts.Length==0){proceed=true;return new Conflict[0];}
            using(var form=Window("核对现有出站允许规则",850,530))
            {
                var table=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(14),ColumnCount=1,RowCount=4};
                table.RowStyles.Add(new RowStyle(SizeType.AutoSize));table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                table.RowStyles.Add(new RowStyle(SizeType.Percent,100));table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                table.Controls.Add(Label("勾选授权临时禁用的规则",14,FontStyle.Bold),0,0);
                table.Controls.Add(new Label{AutoSize=true,MaximumSize=new Size(780,100),Text=preview.Ok?
                    "未勾选和受组织管理的规则将保留。切回“默认允许”时会尝试恢复本次修改。":"检查不完整 · "+String.Join(" · ",preview.Messages.Take(3))},0,1);
                var list=new ListView{View=View.Details,CheckBoxes=true,FullRowSelect=true,Dock=DockStyle.Fill};
                list.Columns.Add("现有规则",280);list.Columns.Add("程序 / 软件包 / 服务",340);list.Columns.Add("来源",115);
                foreach(var c in preview.Conflicts)
                {
                    var item=new ListViewItem(c.Title??c.Name){Tag=c,ForeColor=c.Writable?Ink:Color.DimGray};
                    item.SubItems.Add(String.Join("  ",new[]{c.Program,c.Package,c.Service}.Where(v=>!String.IsNullOrWhiteSpace(v)&&v!="Any")));
                    item.SubItems.Add((c.Source??"未知")+(c.Writable?"":" · 只读"));list.Items.Add(item);
                }
                list.ItemCheck+=delegate(object s,ItemCheckEventArgs e){if(!((Conflict)list.Items[e.Index].Tag).Writable)e.NewValue=CheckState.Unchecked;};
                table.Controls.Add(list,0,2);var buttons=Row();Conflict[] chosen=null;
                buttons.Controls.Add(Button("勾选全部可修改项",delegate{foreach(ListViewItem item in list.Items)item.Checked=((Conflict)item.Tag).Writable;}));
                buttons.Controls.Add(Button("按所选项继续",delegate{chosen=list.CheckedItems.Cast<ListViewItem>().Select(i=>(Conflict)i.Tag).ToArray();form.Close();}));
                buttons.Controls.Add(Button("全部保留并继续",delegate{chosen=new Conflict[0];form.Close();}));
                buttons.Controls.Add(Button("取消",delegate{form.Close();}));table.Controls.Add(buttons,0,3);form.Controls.Add(table);form.ShowDialog();
                proceed=chosen!=null;return chosen??new Conflict[0];
            }
        }
    }
}
