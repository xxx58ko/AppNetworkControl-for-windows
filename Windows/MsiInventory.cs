using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace AppNetworkControl { internal static class MsiInventory
{
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiEnumComponentsW(uint index, StringBuilder component);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiEnumClientsW(string component, uint index, StringBuilder product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int MsiGetComponentPathW(string product, string component, StringBuilder path, ref uint count);

    private static string LocalFile(string product, string component)
    {
        uint capacity = 512;
        StringBuilder value = new StringBuilder((int)capacity);
        int state = MsiGetComponentPathW(product, component, value, ref capacity);
        if (state == -3 && capacity < 32768) // INSTALLSTATE_MOREDATA
        {
            capacity++;
            value = new StringBuilder((int)capacity);
            state = MsiGetComponentPathW(product, component, value, ref capacity);
        }
        return state == 3 ? value.ToString() : null; // INSTALLSTATE_LOCAL
    }


    public static Dictionary<string, HashSet<string>> Read()
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        for (uint i=0; ; i++)
        {
            StringBuilder code = new StringBuilder(39);
            uint rc = MsiEnumComponentsW(i, code);
            if (rc == 259) break;
            if (rc != 0) throw new Win32Exception((int)rc);
            string component = code.ToString();
            for (uint k=0; ; k++)
            {
                StringBuilder product = new StringBuilder(39);
                rc = MsiEnumClientsW(component,k,product);
                if (rc == 259 || rc == 1607) break;
                if (rc != 0) throw new Win32Exception((int)rc);
                string path = LocalFile(product.ToString(),component);
                if (!Inventory.IsLocalExe(path)) continue;
                HashSet<string> owners;
                if (!map.TryGetValue(path,out owners)) map[path] = owners = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                owners.Add(product.ToString());
            }
        }
        return map;
    }
} }
