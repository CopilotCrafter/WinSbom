using System.Runtime.Versioning;
using Microsoft.Win32;

namespace WinSbom.Core.Util;

/// <summary>Small registry helpers (Windows only).</summary>
[SupportedOSPlatform("windows")]
public static class Reg
{
    public static RegistryKey? Open(RegistryHive hive, RegistryView view, string path)
    {
        try { return RegistryKey.OpenBaseKey(hive, view).OpenSubKey(path, false); }
        catch { return null; }
    }

    public static string? Str(RegistryKey k, string name)
    {
        try
        {
            var v = k.GetValue(name);
            return v switch
            {
                null => null,
                string s => string.IsNullOrWhiteSpace(s) ? null : s.Trim(),
                string[] arr => string.Join(";", arr),
                byte[] => null,
                _ => v.ToString(),
            };
        }
        catch { return null; }
    }

    public static int? Int(RegistryKey k, string name)
    {
        try
        {
            return k.GetValue(name) switch
            {
                int i => i,
                long l => (int)l,
                string s when int.TryParse(s, out var i) => i,
                _ => null,
            };
        }
        catch { return null; }
    }

    public static IEnumerable<string> SubKeys(RegistryKey k)
    {
        try { return k.GetSubKeyNames(); } catch { return Array.Empty<string>(); }
    }

    public static RegistryKey? Sub(RegistryKey k, string name)
    {
        try { return k.OpenSubKey(name, false); } catch { return null; }
    }
}
