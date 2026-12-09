using System.Diagnostics;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WinSbom.Core.Util;

public sealed class PeDetails
{
    public string? FileVersion { get; set; }
    public string? ProductVersion { get; set; }
    public string? ProductName { get; set; }
    public string? CompanyName { get; set; }
    public string? FileDescription { get; set; }
    public string? OriginalFilename { get; set; }
    public string? Signer { get; set; }
    public bool IsManaged { get; set; }
    public string? AssemblyName { get; set; }
    public string? AssemblyVersion { get; set; }
    public List<(string Name, string Version)> AssemblyReferences { get; } = new();
}

/// <summary>Reads version resources, Authenticode signer and .NET metadata from PE files.</summary>
public static class FileInspector
{
    public const long MaxHashBytes = 1L << 30; // 1 GiB

    public static string? Sha256(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > MaxHashBytes) return null;
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
        }
        catch { return null; }
    }

    /// <summary>
    /// Adds SHA-256 and SHA-512 of the file (one read). SHA-512 of the deployable file is required by BSI TR-03183-2;
    /// SHA-256 is kept for tooling that expects it. Also records the file name and size.
    /// </summary>
    public static void AddHashes(WinSbom.Core.Model.Component c, string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return;
            c.SetProperty("bsi:component:filename", fi.Name);
            c.SetProperty("winsbom:file-size", fi.Length.ToString());
            if (fi.Length > MaxHashBytes) return;
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            using var h256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var h512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            var buf = new byte[1 << 16];
            int n;
            while ((n = s.Read(buf, 0, buf.Length)) > 0) { h256.AppendData(buf, 0, n); h512.AppendData(buf, 0, n); }
            c.Hashes.RemoveAll(h => h.Alg is "SHA-256" or "SHA-512");
            c.Hashes.Add(new WinSbom.Core.Model.HashValue { Alg = "SHA-256", Content = Convert.ToHexString(h256.GetHashAndReset()).ToLowerInvariant() });
            c.Hashes.Add(new WinSbom.Core.Model.HashValue { Alg = "SHA-512", Content = Convert.ToHexString(h512.GetHashAndReset()).ToLowerInvariant() });
        }
        catch { }
    }

    public static string? Sha512(string path)
    {
        try
        {
            using var s = File.OpenRead(path);
            return Convert.ToHexString(SHA512.HashData(s)).ToLowerInvariant();
        }
        catch { return null; }
    }

    public static PeDetails Inspect(string path, bool readSigner = true)
    {
        var d = new PeDetails();
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            d.FileVersion = NullIfEmpty(vi.FileVersion);
            d.ProductVersion = NullIfEmpty(vi.ProductVersion);
            d.ProductName = NullIfEmpty(vi.ProductName);
            d.CompanyName = NullIfEmpty(vi.CompanyName);
            d.FileDescription = NullIfEmpty(vi.FileDescription);
            d.OriginalFilename = NullIfEmpty(vi.OriginalFilename);
            // On non-Windows FileVersionInfo has no data; fall back to numeric parts if present
            if (d.FileVersion == null && vi.FileMajorPart + vi.FileMinorPart + vi.FileBuildPart + vi.FilePrivatePart > 0)
                d.FileVersion = $"{vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart}.{vi.FilePrivatePart}";
        }
        catch { /* not a PE or no resources */ }

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new PEReader(fs);
            if (pe.HasMetadata)
            {
                var md = pe.GetMetadataReader();
                if (md.IsAssembly)
                {
                    d.IsManaged = true;
                    var def = md.GetAssemblyDefinition();
                    d.AssemblyName = md.GetString(def.Name);
                    d.AssemblyVersion = def.Version.ToString();
                    foreach (var h in md.AssemblyReferences)
                    {
                        var r = md.GetAssemblyReference(h);
                        d.AssemblyReferences.Add((md.GetString(r.Name), r.Version.ToString()));
                    }
                }
            }
        }
        catch { /* native or unreadable */ }

        if (readSigner && OperatingSystem.IsWindows())
            d.Signer = GetSigner(path);
        return d;
    }

    /// <summary>Embedded Authenticode signer subject (catalog-signed OS files report null).</summary>
    public static string? GetSigner(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            var subject = cert.Subject;
            // Prefer CN=...
            foreach (var part in subject.Split(','))
            {
                var t = part.Trim();
                if (t.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return t[3..].Trim('"');
            }
            return subject;
        }
        catch { return null; }
    }

    public static bool IsPe(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".exe" or ".dll" or ".sys" or ".ocx" or ".drv" or ".cpl" or ".scr" or ".tmx";
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
