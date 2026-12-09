using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using WinSbom.Core.CycloneDx;
using WinSbom.Core.Model;
using WinSbom.Core.Util;
using WinSbom.Core.Vuln;

namespace WinSbom.Core.Release;

/// <summary>
/// Release gate for CRA Annex I Part I (2)(a): "made available on the market without known exploitable vulnerabilities".
/// Every finding must have a decision; exploited or affected findings above the threshold block the release.
/// </summary>
public static class ReleaseGate
{
    public sealed record GateResult(bool Passed, List<string> Reasons);

    public static GateResult Evaluate(List<Finding> findings, TriageStore triage, int blockSeverityRank = 3, Confidence requireVerdictFrom = Confidence.Medium)
    {
        var reasons = new List<string>();
        foreach (var f in findings)
        {
            var t = triage.Get(f);
            var status = t?.Status ?? TriageStatus.Open;
            var stale = triage.IsStale(f);
            if (f.Exploited && status is TriageStatus.Open or TriageStatus.Affected)
                reasons.Add($"actively exploited {f.Id} in {f.ComponentName} {f.ComponentVersion} is {status}");
            else if (status == TriageStatus.Affected && f.SeverityRank >= blockSeverityRank)
                reasons.Add($"{f.Severity} {f.Id} in {f.ComponentName} {f.ComponentVersion} is marked affected");
            else if (status == TriageStatus.Open && f.Confidence >= requireVerdictFrom)
                reasons.Add($"no decision for {f.Id} in {f.ComponentName} {f.ComponentVersion} ({f.Severity}, {f.Confidence} confidence)");
            else if (stale && status is TriageStatus.NotAffected or TriageStatus.FalsePositive)
                reasons.Add($"decision for {f.Id} in {f.ComponentName} was made for another version ({t!.ComponentVersion}); re-assess for {f.ComponentVersion}");
        }
        return new GateResult(reasons.Count == 0, reasons);
    }
}

/// <summary>
/// Builds the delivery-item SBOM of an equipment release: machine scan + build/source SBOMs of the own software.
/// Merge mode copies all components; reference mode keeps each part as an identified component that refers to the
/// separate SBOM via a BOM-Link (BSI TR-03183-2 allows referenced SBOMs that are themselves conformant).
/// </summary>
public static class SbomAssembler
{
    public static Inventory Assemble(string product, string version, IEnumerable<string> partFiles, bool reference, string? supplier = null)
    {
        var inv = new Inventory();
        inv.Lifecycles.Clear();
        inv.Lifecycles.Add("build");
        inv.Root = new Component
        {
            BomRef = "product", Type = ComponentTypes.Device, Name = product, Version = version, Supplier = supplier,
            Description = "Delivery item: equipment software release",
        };
        foreach (var file in partFiles)
        {
            var part = CycloneDxReader.Read(file);
            var sha512 = FileInspector.Sha512(file);
            if (reference)
            {
                var stub = new Component
                {
                    Type = part.Root.Type == ComponentTypes.Device ? ComponentTypes.Application : part.Root.Type,
                    Name = part.Root.Name, Version = part.Root.Version, Supplier = part.Root.Supplier,
                    SupplierUrl = part.Root.SupplierUrl, SupplierEmail = part.Root.SupplierEmail, Description = "Referenced SBOM " + Path.GetFileName(file),
                };
                var link = part.SerialNumber.Replace("urn:uuid:", "urn:cdx:") + "/1";
                var er = new ExternalRef { Type = "bom", Url = link, Comment = Path.GetFileName(file) };
                if (sha512 != null) er.Hashes.Add(new HashValue { Alg = "SHA-512", Content = sha512 });
                stub.ExternalReferences.Add(er);
                stub.SetProperty(Props.Key, "part|" + link);
                inv.Root.AddDependency(inv.Add(stub).BomRef);
                continue;
            }
            // merge: re-key refs to keep them unique, keep the part's root as a component
            var map = new Dictionary<string, string>();
            var partRoot = part.Root;
            var rootCopy = Clone(partRoot);
            if (rootCopy.Type == ComponentTypes.Device) rootCopy.Type = ComponentTypes.Application;
            rootCopy.SetProperty(Props.Key, $"part-root|{partRoot.Name}|{Path.GetFileName(file)}".ToLowerInvariant());
            rootCopy.SetProperty("winsbom:part-sbom", Path.GetFileName(file));
            if (sha512 != null) rootCopy.SetProperty("winsbom:part-sbom-sha512", sha512);
            rootCopy.BomRef = "";
            var addedRoot = inv.Add(rootCopy);
            map[partRoot.BomRef] = addedRoot.BomRef;
            foreach (var c in part.Components)
            {
                var copy = Clone(c);
                copy.BomRef = "";
                var added = inv.Add(copy);
                map[c.BomRef] = added.BomRef;
                if (part.Incomplete.Contains(c.BomRef)) inv.Incomplete.Add(added.BomRef);
            }
            foreach (var c in part.All)
            {
                var from = inv.FindByRef(map[c.BomRef])!;
                foreach (var d in c.DependsOn) if (map.TryGetValue(d, out var to)) from.AddDependency(to);
            }
            inv.Root.AddDependency(addedRoot.BomRef);
            inv.MetadataProperties.Add(new("winsbom:assembled-from", $"{Path.GetFileName(file)} sha512:{sha512}"));
        }
        return inv;
    }

    private static Component Clone(Component c)
    {
        var n = new Component
        {
            BomRef = c.BomRef, Type = c.Type, Name = c.Name, Version = c.Version, Group = c.Group, Supplier = c.Supplier,
            SupplierUrl = c.SupplierUrl, SupplierEmail = c.SupplierEmail, Description = c.Description, Purl = c.Purl, Cpe = c.Cpe,
        };
        n.Licenses.AddRange(c.Licenses);
        n.ConcludedLicenses.AddRange(c.ConcludedLicenses);
        n.Hashes.AddRange(c.Hashes.Select(h => new HashValue { Alg = h.Alg, Content = h.Content }));
        n.Properties.AddRange(c.Properties);
        foreach (var r in c.ExternalReferences)
            n.ExternalReferences.Add(new ExternalRef { Type = r.Type, Url = r.Url, Comment = r.Comment, Hashes = r.Hashes.ToList() });
        return n;
    }
}

/// <summary>
/// Detached signatures for SBOM / VEX / CSAF files (integrity of the technical documentation).
/// The signature covers the exact file bytes (SHA-512); the signer certificate is embedded in the .sig.json.
/// </summary>
public static class SbomSigner
{
    public sealed class Signature
    {
        public string File { get; set; } = "";
        public string Sha512 { get; set; } = "";
        public string Algorithm { get; set; } = "";
        public string Value { get; set; } = "";
        public string Certificate { get; set; } = "";
        public string Subject { get; set; } = "";
        public string Thumbprint { get; set; } = "";
        public DateTimeOffset SignedAt { get; set; }
    }

    public static X509Certificate2 LoadCertificate(string? pfx, string? password, string? thumbprint)
    {
        if (pfx != null)
        {
#pragma warning disable SYSLIB0057
            return new X509Certificate2(pfx, password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
#pragma warning restore SYSLIB0057
        }
        if (thumbprint != null && OperatingSystem.IsWindows())
        {
            foreach (var loc in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
            {
                using var store = new X509Store(StoreName.My, loc);
                store.Open(OpenFlags.ReadOnly);
                var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint.Replace(" ", ""), false);
                if (found.Count > 0) return found[0];
            }
        }
        throw new ArgumentException("no certificate: pass --pfx <file> [--password] or --thumbprint <thumbprint> (Windows certificate store)");
    }

    public static string Sign(string file, X509Certificate2 cert)
    {
        var data = File.ReadAllBytes(file);
        byte[] sig; string alg;
        using (var rsa = cert.GetRSAPrivateKey())
        using (var ec = rsa == null ? cert.GetECDsaPrivateKey() : null)
        {
            if (rsa != null) { sig = rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pss); alg = "RSASSA-PSS-SHA512"; }
            else if (ec != null) { sig = ec.SignData(data, HashAlgorithmName.SHA512); alg = "ECDSA-SHA512"; }
            else throw new InvalidOperationException("certificate has no usable private key");
        }
        var s = new Signature
        {
            File = Path.GetFileName(file), Sha512 = Convert.ToHexString(SHA512.HashData(data)).ToLowerInvariant(), Algorithm = alg,
            Value = Convert.ToBase64String(sig), Certificate = Convert.ToBase64String(cert.Export(X509ContentType.Cert)),
            Subject = cert.Subject, Thumbprint = cert.Thumbprint, SignedAt = DateTimeOffset.UtcNow,
        };
        var outPath = file + ".sig.json";
        File.WriteAllText(outPath, JsonSerializer.Serialize(s, new JsonSerializerOptions { WriteIndented = true }));
        return outPath;
    }

    public static (bool Ok, string Message) Verify(string file, string? sigPath = null)
    {
        sigPath ??= file + ".sig.json";
        if (!File.Exists(sigPath)) return (false, "signature file not found: " + sigPath);
        var s = JsonSerializer.Deserialize<Signature>(File.ReadAllText(sigPath))!;
        var data = File.ReadAllBytes(file);
        var sha = Convert.ToHexString(SHA512.HashData(data)).ToLowerInvariant();
        if (sha != s.Sha512) return (false, "file content changed (SHA-512 mismatch)");
#pragma warning disable SYSLIB0057
        using var cert = new X509Certificate2(Convert.FromBase64String(s.Certificate));
#pragma warning restore SYSLIB0057
        var sig = Convert.FromBase64String(s.Value);
        bool ok;
        using (var rsa = cert.GetRSAPublicKey())
        using (var ec = rsa == null ? cert.GetECDsaPublicKey() : null)
        {
            ok = rsa != null ? rsa.VerifyData(data, sig, HashAlgorithmName.SHA512, RSASignaturePadding.Pss)
                : ec != null && ec.VerifyData(data, sig, HashAlgorithmName.SHA512);
        }
        return ok ? (true, $"valid signature by {cert.Subject} ({cert.Thumbprint}), signed {s.SignedAt:yyyy-MM-dd HH:mm} UTC; certificate valid {cert.NotBefore:yyyy-MM-dd}–{cert.NotAfter:yyyy-MM-dd}")
                  : (false, "signature does not match");
    }
}
