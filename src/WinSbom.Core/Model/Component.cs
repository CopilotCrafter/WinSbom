namespace WinSbom.Core.Model;

/// <summary>CycloneDX component types used by WinSbom.</summary>
public static class ComponentTypes
{
    public const string Application = "application";
    public const string Framework = "framework";
    public const string Library = "library";
    public const string OperatingSystem = "operating-system";
    public const string DeviceDriver = "device-driver";
    public const string Device = "device";
    public const string File = "file";
    public const string Firmware = "firmware";
}

public sealed class ExternalRef
{
    /// <summary>CycloneDX external reference type: distribution, source-distribution, vcs, website, bom, rfc-9116, security-contact, advisories, license …</summary>
    public string Type { get; set; } = "website";
    public string Url { get; set; } = "";
    public string? Comment { get; set; }
    public List<HashValue> Hashes { get; set; } = new();
}

public sealed class HashValue
{
    public string Alg { get; set; } = "SHA-256";
    public string Content { get; set; } = "";
}

/// <summary>Internal component model; maps 1:1 onto a CycloneDX component.</summary>
public sealed class Component
{
    public string BomRef { get; set; } = "";
    public string Type { get; set; } = ComponentTypes.Application;
    public string Name { get; set; } = "";
    public string? Version { get; set; }
    public string? Group { get; set; }
    public string? Supplier { get; set; }
    /// <summary>Component creator contact (BSI "Component creator": URL or e-mail).</summary>
    public string? SupplierUrl { get; set; }
    public string? SupplierEmail { get; set; }
    public string? Description { get; set; }
    public string? Purl { get; set; }
    public string? Cpe { get; set; }
    /// <summary>Original licences as found (raw names/ids); written as acknowledgement "declared".</summary>
    public List<string> Licenses { get; set; } = new();
    /// <summary>Distribution licences (SPDX ids/expressions); written as acknowledgement "concluded".</summary>
    public List<string> ConcludedLicenses { get; set; } = new();
    public List<ExternalRef> ExternalReferences { get; set; } = new();
    public List<HashValue> Hashes { get; set; } = new();
    /// <summary>Ordered name/value properties (CycloneDX allows duplicates).</summary>
    public List<KeyValuePair<string, string>> Properties { get; set; } = new();
    public List<string> DependsOn { get; set; } = new();

    public string? GetProperty(string name) =>
        Properties.FirstOrDefault(p => p.Key == name).Value;

    public void SetProperty(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        Properties.RemoveAll(p => p.Key == name);
        Properties.Add(new(name, value));
    }

    public void AddProperty(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        Properties.Add(new(name, value));
    }

    public void AddDependency(string bomRef)
    {
        if (bomRef != BomRef && !DependsOn.Contains(bomRef)) DependsOn.Add(bomRef);
    }

    /// <summary>Stable identity used for diffing and triage (version-independent).</summary>
    public string Key => GetProperty(Props.Key) ?? $"{Type}|{Group}|{Name}".ToLowerInvariant();

    public string? Sha256 => Hashes.FirstOrDefault(h => h.Alg == "SHA-256")?.Content;
    public string? Sha512 => Hashes.FirstOrDefault(h => h.Alg == "SHA-512")?.Content
                             ?? ExternalReferences.SelectMany(e => e.Hashes).FirstOrDefault(h => h.Alg == "SHA-512")?.Content;

    public void AddExternalRef(string type, string? url, string? comment = null)
    {
        if (string.IsNullOrWhiteSpace(url)) return;
        if (ExternalReferences.Any(e => e.Type == type && e.Url == url)) return;
        ExternalReferences.Add(new ExternalRef { Type = type, Url = url!, Comment = comment });
    }

    public override string ToString() => $"{Name} {Version}";
}

/// <summary>Property names written into the SBOM.</summary>
public static class Props
{
    public const string Key = "winsbom:key";
    public const string Collector = "winsbom:collector";
    public const string Path = "winsbom:path";
    public const string InstallLocation = "winsbom:install-location";
    public const string InstallDate = "winsbom:install-date";
    public const string RegistryKey = "winsbom:registry-key";
    public const string Architecture = "winsbom:architecture";
    public const string Scope = "winsbom:install-scope";
    public const string MsiProductCode = "winsbom:msi-product-code";
    public const string Signer = "winsbom:authenticode-signer";
    public const string Signed = "winsbom:signed";
    public const string FileVersion = "winsbom:file-version";
    public const string ProductName = "winsbom:product-name";
    public const string ProductVersion = "winsbom:product-version";
    public const string Company = "winsbom:company";
    public const string Managed = "winsbom:dotnet-assembly";
    public const string CpeSource = "winsbom:cpe-source";
    public const string VendorFamily = "winsbom:vendor-family";
    public const string Hotfix = "winsbom:hotfix";
    public const string StartType = "winsbom:start-type";
    public const string ServiceName = "winsbom:service-name";
}
