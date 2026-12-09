using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinSbom.Core.Compliance;

/// <summary>
/// Organisation / product settings needed for CRA- and BSI TR-03183-2-conformant output (winsbom.json).
/// Looked up in this order: --config path, ./winsbom.json, next to the executable, %APPDATA%\WinSbom\winsbom.json.
/// </summary>
public sealed class WinSbomConfig
{
    private static readonly JsonSerializerOptions Opts = new()
    {
        WriteIndented = true, PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowTrailingCommas = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Who creates the SBOM (BSI: e-mail address, or URL if no e-mail is available).</summary>
    public PartyConfig SbomCreator { get; set; } = new();

    /// <summary>The product the SBOM describes (source / delivery SBOMs).</summary>
    public ProductConfig Product { get; set; } = new();

    /// <summary>Known component creators: supplier name (or prefix) → contact.</summary>
    public Dictionary<string, PartyConfig> Suppliers { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public LicenceConfig Licences { get; set; } = new();

    public CsafConfig Csaf { get; set; } = new();

    /// <summary>Default output profile: "bsi" (BSI TR-03183-2) or "basic".</summary>
    public string Profile { get; set; } = "bsi";

    [JsonIgnore] public string? LoadedFrom { get; private set; }

    public static string UserConfigPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WinSbom", "winsbom.json");

    public static WinSbomConfig Load(string? explicitPath = null)
    {
        var candidates = explicitPath != null
            ? new[] { explicitPath }
            : new[] { Path.Combine(Environment.CurrentDirectory, "winsbom.json"), Path.Combine(AppContext.BaseDirectory, "winsbom.json"), UserConfigPath };
        foreach (var c in candidates)
        {
            if (!File.Exists(c)) continue;
            var cfg = JsonSerializer.Deserialize<WinSbomConfig>(File.ReadAllText(c), Opts) ?? new WinSbomConfig();
            cfg.Suppliers = new Dictionary<string, PartyConfig>(cfg.Suppliers, StringComparer.OrdinalIgnoreCase);
            cfg.LoadedFrom = c;
            return cfg;
        }
        if (explicitPath != null) throw new FileNotFoundException("config file not found", explicitPath);
        return new WinSbomConfig();
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllText(path, JsonSerializer.Serialize(this, Opts));
        LoadedFrom = path;
    }

    public static string Example() => JsonSerializer.Serialize(new WinSbomConfig
    {
        SbomCreator = new PartyConfig { Name = "Example Equipment GmbH", Email = "psirt@example.com", Url = "https://www.example.com" },
        Product = new ProductConfig
        {
            Name = "Example Etch Tool", Manufacturer = "Example Equipment GmbH", Url = "https://www.example.com/etch-tool",
            SecurityTxt = "https://www.example.com/.well-known/security.txt", SecurityContact = "psirt@example.com",
            CvdPolicy = "https://www.example.com/security/cvd-policy", SupportEnd = "2035-12-31",
        },
        Suppliers = new Dictionary<string, PartyConfig>
        {
            ["Example Equipment GmbH"] = new() { Url = "https://www.example.com", Email = "psirt@example.com" },
            ["Vendor Motion AG"] = new() { Url = "https://www.vendor-motion.example" },
        },
        Licences = new LicenceConfig
        {
            LicenseRefPrefix = "Example",
            OwnSoftware = "LicenseRef-Example-Commercial",
            Overrides = new Dictionary<string, string>
            {
                ["VendorMotion"] = "LicenseRef-VendorMotion-SDK-EULA",
                ["publisher:Microsoft Corporation"] = "LicenseRef-scancode-proprietary-license",
            },
        },
        Csaf = new CsafConfig { PublisherName = "Example Equipment GmbH", PublisherNamespace = "https://www.example.com", TrackingPrefix = "EXAMPLE-SA" },
    }, Opts);
}

public sealed class PartyConfig
{
    public string? Name { get; set; }
    public string? Email { get; set; }
    public string? Url { get; set; }
}

public sealed class ProductConfig
{
    public string? Name { get; set; }
    public string? Version { get; set; }
    public string? Manufacturer { get; set; }
    public string? Url { get; set; }
    /// <summary>URL of the manufacturer's security.txt (RFC 9116).</summary>
    public string? SecurityTxt { get; set; }
    /// <summary>Single point of contact for vulnerability reports (CRA Art. 13(17)): e-mail or URL.</summary>
    public string? SecurityContact { get; set; }
    /// <summary>Coordinated vulnerability disclosure policy URL (CRA Annex I Part II (5)).</summary>
    public string? CvdPolicy { get; set; }
    /// <summary>End of the support period (CRA Art. 13(8)), yyyy-MM-dd.</summary>
    public string? SupportEnd { get; set; }
}

public sealed class LicenceConfig
{
    /// <summary>Use the declared licence as distribution licence ("concluded") when nothing else is known. Default true.</summary>
    public bool ConcludedFromDeclared { get; set; } = true;
    /// <summary>Organisation token for LicenseRef-&lt;token&gt;-… identifiers (BSI: LicenseRef-&lt;licence inventorising entity&gt;-…).</summary>
    public string? LicenseRefPrefix { get; set; }
    /// <summary>Licence of your own software (projects in scanned source trees, the product itself), e.g. "LicenseRef-Example-Commercial".</summary>
    public string? OwnSoftware { get; set; }
    /// <summary>
    /// Licence overrides. Key: purl (without version), component name, "key:&lt;winsbom key&gt;" or "publisher:&lt;supplier&gt;".
    /// Value: SPDX id / expression / LicenseRef-….
    /// </summary>
    public Dictionary<string, string> Overrides { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class CsafConfig
{
    public string? PublisherName { get; set; }
    /// <summary>CSAF publisher namespace (URL of the organisation).</summary>
    public string? PublisherNamespace { get; set; }
    public string? TrackingPrefix { get; set; }
}
