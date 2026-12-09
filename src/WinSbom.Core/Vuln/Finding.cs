namespace WinSbom.Core.Vuln;

public enum Confidence { Low = 0, Medium = 1, High = 2 }

/// <summary>One vulnerability matched against one component.</summary>
public sealed class Finding
{
    public string Id { get; set; } = "";              // CVE-… preferred, else GHSA/OSV/VDE id
    public List<string> Aliases { get; set; } = new();
    public string ComponentRef { get; set; } = "";
    public string ComponentKey { get; set; } = "";
    public string ComponentName { get; set; } = "";
    public string? ComponentVersion { get; set; }
    public string Source { get; set; } = "";          // NVD-CPE | OSV | CSAF
    public Confidence Confidence { get; set; }
    public string? MatchDetail { get; set; }          // e.g. matched CPE criteria / range
    public double? Score { get; set; }
    public string? Severity { get; set; }             // CRITICAL/HIGH/MEDIUM/LOW/NONE
    public string? Vector { get; set; }
    public bool Kev { get; set; }
    public string? KevDateAdded { get; set; }
    /// <summary>Exploited according to ENISA EUVD (EU KEV).</summary>
    public bool EuExploited { get; set; }
    public string? EuvdId { get; set; }
    /// <summary>EPSS probability (0–1) from EUVD, when available.</summary>
    public double? Epss { get; set; }
    public bool Exploited => Kev || EuExploited;
    public string? Summary { get; set; }
    public string? FixedVersion { get; set; }
    public string? Url { get; set; }
    public string? Published { get; set; }

    public int SeverityRank => Severity?.ToUpperInvariant() switch
    {
        "CRITICAL" => 4, "HIGH" => 3, "MEDIUM" or "MODERATE" => 2, "LOW" => 1, _ => 0,
    };

    public static string SeverityFromScore(double? s) => s switch
    {
        null => "UNKNOWN", >= 9.0 => "CRITICAL", >= 7.0 => "HIGH", >= 4.0 => "MEDIUM", > 0 => "LOW", _ => "NONE",
    };
}
