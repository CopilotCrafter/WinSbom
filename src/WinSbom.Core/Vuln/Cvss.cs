namespace WinSbom.Core.Vuln;

/// <summary>CVSS v3.0/3.1 base score calculator (used when an OSV advisory only carries a vector).</summary>
public static class Cvss
{
    public static double? BaseScoreV3(string? vector)
    {
        if (string.IsNullOrEmpty(vector) || !vector.StartsWith("CVSS:3")) return null;
        var m = vector.Split('/').Skip(1).Select(p => p.Split(':')).Where(p => p.Length == 2)
            .ToDictionary(p => p[0], p => p[1]);
        try
        {
            var scopeChanged = m["S"] == "C";
            double av = m["AV"] switch { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => throw new FormatException() };
            double ac = m["AC"] switch { "L" => 0.77, "H" => 0.44, _ => throw new FormatException() };
            double pr = m["PR"] switch
            {
                "N" => 0.85, "L" => scopeChanged ? 0.68 : 0.62, "H" => scopeChanged ? 0.5 : 0.27, _ => throw new FormatException(),
            };
            double ui = m["UI"] switch { "N" => 0.85, "R" => 0.62, _ => throw new FormatException() };
            double Cia(string k) => m[k] switch { "H" => 0.56, "L" => 0.22, "N" => 0, _ => throw new FormatException() };
            var iss = 1 - (1 - Cia("C")) * (1 - Cia("I")) * (1 - Cia("A"));
            var impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.Pow(iss - 0.02, 15) : 6.42 * iss;
            var exploitability = 8.22 * av * ac * pr * ui;
            if (impact <= 0) return 0;
            var raw = scopeChanged ? Math.Min(1.08 * (impact + exploitability), 10) : Math.Min(impact + exploitability, 10);
            return RoundUp(raw);
        }
        catch { return null; }
    }

    private static double RoundUp(double d)
    {
        var i = (long)Math.Round(d * 100000);
        return i % 10000 == 0 ? i / 100000.0 : (Math.Floor(i / 10000.0) + 1) / 10.0;
    }
}
