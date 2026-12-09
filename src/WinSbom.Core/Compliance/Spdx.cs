using System.Text.RegularExpressions;

namespace WinSbom.Core.Compliance;

/// <summary>
/// SPDX licence identifier handling: normalising free-text licence names/URLs to SPDX ids or expressions,
/// and recognising licence texts (LICENSE / COPYING files) by characteristic phrases.
/// Unknown licences become LicenseRef-&lt;prefix&gt;-&lt;name&gt; (BSI TR-03183-2 §licences).
/// </summary>
public static class Spdx
{
    /// <summary>Commonly used SPDX licence ids (subset of the SPDX licence list).</summary>
    public static readonly HashSet<string> KnownIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "APSL-2.0", "Artistic-2.0", "BlueOak-1.0.0",
        "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause", "BSL-1.0", "bzip2-1.0.6",
        "CAL-1.0", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1", "CECILL-2.1", "CPL-1.0",
        "curl", "ECL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "FTL", "GFDL-1.3-only", "GFDL-1.3-or-later", "GPL-1.0-only",
        "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "HPND", "ICU", "IJG", "Info-ZIP", "IPL-1.0", "ISC",
        "JSON", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "Libpng",
        "libpng-2.0", "libtiff", "LPL-1.02", "MIT", "MIT-0", "MIT-CMU", "MPL-1.1", "MPL-2.0", "MPL-2.0-no-copyleft-exception", "MS-PL", "MS-RL",
        "MulanPSL-2.0", "NCSA", "OFL-1.1", "OpenSSL", "OSL-3.0", "PHP-3.01", "PostgreSQL", "PSF-2.0", "Python-2.0", "Python-2.0.1", "Qhull",
        "Ruby", "SGI-B-2.0", "SSLeay-standalone", "SMLNJ", "Sleepycat", "TCL", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "UPL-1.0",
        "Vim", "W3C", "WTFPL", "X11", "XFree86-1.1", "Zlib", "zlib-acknowledgement", "ZPL-2.1", "blessing", "Beerware", "Hippocratic-2.1",
        "GPL-2.0-with-classpath-exception", "LicenseRef-scancode-proprietary-license",
    };

    public static readonly HashSet<string> KnownExceptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "Classpath-exception-2.0", "LLVM-exception", "GCC-exception-3.1", "OpenSSL-exception", "Qt-LGPL-exception-1.1", "Qt-GPL-exception-1.0",
        "Bootloader-exception", "Autoconf-exception-3.0", "Bison-exception-2.2", "Font-exception-2.0",
    };

    private static readonly (Regex Pattern, string Id)[] NameMap =
    {
        (new(@"^(the )?mit( license| licence)?( \(mit\))?$|^expat$|licenses\.nuget\.org/mit$|opensource\.org/licenses/mit", RegexOptions.IgnoreCase), "MIT"),
        (new(@"apache( software)?( license| licence)?[ ,]*(version |v)?2(\.0)?|apache-2|apache\.org/licenses/license-2\.0|^asl ?2", RegexOptions.IgnoreCase), "Apache-2.0"),
        (new(@"^(new |revised |modified )?bsd( 3[- ]clause| license)?( \(?3[- ]clause\)?)?$|bsd-3|bsd 3|3-clause bsd|opensource\.org/licenses/bsd-3", RegexOptions.IgnoreCase), "BSD-3-Clause"),
        (new(@"bsd-2|bsd 2|2-clause bsd|simplified bsd|freebsd license", RegexOptions.IgnoreCase), "BSD-2-Clause"),
        (new(@"boost software license|^bsl-?1|boost\.org/license_1_0", RegexOptions.IgnoreCase), "BSL-1.0"),
        (new(@"mozilla public license[ ,]*(version |v)?2|^mpl[- ]?2", RegexOptions.IgnoreCase), "MPL-2.0"),
        (new(@"^(lgpl|gnu lesser general public license)[- ,v]*2\.1\+?$|lgpl-?2\.1(\+| or later|-or-later)", RegexOptions.IgnoreCase), "LGPL-2.1-or-later"),
        (new(@"^lgpl-?2\.1(-only)?$", RegexOptions.IgnoreCase), "LGPL-2.1-only"),
        (new(@"lgpl-?3(\.0)?(\+| or later|-or-later)", RegexOptions.IgnoreCase), "LGPL-3.0-or-later"),
        (new(@"^(lgpl|gnu lesser general public license)[- ,v]*3(\.0)?(-only)?$", RegexOptions.IgnoreCase), "LGPL-3.0-only"),
        (new(@"gpl-?2(\.0)?(\+| or later|-or-later)|gnu general public license v2 or later", RegexOptions.IgnoreCase), "GPL-2.0-or-later"),
        (new(@"^(gpl|gnu general public license)[- ,v]*2(\.0)?(-only)?$", RegexOptions.IgnoreCase), "GPL-2.0-only"),
        (new(@"gpl-?3(\.0)?(\+| or later|-or-later)|gnu general public license v3 or later", RegexOptions.IgnoreCase), "GPL-3.0-or-later"),
        (new(@"^(gpl|gnu general public license)[- ,v]*3(\.0)?(-only)?$", RegexOptions.IgnoreCase), "GPL-3.0-only"),
        (new(@"^isc( license)?$", RegexOptions.IgnoreCase), "ISC"),
        (new(@"^zlib( license|/libpng)?$|zlib\.net/zlib_license", RegexOptions.IgnoreCase), "Zlib"),
        (new(@"^(the )?unlicense$|unlicense\.org", RegexOptions.IgnoreCase), "Unlicense"),
        (new(@"^cc0|creative commons zero|cc0 1\.0", RegexOptions.IgnoreCase), "CC0-1.0"),
        (new(@"eclipse public license[ -]*(v|version )?2|^epl-?2", RegexOptions.IgnoreCase), "EPL-2.0"),
        (new(@"eclipse public license[ -]*(v|version )?1|^epl-?1", RegexOptions.IgnoreCase), "EPL-1.0"),
        (new(@"microsoft public license|^ms-pl$", RegexOptions.IgnoreCase), "MS-PL"),
        (new(@"python software foundation|^psf", RegexOptions.IgnoreCase), "PSF-2.0"),
        (new(@"^openssl( license)?$", RegexOptions.IgnoreCase), "OpenSSL"),
        (new(@"^curl( license)?$", RegexOptions.IgnoreCase), "curl"),
        (new(@"^public domain$", RegexOptions.IgnoreCase), "LicenseRef-scancode-public-domain"),
        (new(@"go\.microsoft\.com/fwlink/\?linkid=329770|microsoft \.net library|dotnet\.microsoft\.com/.*license", RegexOptions.IgnoreCase), "LicenseRef-scancode-ms-net-library"),
        (new(@"^proprietary|commercial|all rights reserved|eula", RegexOptions.IgnoreCase), "LicenseRef-scancode-proprietary-license"),
    };

    /// <summary>Returns an SPDX id / expression / LicenseRef for a free-text licence; null for empty input.</summary>
    public static string? Normalize(string? raw, string? refPrefix = null)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim().Trim('"', '\'', '(', ')').Trim();
        if (s.Length == 0) return null;
        if (s.StartsWith("LicenseRef-", StringComparison.OrdinalIgnoreCase) || s.StartsWith("DocumentRef-", StringComparison.OrdinalIgnoreCase)) return s;
        if (KnownIds.TryGetValue(s, out var exact)) return exact;
        // Already an SPDX expression of known ids?
        if (IsValidExpression(s)) return CanonicalExpression(s);
        // "MIT/Apache-2.0", "MIT or Apache 2.0", "Dual MIT / Apache"
        var parts = Regex.Split(s, @"\s*(?:/|\bor\b|\|)\s*", RegexOptions.IgnoreCase).Where(p => p.Length > 0).ToList();
        if (parts.Count > 1)
        {
            var ids = parts.Select(p => Normalize(p, refPrefix)).ToList();
            if (ids.All(i => i != null && !i.StartsWith("LicenseRef-" + Prefix(refPrefix)))) return string.Join(" OR ", ids.Distinct());
        }
        foreach (var (rx, id) in NameMap)
            if (rx.IsMatch(s)) return id;
        // Old-style "GPL-2.0" / "GPL-2.0+" ids
        var legacy = Regex.Match(s, @"^((?:A|L)?GPL)-(\d\.\d)(\+)?$", RegexOptions.IgnoreCase);
        if (legacy.Success) return $"{legacy.Groups[1].Value.ToUpperInvariant()}-{legacy.Groups[2].Value}-{(legacy.Groups[3].Success ? "or-later" : "only")}";
        return "LicenseRef-" + Prefix(refPrefix) + "-" + Sanitize(s);
    }

    private static string Prefix(string? p) => string.IsNullOrWhiteSpace(p) ? "WinSbom" : Sanitize(p!);

    public static string Sanitize(string s)
    {
        var r = Regex.Replace(s, @"[^A-Za-z0-9.\-]+", "-").Trim('-');
        return r.Length > 60 ? r[..60].Trim('-') : (r.Length == 0 ? "unknown" : r);
    }

    /// <summary>True if the string is a syntactically valid expression of known SPDX ids / LicenseRefs.</summary>
    public static bool IsValidExpression(string s)
    {
        var tokens = Regex.Matches(s, @"\(|\)|[A-Za-z0-9.+\-:]+").Select(m => m.Value).ToList();
        if (tokens.Count == 0) return false;
        var expectOperand = true;
        var depth = 0;
        for (var i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i];
            if (t == "(") { if (!expectOperand) return false; depth++; continue; }
            if (t == ")") { if (expectOperand) return false; depth--; if (depth < 0) return false; continue; }
            if (t.Equals("AND", StringComparison.OrdinalIgnoreCase) || t.Equals("OR", StringComparison.OrdinalIgnoreCase))
            { if (expectOperand) return false; expectOperand = true; continue; }
            if (t.Equals("WITH", StringComparison.OrdinalIgnoreCase))
            {
                if (expectOperand || i + 1 >= tokens.Count || !KnownExceptions.Contains(tokens[i + 1])) return false;
                i++; continue;
            }
            if (!expectOperand) return false;
            var id = t.TrimEnd('+');
            if (!KnownIds.Contains(id) && !id.StartsWith("LicenseRef-", StringComparison.OrdinalIgnoreCase)) return false;
            expectOperand = false;
        }
        return !expectOperand && depth == 0;
    }

    private static string CanonicalExpression(string s) =>
        Regex.Replace(s, @"[A-Za-z0-9.+\-:]+", m =>
        {
            var v = m.Value;
            if (v.Equals("and", StringComparison.OrdinalIgnoreCase)) return "AND";
            if (v.Equals("or", StringComparison.OrdinalIgnoreCase)) return "OR";
            if (v.Equals("with", StringComparison.OrdinalIgnoreCase)) return "WITH";
            if (KnownIds.TryGetValue(v.TrimEnd('+'), out var id)) return id + (v.EndsWith('+') ? "+" : "");
            if (KnownExceptions.TryGetValue(v, out var ex)) return ex;
            return v;
        });

    public static bool IsExpression(string id) => Regex.IsMatch(id, @"\s(AND|OR|WITH)\s");

    // ------------------------------------------------------------------ licence texts

    private static readonly (string Id, string[] All, string[]? None)[] TextRules =
    {
        ("BSL-1.0", new[] { "boost software license - version 1.0" }, null),
        ("Apache-2.0", new[] { "apache license", "version 2.0" }, null),
        ("MPL-2.0", new[] { "mozilla public license", "2.0" }, null),
        ("EPL-2.0", new[] { "eclipse public license - v 2.0" }, null),
        ("EPL-1.0", new[] { "eclipse public license - v 1.0" }, null),
        ("LGPL-3.0", new[] { "gnu lesser general public license", "version 3" }, null),
        ("LGPL-2.1", new[] { "gnu lesser general public license", "version 2.1" }, null),
        ("LGPL-2.0", new[] { "gnu library general public license", "version 2" }, null),
        ("GPL-3.0", new[] { "gnu general public license", "version 3" }, new[] { "lesser general public license" }),
        ("GPL-2.0", new[] { "gnu general public license", "version 2" }, new[] { "lesser general public license", "library general public license" }),
        ("OpenSSL", new[] { "openssl license", "original ssleay license" }, null),
        ("curl", new[] { "daniel stenberg", "permission to use, copy, modify, and distribute this software for any purpose" }, null),
        ("blessing", new[] { "may you do good and not evil" }, null),
        ("Unlicense", new[] { "this is free and unencumbered software released into the public domain" }, null),
        ("CC0-1.0", new[] { "cc0 1.0 universal" }, null),
        ("MS-PL", new[] { "microsoft public license (ms-pl)" }, null),
        ("LicenseRef-scancode-ms-net-library", new[] { "microsoft software license terms", ".net library" }, null),
        ("Zlib", new[] { "provided 'as-is', without any express or implied", "altered source versions must be plainly marked" }, null),
        ("ISC", new[] { "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee" }, null),
        ("MIT", new[] { "permission is hereby granted, free of charge", "the above copyright notice and this permission notice shall be included" }, null),
        ("BSD-3-Clause", new[] { "redistribution and use in source and binary forms", "neither the name" }, new[] { "advertising materials" }),
        ("BSD-4-Clause", new[] { "redistribution and use in source and binary forms", "advertising materials" }, null),
        ("BSD-2-Clause", new[] { "redistribution and use in source and binary forms", "redistributions in binary form must reproduce" }, new[] { "neither the name", "advertising materials" }),
        ("Unicode-3.0", new[] { "unicode license v3" }, null),
        ("PostgreSQL", new[] { "postgresql database management system" }, null),
    };

    /// <summary>Identifies a licence text. Returns null if not recognised.</summary>
    public static string? FromText(string text)
    {
        var t = Regex.Replace(text.ToLowerInvariant(), @"\s+", " ");
        if (t.Length > 400_000) t = t[..400_000];
        foreach (var (id, all, none) in TextRules)
        {
            if (!all.All(t.Contains)) continue;
            if (none != null && none.Any(t.Contains)) continue;
            if (id is "GPL-3.0" or "GPL-2.0" or "LGPL-3.0" or "LGPL-2.1" or "LGPL-2.0")
                return id + (t.Contains("any later version") ? "-or-later" : "-only");
            return id;
        }
        return null;
    }

    public static readonly string[] LicenceFileNames =
    {
        "LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt", "COPYING", "COPYING.txt", "COPYING.LESSER", "LICENSE_1_0.txt",
        "License.txt", "license.txt", "LICENSE.TXT", "COPYRIGHT", "copyright", "LICENSE.rst", "NOTICE",
    };

    /// <summary>Looks for licence files in a folder (and its parent up to <paramref name="levelsUp"/>).</summary>
    public static (string? Id, string? File) FromFolder(string dir, int levelsUp = 0)
    {
        var d = new DirectoryInfo(dir);
        for (var i = 0; d != null && i <= levelsUp; i++, d = d.Parent)
        {
            foreach (var name in LicenceFileNames)
            {
                var f = Path.Combine(d.FullName, name);
                if (!File.Exists(f)) continue;
                try
                {
                    if (new FileInfo(f).Length > 2_000_000) continue;
                    var id = FromText(File.ReadAllText(f));
                    if (id != null) return (id, f);
                }
                catch { }
            }
        }
        return (null, null);
    }
}
