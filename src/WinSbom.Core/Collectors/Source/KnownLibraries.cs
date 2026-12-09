using System.Text.RegularExpressions;

namespace WinSbom.Core.Collectors.Source;

/// <summary>
/// Common C/C++ libraries: aliases used by vcpkg / Conan / CMake, the NVD CPE vendor:product,
/// and how to read the version from the library's own header (for vendored copies).
/// </summary>
public static class KnownLibraries
{
    public sealed record Lib(string Name, string CpeVendor, string CpeProduct);

    public sealed record HeaderRule(string FileName, string Lib, Func<string, string?> Extract);

    private static readonly Dictionary<string, Lib> ByAlias = new(StringComparer.OrdinalIgnoreCase);

    static KnownLibraries()
    {
        void Add(string name, string vendor, string product, params string[] aliases)
        {
            var lib = new Lib(name, vendor, product);
            ByAlias[name] = lib;
            foreach (var a in aliases) ByAlias[a] = lib;
        }
        Add("zlib", "zlib", "zlib", "zlib-ng-compat");
        Add("openssl", "openssl", "openssl", "openssl3", "openssl-windows");
        Add("curl", "haxx", "curl", "libcurl", "curl-ssl");
        Add("sqlite3", "sqlite", "sqlite", "sqlite", "sqlitecpp-sqlite3");
        Add("libpng", "libpng", "libpng", "png");
        Add("expat", "libexpat_project", "libexpat", "libexpat");
        Add("libxml2", "xmlsoft", "libxml2", "libxml");
        Add("boost", "boost", "boost");
        Add("nlohmann-json", "nlohmann", "json", "nlohmann_json", "nlohmann_json_cmake_fetchcontent", "nlohmann/json");
        Add("protobuf", "google", "protobuf", "libprotobuf", "protobuf-cpp");
        Add("grpc", "grpc", "grpc");
        Add("libjpeg-turbo", "libjpeg-turbo", "libjpeg-turbo", "jpeg", "libjpeg");
        Add("libtiff", "libtiff", "libtiff", "tiff");
        Add("freetype", "freetype", "freetype", "freetype2");
        Add("lz4", "lz4_project", "lz4", "liblz4");
        Add("zstd", "facebook", "zstandard", "libzstd", "zstandard");
        Add("mbedtls", "arm", "mbed_tls", "mbed-tls", "mbedcrypto");
        Add("libssh2", "libssh2", "libssh2");
        Add("libssh", "libssh", "libssh");
        Add("pcre2", "pcre", "pcre2");
        Add("opencv", "opencv", "opencv", "opencv4", "opencv3");
        Add("ffmpeg", "ffmpeg", "ffmpeg");
        Add("libwebp", "webmproject", "libwebp", "webp");
        Add("poco", "pocoproject", "poco");
        Add("qt", "qt", "qt", "qtbase", "qt5", "qt6", "qt5-base", "qt6-base", "qt5core", "qt6core");
        Add("tinyxml2", "tinyxml2_project", "tinyxml2");
        Add("pugixml", "pugixml_project", "pugixml");
        Add("open62541", "open62541", "open62541", "open62541/open62541");
        Add("libmodbus", "libmodbus", "libmodbus", "modbus");
        Add("spdlog", "gabime", "spdlog", "gabime/spdlog");
        Add("fmt", "fmt", "fmt", "fmtlib", "fmtlib/fmt");
        Add("yaml-cpp", "yaml-cpp_project", "yaml-cpp", "yamlcpp");
        Add("jsoncpp", "jsoncpp_project", "jsoncpp");
        Add("libuv", "libuv", "libuv", "uv");
        Add("c-ares", "c-ares", "c-ares", "cares", "c_ares");
        Add("libzip", "libzip", "libzip");
        Add("bzip2", "bzip", "bzip2", "bz2", "bzip2_static");
        Add("xz", "tukaani", "xz", "liblzma", "lzma");
        Add("libarchive", "libarchive", "libarchive", "archive");
        Add("nghttp2", "nghttp2", "nghttp2", "libnghttp2");
        Add("icu", "icu-project", "international_components_for_unicode", "icu4c");
        Add("libevent", "libevent_project", "libevent", "event");
        Add("rapidjson", "tencent", "rapidjson");
        Add("paho-mqtt", "eclipse", "paho_mqtt", "paho-mqttpp3", "paho.mqtt.c", "eclipse-paho-mqtt-c");
        Add("mosquitto", "eclipse", "mosquitto", "libmosquitto");
        Add("libusb", "libusb", "libusb", "libusb-1.0");
        Add("hdf5", "hdfgroup", "hdf5");
        Add("cjson", "cjson_project", "cjson");
        Add("gsoap", "genivia", "gsoap");
        Add("zeromq", "zeromq", "libzmq", "libzmq", "zmq", "cppzmq");
        Add("googletest", "google", "googletest", "gtest", "gmock", "gtest_main");
        Add("eigen", "eigen", "eigen", "eigen3");
        Add("libserialport", "sigrok", "libserialport");
        Add("tbb", "intel", "threading_building_blocks", "onetbb", "tbb12");
    }

    /// <summary>Finds a known library by package/target name ("boost-asio" maps to boost, "OpenSSL::SSL" to openssl).</summary>
    public static Lib? Find(string name)
    {
        var n = name.Trim().ToLowerInvariant();
        if (ByAlias.TryGetValue(n, out var lib)) return lib;
        var colon = n.IndexOf("::", StringComparison.Ordinal);
        if (colon > 0) n = n[..colon];
        if (n.Contains('/')) n = n[(n.LastIndexOf('/') + 1)..]; // owner/repo -> repo
        if (ByAlias.TryGetValue(n, out lib)) return lib;
        if (n.StartsWith("boost-") || n.StartsWith("boost_")) return ByAlias["boost"];
        if (n.StartsWith("qt5-") || n.StartsWith("qt6-")) return ByAlias["qt"];
        if (n.StartsWith("opencv")) return ByAlias["opencv"];
        return null;
    }

    // ------------------------------------------------------------------ vendored headers

    private static string? Str(string text, string macro)
    {
        var m = Regex.Match(text, @"#\s*define\s+" + macro + @"\s+""([^""]+)""");
        return m.Success ? m.Groups[1].Value.Trim() : null;
    }

    private static long? Num(string text, string macro)
    {
        var m = Regex.Match(text, @"(?:#\s*define\s+" + macro + @"\s+|\b" + macro + @"\s*=\s*)\(?\s*(\d+)");
        return m.Success && long.TryParse(m.Groups[1].Value, out var v) ? v : null;
    }

    private static string? Parts(string text, params string[] macros)
    {
        var values = macros.Select(m => Num(text, m)).ToList();
        if (values[0] == null || values[1] == null) return null;
        return string.Join('.', values.TakeWhile(v => v != null));
    }

    public static readonly HeaderRule[] Headers =
    {
        new("zlib.h", "zlib", t => Str(t, "ZLIB_VERSION")),
        new("opensslv.h", "openssl", t => Str(t, "OPENSSL_VERSION_STR")
            ?? (Regex.Match(t, @"OPENSSL_VERSION_TEXT\s+""OpenSSL\s+([0-9][\w.]*)") is { Success: true } m ? m.Groups[1].Value : null)),
        new("sqlite3.h", "sqlite3", t => Str(t, "SQLITE_VERSION")),
        new("curlver.h", "curl", t => Str(t, "LIBCURL_VERSION")?.Split('-')[0]),
        new("png.h", "libpng", t => Str(t, "PNG_LIBPNG_VER_STRING")),
        new("expat.h", "expat", t => Parts(t, "XML_MAJOR_VERSION", "XML_MINOR_VERSION", "XML_MICRO_VERSION")),
        new("xmlversion.h", "libxml2", t => Str(t, "LIBXML_DOTTED_VERSION")),
        new("version.hpp", "opencv", t => Parts(t, "CV_VERSION_MAJOR", "CV_VERSION_MINOR", "CV_VERSION_REVISION")),
        new("version.hpp", "boost", t => Num(t, "BOOST_VERSION") is { } v && v > 100000 ? $"{v / 100000}.{v / 100 % 1000}.{v % 100}" : null),
        new("json.hpp", "nlohmann-json", t => Parts(t, "NLOHMANN_JSON_VERSION_MAJOR", "NLOHMANN_JSON_VERSION_MINOR", "NLOHMANN_JSON_VERSION_PATCH")),
        new("core.h", "fmt", t => Num(t, "FMT_VERSION") is { } v ? $"{v / 10000}.{v / 100 % 100}.{v % 100}" : null),
        new("base.h", "fmt", t => Num(t, "FMT_VERSION") is { } v ? $"{v / 10000}.{v / 100 % 100}.{v % 100}" : null),
        new("version.h", "spdlog", t => t.Contains("SPDLOG_VER_MAJOR") ? Parts(t, "SPDLOG_VER_MAJOR", "SPDLOG_VER_MINOR", "SPDLOG_VER_PATCH") : null),
        new("zstd.h", "zstd", t => Parts(t, "ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE")),
        new("lz4.h", "lz4", t => Parts(t, "LZ4_VERSION_MAJOR", "LZ4_VERSION_MINOR", "LZ4_VERSION_RELEASE")),
        new("pugixml.hpp", "pugixml", t => Num(t, "PUGIXML_VERSION") is { } v ? $"{v / 1000}.{v % 1000 / 10}" : null),
        new("tinyxml2.h", "tinyxml2", t => Parts(t, "TINYXML2_MAJOR_VERSION", "TINYXML2_MINOR_VERSION", "TINYXML2_PATCH_VERSION")),
        new("build_info.h", "mbedtls", t => Str(t, "MBEDTLS_VERSION_STRING")),
        new("version.h", "mbedtls", t => Str(t, "MBEDTLS_VERSION_STRING")),
        new("config.h", "open62541", t => Parts(t, "UA_OPEN62541_VER_MAJOR", "UA_OPEN62541_VER_MINOR", "UA_OPEN62541_VER_PATCH")),
        new("open62541.h", "open62541", t => Parts(t, "UA_OPEN62541_VER_MAJOR", "UA_OPEN62541_VER_MINOR", "UA_OPEN62541_VER_PATCH")),
        new("jconfig.h", "libjpeg-turbo", t => Regex.Match(t, @"#\s*define\s+LIBJPEG_TURBO_VERSION\s+([\d.]+)") is { Success: true } m ? m.Groups[1].Value : null),
        new("common.h", "protobuf", t => ProtobufVersion(t)),
        new("port_def.inc", "protobuf", t => ProtobufVersion(t)),
        new("libssh2.h", "libssh2", t => Str(t, "LIBSSH2_VERSION")),
        new("libssh_version.h", "libssh", t => Parts(t, "LIBSSH_VERSION_MAJOR", "LIBSSH_VERSION_MINOR", "LIBSSH_VERSION_MICRO")),
        new("pcre2.h", "pcre2", t => Parts(t, "PCRE2_MAJOR", "PCRE2_MINOR")),
        new("zipconf.h", "libzip", t => Str(t, "LIBZIP_VERSION")),
        new("archive.h", "libarchive", t => Str(t, "ARCHIVE_VERSION_ONLY_STRING")),
        new("nghttp2ver.h", "nghttp2", t => Str(t, "NGHTTP2_VERSION")),
        new("version.h", "libuv", t => t.Contains("UV_VERSION_MAJOR") ? Parts(t, "UV_VERSION_MAJOR", "UV_VERSION_MINOR", "UV_VERSION_PATCH") : null),
        new("ares_version.h", "c-ares", t => Str(t, "ARES_VERSION_STR")),
        new("event-config.h", "libevent", t => Str(t, "EVENT__VERSION")?.Replace("-stable", "")),
        new("freetype.h", "freetype", t => Parts(t, "FREETYPE_MAJOR", "FREETYPE_MINOR", "FREETYPE_PATCH")),
        new("uvernum.h", "icu", t => Str(t, "U_ICU_VERSION")),
        new("version.h", "jsoncpp", t => Str(t, "JSONCPP_VERSION_STRING")),
        new("modbus-version.h", "libmodbus", t => Str(t, "LIBMODBUS_VERSION_STRING")),
        new("qtversion.h", "qt", t => Str(t, "QT_VERSION_STR")),
        new("qglobal.h", "qt", t => Str(t, "QT_VERSION_STR")),
        new("version.h", "xz", t => t.Contains("LZMA_VERSION_MAJOR") ? Parts(t, "LZMA_VERSION_MAJOR", "LZMA_VERSION_MINOR", "LZMA_VERSION_PATCH") : null),
        new("rapidjson.h", "rapidjson", t => Parts(t, "RAPIDJSON_MAJOR_VERSION", "RAPIDJSON_MINOR_VERSION", "RAPIDJSON_PATCH_VERSION")),
        new("MQTTAsync.h", "paho-mqtt", _ => null),
        new("mosquitto.h", "mosquitto", t => Parts(t, "LIBMOSQUITTO_MAJOR", "LIBMOSQUITTO_MINOR", "LIBMOSQUITTO_REVISION")),
        new("zmq.h", "zeromq", t => Parts(t, "ZMQ_VERSION_MAJOR", "ZMQ_VERSION_MINOR", "ZMQ_VERSION_PATCH")),
        new("Macros.h", "eigen", t => Parts(t, "EIGEN_WORLD_VERSION", "EIGEN_MAJOR_VERSION", "EIGEN_MINOR_VERSION")),
        new("cJSON.h", "cjson", t => Parts(t, "CJSON_VERSION_MAJOR", "CJSON_VERSION_MINOR", "CJSON_VERSION_PATCH")),
        new("H5public.h", "hdf5", t => Parts(t, "H5_VERS_MAJOR", "H5_VERS_MINOR", "H5_VERS_RELEASE")),
        new("stdsoap2.h", "gsoap", t => Regex.Match(t, @"#\s*define\s+GSOAP_VERSION\s+(\d+)") is { Success: true } m && m.Groups[1].Value.Length >= 5
            ? $"{m.Groups[1].Value[..^4]}.{int.Parse(m.Groups[1].Value[^4..^2])}.{int.Parse(m.Groups[1].Value[^2..])}" : null),
    };

    public static readonly HashSet<string> HeaderFileNames =
        new(Headers.Select(h => h.FileName), StringComparer.OrdinalIgnoreCase);

    private static string? ProtobufVersion(string t)
    {
        if (Num(t, "GOOGLE_PROTOBUF_VERSION") is not { } v || v < 1000000) return null;
        return $"{v / 1000000}.{v / 1000 % 1000}.{v % 1000}";
    }
}
