using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;
using PeNet;

namespace Breccia.WPF;

/// <summary>APK-specific counters attached to the shared report model.</summary>
public sealed class ApkSummary
{
    public string Package { get; set; } = "";
    public string VersionName { get; set; } = "";
    public string VersionCode { get; set; } = "";
    public string MinSdk { get; set; } = "";
    public string TargetSdk { get; set; } = "";
    public int DexCount { get; set; }
    public int ClassCount { get; set; }
    public int MethodCount { get; set; }
    public int StringCount { get; set; }
    public int PermissionCount { get; set; }
    public int DangerousPermissionCount { get; set; }
    public int SensitiveApiCount { get; set; }
    public int NativeLibCount { get; set; }
    public int EntryCount { get; set; }
    public string SignatureScheme { get; set; } = "";
    public string RiskNote { get; set; } = "";
}

public static class ApkAnalyzer
{
    private const uint RES_STRING_POOL_TYPE = 0x0001;
    private const uint RES_XML_TYPE = 0x0003;
    private const uint RES_XML_START_NAMESPACE_TYPE = 0x0100;
    private const uint RES_XML_END_NAMESPACE_TYPE = 0x0101;
    private const uint RES_XML_START_ELEMENT_TYPE = 0x0102;
    private const uint RES_XML_END_ELEMENT_TYPE = 0x0103;
    private const uint RES_XML_CDATA_TYPE = 0x0104;
    private const uint RES_XML_RESOURCE_MAP_TYPE = 0x0180;
    private const uint SORTED_FLAG = 1;
    private const uint UTF8_FLAG = 1 << 8;

    // Permissions whose grant materially changes the device's attack surface.
    private static readonly Dictionary<string, string> DangerousPermissions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["android.permission.SEND_SMS"] = "CRITICAL",
        ["android.permission.READ_SMS"] = "CRITICAL",
        ["android.permission.RECEIVE_SMS"] = "HIGH",
        ["android.permission.READ_CONTACTS"] = "HIGH",
        ["android.permission.WRITE_CONTACTS"] = "HIGH",
        ["android.permission.READ_CALL_LOG"] = "HIGH",
        ["android.permission.RECORD_AUDIO"] = "HIGH",
        ["android.permission.CAMERA"] = "HIGH",
        ["android.permission.ACCESS_FINE_LOCATION"] = "HIGH",
        ["android.permission.ACCESS_BACKGROUND_LOCATION"] = "HIGH",
        ["android.permission.READ_EXTERNAL_STORAGE"] = "MEDIUM",
        ["android.permission.WRITE_EXTERNAL_STORAGE"] = "MEDIUM",
        ["android.permission.READ_PHONE_STATE"] = "HIGH",
        ["android.permission.SYSTEM_ALERT_WINDOW"] = "HIGH",
        ["android.permission.BIND_ACCESSIBILITY_SERVICE"] = "CRITICAL",
        ["android.permission.BIND_DEVICE_ADMIN"] = "CRITICAL",
        ["android.permission.REQUEST_INSTALL_PACKAGES"] = "HIGH",
        ["android.permission.INSTALL_PACKAGES"] = "CRITICAL",
        ["android.permission.READ_LOGS"] = "HIGH",
        ["android.permission.QUERY_ALL_PACKAGES"] = "MEDIUM",
        ["android.permission.GET_ACCOUNTS"] = "MEDIUM",
        ["android.permission.BLUETOOTH_ADMIN"] = "MEDIUM",
        ["android.permission.NFC"] = "MEDIUM",
        ["android.permission.INTERNET"] = "LOW",
        ["android.permission.ACCESS_NETWORK_STATE"] = "LOW",
        ["android.permission.WAKE_LOCK"] = "LOW",
        ["android.permission.FOREGROUND_SERVICE"] = "LOW"
    };

    // Class descriptor + method name: matched against DEX method_ids, no execution needed.
    private static readonly Dictionary<string, (string Api, string Level, int Weight)> SuspiciousMethods =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["Ljava/lang/Runtime;->exec"] = ("Runtime.exec", "CRITICAL", 10),
            ["Ljava/lang/ProcessBuilder;-><init>"] = ("ProcessBuilder.<init>", "HIGH", 7),
            ["Ldalvik/system/DexClassLoader;-><init>"] = ("DexClassLoader", "HIGH", 8),
            ["Ldalvik/system/PathClassLoader;-><init>"] = ("PathClassLoader", "HIGH", 8),
            ["Ldalvik/system/InMemoryDexClassLoader;-><init>"] = ("InMemoryDexClassLoader", "CRITICAL", 10),
            ["Ljava/lang/System;->loadLibrary"] = ("System.loadLibrary", "MEDIUM", 4),
            ["Ljava/lang/System;->load"] = ("System.load", "HIGH", 7),
            ["Landroid/telephony/TelephonyManager;->getDeviceId"] = ("getDeviceId", "HIGH", 7),
            ["Landroid/telephony/TelephonyManager;->getSubscriberId"] = ("getSubscriberId", "HIGH", 7),
            ["Landroid/telephony/TelephonyManager;->getImei"] = ("getImei", "HIGH", 7),
            ["Landroid/app/ActivityManager;->getRunningTasks"] = ("getRunningTasks", "MEDIUM", 4),
            ["Landroid/app/ActivityManager;->getRunningAppProcesses"] = ("getRunningAppProcesses", "MEDIUM", 4),
            ["Landroid/accounts/AccountManager;->getAccounts"] = ("getAccounts", "MEDIUM", 4),
            ["Landroid/content/pm/PackageManager;->getInstalledPackages"] = ("getInstalledPackages", "MEDIUM", 4),
            ["Landroid/webkit/WebView;->addJavascriptInterface"] = ("addJavascriptInterface", "HIGH", 8),
            ["Ljava/lang/reflect/Method;->invoke"] = ("Method.invoke", "MEDIUM", 4),
            ["Ljava/lang/Class;->forName"] = ("Class.forName", "MEDIUM", 3),
            ["Ljavax/crypto/Cipher;->getInstance"] = ("Cipher.getInstance", "LOW", 2),
            ["Ljava/net/URL;->openConnection"] = ("URL.openConnection", "LOW", 2),
            ["Lorg/apache/http/impl/client/DefaultHttpClient;-><init>"] = ("DefaultHttpClient", "LOW", 2),
            ["Lcom/android/internal/os/RuntimeInit;->nativeZygoteInit"] = ("nativeZygoteInit", "CRITICAL", 10),
            ["Ljava/lang/Class;->getDeclaredMethod"] = ("getDeclaredMethod", "LOW", 2),
            ["Ljava/lang/Class;->getDeclaredField"] = ("getDeclaredField", "LOW", 2)
        };

    public static bool LooksLikeApk(byte[] bytes, string path)
    {
        if (path.EndsWith(".apk", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".aab", StringComparison.OrdinalIgnoreCase)) return true;
        if (bytes.Length < 30 || bytes[0] != (byte)'P' || bytes[1] != (byte)'K' ||
            bytes[2] != 3 || bytes[3] != 4) return false;
        try
        {
            using var zip = OpenZip(bytes);
            return zip.Entries.Any(e =>
                e.FullName == "AndroidManifest.xml" ||
                e.FullName.EndsWith(".dex", StringComparison.OrdinalIgnoreCase));
        }
        catch { return false; }
    }

    private static ZipArchive OpenZip(byte[] bytes) =>
        new(new MemoryStream(bytes, writable: false), ZipArchiveMode.Read, leaveOpen: false);

    public static AnalysisReport Analyze(string path) => Analyze(File.ReadAllBytes(path), path);

    public static AnalysisReport Analyze(byte[] bytes, string path)
    {
        var report = new AnalysisReport
        {
            FileName = Path.GetFileName(path),
            FilePath = path,
            FileSize = bytes.Length,
            ImageType = "APK / Android package",
            Architecture = "Dalvik / ART",
            Sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
            Sha1 = Convert.ToHexString(SHA1.HashData(bytes)).ToLowerInvariant(),
            Md5 = Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant(),
            IsApk = true,
            Apk = new ApkSummary()
        };

        using var zip = OpenZip(bytes);
        var entries = zip.Entries.ToList();
        var byName = entries.ToDictionary(e => e.FullName, StringComparer.OrdinalIgnoreCase);
        report.Apk.EntryCount = entries.Count;

        var root = new ReportNode { Text = $"// {report.FileName}", Tone = Tone.Accent, Bold = true };
        report.Nodes.Add(root);

        BuildOverview(root, report, bytes, entries);
        var manifest = ParseManifest(byName);
        BuildManifest(root, report, manifest);
        var dexResults = BuildDex(root, report, byName);
        BuildSignature(root, report, byName, bytes);
        BuildNative(root, report, entries);
        BuildZipDetails(root, report, entries);
        Score(report, manifest, dexResults);
        BuildRisk(root, report);

        return report;
    }

    // ---- report sections ----

    private static void BuildOverview(ReportNode root, AnalysisReport report, byte[] bytes, List<ZipArchiveEntry> entries)
    {
        int total = entries.Sum(e => (long)e.Length) > 0 ? entries.Sum(e => (int)e.Length) : 0;
        long raw = entries.Sum(e => (long)e.CompressedLength);
        var node = root.Group($"OVERVIEW  ({report.FileName})", Tone.Accent);
        node.Add($"package      : {report.Apk!.Package}");
        node.Add($"version      : {report.Apk.VersionName}  (code {report.Apk.VersionCode})");
        node.Add($"sdk          : min {report.Apk.MinSdk}  /  target {report.Apk.TargetSdk}");
        node.Add($"size         : {report.FileSize:N0} B  |  uncompressed {total:N0} B  |  ratio {(report.FileSize > 0 ? (double)total / report.FileSize : 0):F2}");
        node.Add($"zip entries  : {entries.Count}");
        node.Add($"sha256       : {report.Sha256}");
        node.Add($"sha1         : {report.Sha1}");
        node.Add($"md5          : {report.Md5}");
    }

    private sealed class ManifestInfo
    {
        public string Package = "", VersionName = "", VersionCode = "", MinSdk = "", TargetSdk = "", CompileSdk = "";
        public string Application = "", Label = "";
        public bool Debuggable, AllowBackup, Cleartext, HasNetworkSecurityConfig;
        public readonly List<(string Name, string Level)> Permissions = new();
        public readonly List<(string Kind, string Name, string Exported, string Permission)> Components = new();
        public readonly List<string> Actions = new();
    }

    private static void BuildManifest(ReportNode root, AnalysisReport report, ManifestInfo m)
    {
        var a = report.Apk!;
        a.Package = m.Package;
        a.VersionName = m.VersionName;
        a.VersionCode = m.VersionCode;
        a.MinSdk = m.MinSdk;
        a.TargetSdk = m.TargetSdk;

        var node = root.Group($"MANIFEST  ({m.Package})", Tone.Accent);
        node.Add($"package      : {m.Package}");
        node.Add($"version      : {m.VersionName} (code {m.VersionCode})");
        node.Add($"sdk          : min {m.MinSdk} / target {m.TargetSdk} / compile {m.CompileSdk}");
        node.Add($"application  : {m.Application}");
        node.Add($"label        : {m.Label}");

        var flags = node.Group("APPLICATION FLAGS", Tone.Normal);
        flags.Add($"android:debuggable = {m.Debuggable.ToString().ToLowerInvariant()}",
            m.Debuggable ? Tone.Danger : Tone.Safe);
        flags.Add($"android:allowBackup = {m.AllowBackup.ToString().ToLowerInvariant()}",
            m.AllowBackup ? Tone.Warn : Tone.Safe);
        flags.Add($"usesCleartextTraffic = {m.Cleartext.ToString().ToLowerInvariant()}",
            m.Cleartext ? Tone.Warn : Tone.Safe);
        flags.Add($"networkSecurityConfig = {m.HasNetworkSecurityConfig}",
            m.HasNetworkSecurityConfig ? Tone.Normal : Tone.Muted);

        var perms = root.Group($"PERMISSIONS  {m.Permissions.Count}", Tone.Accent);
        a.PermissionCount = m.Permissions.Count;
        a.DangerousPermissionCount = m.Permissions.Count(p => p.Level != "NORMAL");
        if (m.Permissions.Count == 0) perms.Add("(none declared)", Tone.Muted);
        foreach (var (name, level) in m.Permissions.OrderByDescending(p => p.Level))
            perms.Add($"{level,-8} {name}", level is "CRITICAL" or "HIGH" ? Tone.Danger
                : level == "MEDIUM" ? Tone.Warn : level == "LOW" ? Tone.Accent : Tone.Normal,
                level is "CRITICAL" or "HIGH");

        var comps = root.Group($"COMPONENTS  {m.Components.Count}", Tone.Normal);
        foreach (var c in m.Components)
            comps.Add($"{c.Kind,-10} {c.Name}  exported={c.Exported}{(c.Permission.Length > 0 ? $"  permission={c.Permission}" : "")}",
                c.Exported == "true" ? Tone.Warn : Tone.Normal);

        if (m.Actions.Count > 0)
        {
            var filters = root.Group("INTENT ACTIONS", Tone.Muted);
            foreach (var action in m.Actions.Distinct().Take(80)) filters.Add(action, Tone.Muted);
        }
    }

    internal sealed class DexResult
    {
        public int Classes, Methods, Strings;
        public readonly Dictionary<string, (string Api, string Level, int Weight)> Sensitive = new();
        public readonly Dictionary<string, int> MethodsPerClass = new();
        public readonly List<string> Disassembly = new();
    }

    private static List<DexResult> BuildDex(ReportNode root, AnalysisReport report,
        Dictionary<string, ZipArchiveEntry> byName)
    {
        var results = new List<DexResult>();
        var dexNames = byName.Keys.Where(k => k.EndsWith(".dex", StringComparison.OrdinalIgnoreCase))
            .OrderBy(k => k != "classes.dex").ToList();
        report.Apk!.DexCount = dexNames.Count;

        var allSensitive = new Dictionary<string, (string Api, string Level, int Weight)>(StringComparer.OrdinalIgnoreCase);
        var dexRoot = root.Group($"DEX  ({dexNames.Count} files)", Tone.Accent);

        foreach (var name in dexNames)
        {
            byte[] data = ReadEntry(byName[name]);
            var dex = new DexFile(data);
            var fileNode = dexRoot.Group($"{name}  ({data.Length:N0} B)", Tone.Normal, false);
            if (!dex.IsValid)
            {
                fileNode.Add("invalid DEX header", Tone.Danger);
                results.Add(new DexResult());
                continue;
            }
            fileNode.Add($"format     : {dex.Format}   endian 0x{dex.EndianTag:X8}");
            fileNode.Add($"strings    : {dex.StringCount:N0}");
            fileNode.Add($"types      : {dex.TypeCount:N0}");
            fileNode.Add($"methods    : {dex.MethodCount:N0}");
            fileNode.Add($"classes    : {dex.ClassCount:N0}");

            var r = dex.Analyze(fileNode);
            results.Add(r);
            report.Apk.ClassCount += r.Classes;
            report.Apk.MethodCount += r.Methods;
            report.Apk.StringCount += r.Strings;
            foreach (var kv in r.Sensitive) allSensitive[kv.Key] = kv.Value;
        }

        report.Apk.SensitiveApiCount = allSensitive.Count;
        var sens = root.Group($"SENSITIVE API  {allSensitive.Count}", allSensitive.Count > 0 ? Tone.Danger : Tone.Safe);
        if (allSensitive.Count == 0) sens.Add("no known sensitive API references", Tone.Safe);
        foreach (var (key, v) in allSensitive.OrderByDescending(kv => kv.Value.Weight))
            sens.Add($"{v.Level,-8} {v.Api,-32} {key}", Tone.Danger, true);

        return results;
    }

    private static void BuildSignature(ReportNode root, AnalysisReport report,
        Dictionary<string, ZipArchiveEntry> byName, byte[] bytes)
    {
        var node = root.Group("SIGNATURE", Tone.Normal);
        string? certEntry = byName.Keys.FirstOrDefault(k =>
            k.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase) &&
            (k.EndsWith(".RSA", StringComparison.OrdinalIgnoreCase) ||
             k.EndsWith(".DSA", StringComparison.OrdinalIgnoreCase) ||
             k.EndsWith(".EC", StringComparison.OrdinalIgnoreCase)) &&
            k.Count(c => c == '/') == 1);
        bool hasV1 = certEntry is not null;
        bool hasV2V3 = HasApkSigningBlock(bytes);

        report.Apk!.SignatureScheme = hasV2V3 ? (hasV1 ? "v1 + v2/v3" : "v2/v3")
            : hasV1 ? "v1 (JAR signing)" : "unsigned";

        node.Add($"scheme      : {report.Apk.SignatureScheme}",
            hasV1 || hasV2V3 ? Tone.Normal : Tone.Danger);
        node.Add($"v2/v3 block : {hasV2V3}", hasV2V3 ? Tone.Safe : Tone.Warn);
        node.Add($"v1 cert     : {certEntry ?? "none"}");

        if (certEntry is not null)
        {
            try
            {
                using var cert = X509CertificateLoader.LoadCertificate(ReadEntry(byName[certEntry]));
                node.Add($"subject     : {cert.Subject}");
                node.Add($"issuer      : {cert.Issuer}");
                node.Add($"valid       : {cert.NotBefore:yyyy-MM-dd} → {cert.NotAfter:yyyy-MM-dd}",
                    DateTime.Now > cert.NotAfter ? Tone.Danger : Tone.Normal);
                node.Add($"serial      : {cert.SerialNumber}");
                node.Add($"sha256      : {Convert.ToHexString(cert.GetCertHash()).ToLowerInvariant()}");
                bool selfSigned = string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase);
                node.Add($"self-signed : {selfSigned}", selfSigned ? Tone.Warn : Tone.Normal);
            }
            catch (Exception ex) { node.Add($"cert parse failed: {ex.Message}", Tone.Warn); }
        }
    }

    private static bool HasApkSigningBlock(byte[] bytes)
    {
        // EOCD -> central directory offset -> APK Signing Block magic immediately before it.
        for (int i = bytes.Length - 22; i >= Math.Max(0, bytes.Length - 66000); i--)
        {
            if (i + 4 > bytes.Length || bytes[i] != 0x50 || bytes[i + 1] != 0x4B ||
                bytes[i + 2] != 0x05 || bytes[i + 3] != 0x06) continue;
            uint cdOffset = BitConverter.ToUInt32(bytes, i + 16);
            long magicAt = (long)cdOffset - 16;
            if (magicAt >= 0 && magicAt + 16 <= bytes.Length &&
                Encoding.ASCII.GetString(bytes, (int)magicAt, 16) == "APK Sig Block 42")
                return true;
            return false;
        }
        return false;
    }

    private static void BuildNative(ReportNode root, AnalysisReport report, List<ZipArchiveEntry> entries)
    {
        var libs = entries.Where(e => e.FullName.EndsWith(".so", StringComparison.OrdinalIgnoreCase)).ToList();
        var node = root.Group($"NATIVE LIBS  {libs.Count}", Tone.Normal);
        report.Apk!.NativeLibCount = libs.Count;
        if (libs.Count == 0) { node.Add("(none)", Tone.Muted); return; }
        foreach (var abiGroup in libs.GroupBy(e => e.FullName.Split('/')[0]).OrderBy(g => g.Key))
        {
            var g = node.Group($"{abiGroup.Key}  ({abiGroup.Count()})", Tone.Normal, false);
            foreach (var e in abiGroup.OrderBy(e => e.FullName).Take(120))
                g.Add($"{Path.GetFileName(e.FullName),-46} {e.Length,10:N0} B  crc 0x{e.Crc32:X8}", Tone.Muted);
        }
    }

    private static void BuildZipDetails(ReportNode root, AnalysisReport report, List<ZipArchiveEntry> entries)
    {
        var node = root.Group("PACKAGE CONTENTS", Tone.Muted, false);
        var top = entries.GroupBy(e => e.FullName.Split('/')[0]).OrderByDescending(g => g.Count()).Take(20);
        foreach (var g in top) node.Add($"{g.Key,-28} {g.Count(),5} entries", Tone.Muted);

        int stored = entries.Count(e => e.CompressedLength == e.Length && e.Length > 0);
        node.Add($"stored (uncompressed) entries: {stored}", stored > entries.Count / 2 ? Tone.Warn : Tone.Muted);

        var suspicious = entries.Where(e =>
            e.FullName.Contains("..", StringComparison.Ordinal) ||
            e.FullName.StartsWith("/", StringComparison.Ordinal) ||
            (e.FullName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !e.FullName.StartsWith("assets/", StringComparison.OrdinalIgnoreCase)) ||
            e.FullName.EndsWith(".js", StringComparison.OrdinalIgnoreCase)).Take(30).ToList();
        if (suspicious.Count > 0)
        {
            var s = node.Group($"UNUSUAL ENTRIES  {suspicious.Count}", Tone.Warn, false);
            foreach (var e in suspicious) s.Add($"{e.FullName}  ({e.Length:N0} B)", Tone.Warn);
        }
    }

    private static void Score(AnalysisReport report, ManifestInfo m, List<DexResult> dex)
    {
        int score = 0;
        var findings = report.Findings;
        void Flag(string sev, string title, string detail, int weight)
        {
            score += weight;
            findings.Add(new Finding { Severity = sev, Title = title, Detail = detail, Weight = weight });
        }

        if (m.Debuggable) Flag("HIGH", "APK is debuggable", "android:debuggable=true allows arbitrary code injection via debugger", 12);
        if (m.AllowBackup) Flag("MEDIUM", "Backup allowed", "android:allowBackup=true exposes app data to adb backup", 4);
        if (m.Cleartext) Flag("MEDIUM", "Cleartext traffic allowed", "usesCleartextTraffic=true permits unencrypted HTTP", 5);
        if (!m.HasNetworkSecurityConfig) Flag("LOW", "No network security config", "no explicit NetworkSecurityConfig, falls back to platform defaults", 2);

        foreach (var (name, level) in m.Permissions.Where(p => p.Level is "CRITICAL" or "HIGH"))
            Flag(level, "Dangerous permission", name, level == "CRITICAL" ? 9 : 5);

        foreach (var c in m.Components.Where(c => c.Exported == "true"))
            Flag("MEDIUM", "Exported component", $"{c.Kind} {c.Name}", 3);

        var allApi = new Dictionary<string, (string Api, string Level, int Weight)>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in dex)
            foreach (var kv in d.Sensitive) allApi[kv.Key] = kv.Value;
        foreach (var (key, v) in allApi)
            Flag(v.Level, "Sensitive API reference", $"{v.Api} from {key}", v.Weight);

        if (report.Apk!.SignatureScheme == "unsigned")
            Flag("HIGH", "Unsigned APK", "no v1/v2/v3 signature found", 10);

        score = Math.Clamp(score, 0, 100);
        report.RiskScore = score;
        report.RiskLevel = score >= 75 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
        report.Apk.RiskNote = $"{findings.Count} finding(s), top: " +
            string.Join(", ", findings.OrderByDescending(f => f.Weight).Take(3).Select(f => f.Title));
    }

    private static void BuildRisk(ReportNode root, AnalysisReport report)
    {
        var node = root.Group($"RISK  {report.RiskScore}/100 {report.RiskLevel}",
            report.RiskScore >= 50 ? Tone.Danger : report.RiskScore >= 25 ? Tone.Warn : Tone.Safe);
        node.Add(report.Apk!.RiskNote, report.RiskScore >= 50 ? Tone.Warn : Tone.Muted);
        foreach (var f in report.Findings.OrderByDescending(f => f.Weight).Take(40))
            node.Add($"[{f.Severity,-8}] {f.Title}  — {f.Detail}",
                f.Severity is "CRITICAL" or "HIGH" ? Tone.Danger :
                f.Severity == "MEDIUM" ? Tone.Warn : Tone.Normal);
    }

    // ---- binary AndroidManifest.xml (AXML) ----

    private static ManifestInfo ParseManifest(Dictionary<string, ZipArchiveEntry> byName)
    {
        var m = new ManifestInfo();
        if (!byName.TryGetValue("AndroidManifest.xml", out var entry)) return m;
        byte[] data = ReadEntry(entry);
        if (data.Length < 16 || BitConverter.ToUInt16(data, 0) != RES_XML_TYPE) return m;

        string[] strings = Array.Empty<string>();
        // RES_XML_TYPE is itself a chunk: child chunks start after its headerSize, not at a fixed 8.
        int pos = BitConverter.ToUInt16(data, 2);
        while (pos + 8 <= data.Length)
        {
            uint type = BitConverter.ToUInt16(data, pos); // chunk type is 16-bit; next 16 bits are headerSize
            uint size = BitConverter.ToUInt32(data, pos + 4);
            if (size < 8 || pos + size > data.Length) break;

            if (type == RES_STRING_POOL_TYPE)
                strings = ParseStringPool(data, pos, (int)size);
            else if (type == RES_XML_START_ELEMENT_TYPE && strings.Length > 0)
            {
                // ResXMLTree_node: header(8) + lineNumber(4) + comment(4), then ResXMLTree_attrExt.
                int attrBase = pos + 16 + BitConverter.ToUInt16(data, pos + 24);
                int attrSize = BitConverter.ToUInt16(data, pos + 26);
                int attrCount = BitConverter.ToUInt16(data, pos + 28);
                string name = GetString(strings, BitConverter.ToUInt32(data, pos + 20));
                var attrs = new Dictionary<string, (string Text, byte Type, uint Data)>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < attrCount; i++)
                {
                    int a = attrBase + i * attrSize;
                    if (a + 20 > data.Length) break;
                    uint nameIdx = BitConverter.ToUInt32(data, a + 4);
                    uint raw = BitConverter.ToUInt32(data, a + 8);
                    byte dataType = data[a + 15];
                    uint val = BitConverter.ToUInt32(data, a + 16);
                    string text = raw != 0xFFFFFFFF ? GetString(strings, raw)
                        : dataType == 0x03 ? GetString(strings, val)
                        : dataType == 0x12 ? (val != 0 ? "true" : "false")
                        : val.ToString();
                    attrs[GetString(strings, nameIdx)] = (text, dataType, val);
                }
                ApplyManifestElement(m, name, attrs);
            }
            pos += (int)size;
        }
        return m;
    }

    private static void ApplyManifestElement(ManifestInfo m, string name,
        Dictionary<string, (string Text, byte Type, uint Data)> a)
    {
        string S(string key) => a.TryGetValue(key, out var v) ? v.Text : "";
        bool B(string key) => a.TryGetValue(key, out var v) &&
            (v.Type == 0x12 ? v.Data != 0 : string.Equals(v.Text, "true", StringComparison.OrdinalIgnoreCase));

        switch (name)
        {
            case "manifest":
                m.Package = S("package");
                m.VersionName = S("versionName");
                m.VersionCode = a.TryGetValue("versionCode", out var vc) ? vc.Data.ToString() : S("versionCode");
                m.MinSdk = a.TryGetValue("minSdkVersion", out var mn) ? mn.Data.ToString() : S("minSdkVersion");
                m.TargetSdk = a.TryGetValue("targetSdkVersion", out var ts) ? ts.Data.ToString() : S("targetSdkVersion");
                m.CompileSdk = a.TryGetValue("compileSdkVersion", out var cs) ? cs.Data.ToString() : S("compileSdkVersion");
                break;
            case "uses-sdk":
                if (m.MinSdk.Length == 0) m.MinSdk = a.TryGetValue("minSdkVersion", out var mn2) ? mn2.Data.ToString() : S("minSdkVersion");
                if (m.TargetSdk.Length == 0) m.TargetSdk = a.TryGetValue("targetSdkVersion", out var ts2) ? ts2.Data.ToString() : S("targetSdkVersion");
                break;
            case "uses-permission":
            case "uses-permission-sdk-23":
                if (S("name").Length > 0)
                    m.Permissions.Add((S("name"), PermissionLevel(S("name"))));
                break;
            case "permission":
                if (S("name").Length > 0)
                    m.Permissions.Add((S("name") + " [defined]", S("protectionLevel").ToUpperInvariant()));
                break;
            case "application":
                m.Application = S("name");
                m.Label = S("label");
                m.Debuggable = B("debuggable");
                m.AllowBackup = B("allowBackup");
                m.Cleartext = B("usesCleartextTraffic");
                m.HasNetworkSecurityConfig = S("networkSecurityConfig").Length > 0;
                break;
            case "activity":
            case "service":
            case "receiver":
            case "provider":
                m.Components.Add((name, S("name"), B("exported") ? "true" : "false", S("permission")));
                break;
            case "action":
                if (S("name").Length > 0) m.Actions.Add(S("name"));
                break;
        }
    }

    private static string[] ParseStringPool(byte[] d, int chunk, int size)
    {
        int count = (int)BitConverter.ToUInt32(d, chunk + 8);
        uint flags = BitConverter.ToUInt32(d, chunk + 16);
        int stringsStart = (int)BitConverter.ToUInt32(d, chunk + 20);
        int headerSize = BitConverter.ToUInt16(d, chunk + 2); // headerSize is 16-bit; +4 is chunk size
        if (count < 0 || count > 100000 || headerSize < 28) return Array.Empty<string>();
        var result = new string[count];
        int baseOff = chunk + stringsStart;
        for (int i = 0; i < count; i++)
        {
            int off = (int)BitConverter.ToUInt32(d, chunk + headerSize + i * 4);
            int p = baseOff + off;
            if (p < 0 || p >= d.Length) continue;
            result[i] = (flags & UTF8_FLAG) != 0 ? ReadPoolUtf8(d, p, chunk + size) : ReadPoolUtf16(d, p, chunk + size);
        }
        return result;
    }

    private static string ReadPoolUtf8(byte[] d, int p, int limit)
    {
        ReadLen8(d, ref p); // utf16 length
        int byteLen = ReadLen8(d, ref p);
        if (byteLen < 0 || p + byteLen > limit) return "";
        return DecodeMutf8(d, p, byteLen);
    }

    private static string ReadPoolUtf16(byte[] d, int p, int limit)
    {
        int len = d[p] | (d[p + 1] << 8);
        p += 2;
        if ((len & 0x8000) != 0) len = ((len & 0x7FFF) << 16) | (d[p++] | (d[p++] << 8));
        if (len < 0 || p + len * 2 > limit) return "";
        return Encoding.Unicode.GetString(d, p, len * 2);
    }

    private static int ReadLen8(byte[] d, ref int p)
    {
        int len = d[p++];
        if ((len & 0x80) != 0) len = ((len & 0x7F) << 8) | d[p++];
        return len;
    }

    /// <summary>Modified UTF-8: 0xC0 0x80 is NUL, surrogate pairs are encoded as two 3-byte units.</summary>
    internal static string DecodeMutf8(byte[] d, int p, int len)
    {
        int end = Math.Min(d.Length, p + len);
        var chars = new List<char>(len);
        while (p < end)
        {
            int b = d[p++];
            if (b < 0x80) { chars.Add((char)b); continue; }
            if ((b & 0xE0) == 0xC0 && p < end)
            {
                int b2 = d[p++];
                chars.Add((char)(((b & 0x1F) << 6) | (b2 & 0x3F)));
                continue;
            }
            if ((b & 0xF0) == 0xE0 && p + 1 < end)
            {
                int b2 = d[p++], b3 = d[p++];
                chars.Add((char)(((b & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)));
                continue;
            }
            chars.Add('\uFFFD');
        }
        return new string(chars.ToArray());
    }

    private static string GetString(string[] strings, uint idx) =>
        idx < (uint)strings.Length ? strings[idx] : "";

    // ---- helpers ----

    private static byte[] ReadEntry(ZipArchiveEntry entry)
    {
        using var s = entry.Open();
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    internal static string PermissionLevel(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "NORMAL";
        foreach (var kv in DangerousPermissions)
            if (name.EndsWith("." + kv.Key.Split('.').Last(), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, kv.Key, StringComparison.OrdinalIgnoreCase))
                return kv.Value;
        return "NORMAL";
    }

    internal static (string Api, string Level, int Weight)? MatchSuspicious(string descriptor, string method)
    {
        string key = descriptor + "->" + method;
        if (SuspiciousMethods.TryGetValue(key, out var hit)) return hit;
        foreach (var kv in SuspiciousMethods)
        {
            string d = kv.Key[..kv.Key.IndexOf("->", StringComparison.Ordinal)];
            string m = kv.Key[(kv.Key.IndexOf("->", StringComparison.Ordinal) + 2)..];
            if (descriptor.EndsWith(d.Split('/').Last().TrimEnd(';'), StringComparison.OrdinalIgnoreCase) &&
                string.Equals(method, m, StringComparison.OrdinalIgnoreCase)) return kv.Value;
        }
        return null;
    }
}

/// <summary>Minimal DEX reader: header tables, class/method enumeration, string scan and Dalvik disassembly.</summary>
internal sealed class DexFile
{
    private enum Kind { None, Reg, RegReg, RegReg16, RegLit4, Lit8, Lit16, Lit32, Lit64,
        String, Type, Field, Field1, Method, MethodRange, RegRegType, RegRegReg,
        RegRegLit8, RegRegLit16, RegLit16, RegLit32 }

    private readonly record struct Op(string Name, int Units, Kind Kind);

    private static readonly Op[] Ops = BuildOps();

    private readonly byte[] _d;
    private readonly string[] _stringCache;

    public bool IsValid { get; }
    public string Format => _d.Length >= 8 ? Encoding.ASCII.GetString(_d, 0, 8).Replace("\0", "") : "";
    public uint EndianTag => U32(0x28);
    public int StringCount => (int)U32(0x38);
    public int TypeCount => (int)U32(0x40);
    public int MethodCount => (int)U32(0x58);
    public int ClassCount => (int)U32(0x60);

    private uint U32(int p) => p >= 0 && p + 4 <= _d.Length ? BitConverter.ToUInt32(_d, p) : 0;
    private ushort U16(int p) => p >= 0 && p + 2 <= _d.Length ? BitConverter.ToUInt16(_d, p) : (ushort)0;

    public DexFile(byte[] data)
    {
        _d = data;
        IsValid = data.Length >= 112 && data.Length >= U32(0x20) &&
            data.Length >= 4 && data[0] == 'd' && data[1] == 'e' && data[2] == 'x' && data[3] == '\n' &&
            EndianTag == 0x12345678;
        _stringCache = new string[StringCount];
    }

    private static Op[] BuildOps()
    {
        var ops = new Op[256];
        for (int i = 0; i < ops.Length; i++) ops[i] = new Op($"op{i:X2}", 1, Kind.None);
        void S(int c, string n, int u, Kind k) => ops[c] = new Op(n, u, k);

        S(0x00, "nop", 1, Kind.None);
        S(0x01, "move", 1, Kind.RegReg); S(0x02, "move/from16", 2, Kind.RegReg16); S(0x03, "move/16", 3, Kind.RegReg16);
        S(0x04, "move-wide", 1, Kind.RegReg); S(0x05, "move-wide/from16", 2, Kind.RegReg16); S(0x06, "move-wide/16", 3, Kind.RegReg16);
        S(0x07, "move-object", 1, Kind.RegReg); S(0x08, "move-object/from16", 2, Kind.RegReg16); S(0x09, "move-object/16", 3, Kind.RegReg16);
        S(0x0A, "move-result", 1, Kind.Reg); S(0x0B, "move-result-wide", 1, Kind.Reg);
        S(0x0C, "move-result-object", 1, Kind.Reg); S(0x0D, "move-exception", 1, Kind.Reg);
        S(0x0E, "return-void", 1, Kind.None); S(0x0F, "return", 1, Kind.Reg);
        S(0x10, "return-wide", 1, Kind.Reg); S(0x11, "return-object", 1, Kind.Reg);
        S(0x12, "const/4", 1, Kind.RegLit4); S(0x13, "const/16", 2, Kind.RegLit16);
        S(0x14, "const", 3, Kind.RegLit32); S(0x15, "const/high16", 2, Kind.RegLit16);
        S(0x16, "const-wide/16", 2, Kind.RegLit16); S(0x17, "const-wide/32", 3, Kind.RegLit32);
        S(0x18, "const-wide", 5, Kind.Lit64); S(0x19, "const-wide/high16", 2, Kind.RegLit16);
        S(0x1A, "const-string", 2, Kind.String); S(0x1B, "const-string/jumbo", 3, Kind.String);
        S(0x1C, "const-class", 2, Kind.Type);
        S(0x1D, "monitor-enter", 1, Kind.Reg); S(0x1E, "monitor-exit", 1, Kind.Reg);
        S(0x1F, "check-cast", 2, Kind.Type); S(0x20, "instance-of", 3, Kind.RegRegType);
        S(0x21, "array-length", 2, Kind.RegRegReg); S(0x22, "new-instance", 2, Kind.Type);
        S(0x23, "new-array", 3, Kind.RegRegType);
        S(0x24, "filled-new-array", 3, Kind.Method); S(0x25, "filled-new-array/range", 3, Kind.Method);
        S(0x26, "fill-array-data", 3, Kind.Lit32); S(0x27, "throw", 1, Kind.Reg);
        S(0x28, "goto", 1, Kind.Lit8); S(0x29, "goto/16", 2, Kind.Lit16); S(0x2A, "goto/32", 3, Kind.Lit32);
        S(0x2B, "packed-switch", 3, Kind.RegLit32); S(0x2C, "sparse-switch", 3, Kind.RegLit32);

        string[] cmp = { "cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long" };
        for (int i = 0; i < cmp.Length; i++) S(0x2D + i, cmp[i], 3, Kind.RegRegReg);
        string[] ifcc = { "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le" };
        for (int i = 0; i < ifcc.Length; i++) S(0x32 + i, ifcc[i], 3, Kind.RegRegLit16);
        string[] ifz = { "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez" };
        for (int i = 0; i < ifz.Length; i++) S(0x38 + i, ifz[i], 2, Kind.RegLit16);

        string[] getters = { "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short" };
        for (int i = 0; i < getters.Length; i++) S(0x52 + i, getters[i], 2, Kind.Field);
        string[] sgetters = { "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short" };
        for (int i = 0; i < sgetters.Length; i++) S(0x60 + i, sgetters[i], 2, Kind.Field1);

        string[] invoke = { "invoke-virtual", "invoke-super", "invoke-direct", "invoke-static", "invoke-interface" };
        for (int i = 0; i < invoke.Length; i++) S(0x6E + i, invoke[i], 3, Kind.Method);
        for (int i = 0; i < invoke.Length; i++) S(0x74 + i, invoke[i] + "/range", 3, Kind.MethodRange);
        for (int i = 0; i < invoke.Length; i++) S(0x9A + i, invoke[i] + "-quick", 3, Kind.Method);

        string[] bin = { "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int",
            "shl-int", "shr-int", "ushr-int", "add-long", "sub-long", "mul-long", "div-long", "rem-long",
            "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
            "add-float", "sub-float", "mul-float", "div-float", "rem-float",
            "add-double", "sub-double", "mul-double", "div-double", "rem-double" };
        for (int i = 0; i < bin.Length; i++) S(0xD0 + i, bin[i], 3, Kind.RegRegReg);

        string[] lit8 = { "add-int/lit8", "sub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8",
            "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8" };
        for (int i = 0; i < lit8.Length; i++) S(0xED + i, lit8[i], 2, Kind.RegRegLit8);
        string[] lit16 = { "add-int/lit16", "sub-int/lit16", "mul-int/lit16", "div-int/lit16", "rem-int/lit16",
            "and-int/lit16", "or-int/lit16", "xor-int/lit16" };
        for (int i = 0; i < lit16.Length; i++) S(0xF8 + i, lit16[i], 2, Kind.RegRegLit16);

        S(0xFA, "invoke-polymorphic", 4, Kind.Method);
        S(0xFB, "invoke-custom", 3, Kind.Method);
        S(0xFC, "const-method-handle", 3, Kind.Method);
        S(0xFD, "const-method-type", 3, Kind.Method);
        return ops;
    }

    private string StringAt(int idx)
    {
        if (idx < 0 || idx >= _stringCache.Length) return "";
        if (_stringCache[idx] is not null) return _stringCache[idx];
        uint off = U32((int)U32(0x3C) + idx * 4);
        if (off + 4 > _d.Length) return "";
        int p = (int)off;
        int len = 0;
        while (p < _d.Length && (_d[p] & 0x80) != 0) { len = (len << 7) | (_d[p] & 0x7F); p++; }
        if (p < _d.Length) len = (len << 7) | _d[p++];
        var s = ApkAnalyzer.DecodeMutf8(_d, p, Math.Max(0, Math.Min(len, _d.Length - p)));
        _stringCache[idx] = s;
        return s;
    }

    private string TypeAt(int idx)
    {
        uint stringIdx = U32((int)U32(0x44) + idx * 4);
        return StringAt((int)stringIdx);
    }

    private string FieldAt(int idx)
    {
        int p = (int)U32(0x54) + idx * 8;
        string cls = TypeAt(U16(p));
        string type = TypeAt(U16(p + 2));
        string name = StringAt((int)U32(p + 4));
        return $"{cls}->{name}:{type}";
    }

    private (string Cls, string Proto, string Name) MethodAt(int idx)
    {
        int p = (int)U32(0x5C) + idx * 8;
        string cls = TypeAt(U16(p));
        string proto = ProtoAt(U16(p + 2));
        string name = StringAt((int)U32(p + 4));
        return (cls, proto, name);
    }

    private string ProtoAt(int idx)
    {
        int p = (int)U32(0x4C) + idx * 12;
        string ret = TypeAt((int)U32(p + 4));
        return $"({ret})";
    }

    private static int ReadUleb(byte[] d, int p, out uint value)
    {
        value = 0;
        int shift = 0;
        while (p < d.Length && shift < 35)
        {
            byte b = d[p++];
            value |= (uint)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        return p;
    }

    public ApkAnalyzer.DexResult Analyze(ReportNode dexNode)
    {
        var r = new ApkAnalyzer.DexResult { Strings = StringCount };
        int methodsTotal = MethodCount;
        var classInfo = new List<(string Name, int Methods, uint DataOff)>();

        for (int i = 0; i < ClassCount; i++)
        {
            int p = (int)U32(0x64) + i * 32;
            string cls = TypeAt((int)U32(p));
            uint dataOff = U32(p + 24);
            int methodCount = 0;
            if (dataOff != 0 && dataOff < _d.Length)
            {
                int q = ReadUleb(_d, (int)dataOff, out _);
                q = ReadUleb(_d, q, out _);
                q = ReadUleb(_d, q, out _);
                q = ReadUleb(_d, q, out uint direct);
                q = ReadUleb(_d, q, out uint virt);
                methodCount = (int)(direct + virt);
            }
            classInfo.Add((cls, methodCount, dataOff));
            r.MethodsPerClass[cls] = methodCount;
            r.Classes++;
        }
        r.Methods = methodsTotal;

        for (int i = 0; i < MethodCount; i++)
        {
            var (cls, proto, name) = MethodAt(i);
            var hit = ApkAnalyzer.MatchSuspicious(cls, name);
            if (hit is not null)
            {
                string key = cls + "->" + name;
                if (!r.Sensitive.ContainsKey(key)) r.Sensitive[key] = hit.Value;
            }
        }

        var strRoot = dexNode.Group("STRINGS", Tone.Muted, false);
        int shown = 0;
        for (int i = 0; i < StringCount && shown < 120; i++)
        {
            string s = StringAt(i);
            if (s.Length < 5) continue;
            var tone = Tone.Muted;
            string tag = "";
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) { tone = Tone.Warn; tag = "URL "; }
            else if (s.Contains(":///", StringComparison.Ordinal) || s.Contains("/sdcard/", StringComparison.Ordinal)) { tone = Tone.Warn; tag = "PATH "; }
            else if (s.Contains("su", StringComparison.OrdinalIgnoreCase) && s.Length < 20) { tone = Tone.Warn; tag = "ROOT? "; }
            else if (s.Contains("password", StringComparison.OrdinalIgnoreCase) || s.Contains("secret", StringComparison.OrdinalIgnoreCase)) { tone = Tone.Danger; tag = "SECRET "; }
            else continue;
            strRoot.Add(tag + s, tone);
            shown++;
        }

        var classRoot = dexNode.Group("CLASSES", Tone.Normal, false);
        var sensitiveKeys = r.Sensitive.Keys.Select(k => k.Split("->")[0].TrimEnd(';').Split('/').Last()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var c in classInfo.OrderByDescending(c => c.Methods).Take(60))
        {
            bool hot = sensitiveKeys.Any(k => c.Name.EndsWith(k, StringComparison.OrdinalIgnoreCase));
            classRoot.Add($"{c.Name,-72} {c.Methods,4} methods", hot ? Tone.Danger : Tone.Normal, hot);
        }

        var disRoot = dexNode.Group("DISASSEMBLY (sample)", Tone.Muted, false);
        foreach (var c in classInfo.OrderByDescending(c => c.Methods).Take(6))
        {
            var clsNode = disRoot.Group(c.Name, Tone.Normal, false);
            DisassembleClass(c.DataOff, clsNode, r);
        }
        return r;
    }

    private int methodIndex;

    private void DisassembleClass(uint dataOff, ReportNode node, ApkAnalyzer.DexResult r)
    {
        if (dataOff == 0 || dataOff >= _d.Length) return;
        int q = ReadUleb(_d, (int)dataOff, out uint staticFields);
        q = ReadUleb(_d, q, out uint instFields);
        q = ReadUleb(_d, q, out uint directMethods);
        q = ReadUleb(_d, q, out uint virtualMethods);
        for (int i = 0; i < staticFields + instFields; i++)
        {
            q = ReadUleb(_d, q, out _);
            q = ReadUleb(_d, q, out _);
        }
        int shownMethods = 0;
        for (int i = 0; i < directMethods + virtualMethods && shownMethods < 5; i++)
        {
            q = ReadUleb(_d, q, out uint idxDiff);
            q = ReadUleb(_d, q, out uint flags);
            q = ReadUleb(_d, q, out uint codeOff);
            if (codeOff == 0 || codeOff + 16 > _d.Length) continue;
            int c = (int)codeOff;
            int insnsSize = (int)U32(c + 12);
            if (insnsSize <= 0 || c + 16 + insnsSize * 2 > _d.Length) continue;
            var m = MethodAt(methodIndex++);
            var mn = node.Group($"{m.Name}{m.Proto}  (0x{flags:X8})", Tone.Muted, false);
            int count = 0;
            int p = 0;
            while (p < insnsSize && count < 14)
            {
                var line = Disassemble(_d, c + 16, ref p, insnsSize);
                mn.Add(line, Tone.Muted);
                r.Disassembly.Add(line);
                count++;
            }
            shownMethods++;
        }
    }

    private string Disassemble(byte[] d, int codeStart, ref int p, int limit)
    {
        ushort w0 = U16(codeStart + p * 2);
        int op = w0 & 0xFF;
        var spec = Ops[op];
        int units = Math.Max(1, spec.Units);
        string a = $"v{(w0 >> 8) & 0xF}";
        string b = $"v{w0 & 0xF}";
        ushort w1 = p + 1 < limit ? U16(codeStart + (p + 1) * 2) : (ushort)0;
        ushort w2 = p + 2 < limit ? U16(codeStart + (p + 2) * 2) : (ushort)0;
        string operand = spec.Kind switch
        {
            Kind.Reg => a,
            Kind.RegReg => $"{a}, {b}",
            Kind.RegReg16 => $"{a}, v{w1}",
            Kind.RegLit4 => $"{a}, 0x{w0 & 0xF:X}",
            Kind.Lit8 => $"0x{(w0 >> 8) & 0xF:X}",
            Kind.Lit16 => $"0x{w1:X4}",
            Kind.Lit32 => $"0x{w1:X4}{w2:X4}",
            Kind.Lit64 => $"0x{w1:X4}{w2:X4}",
            Kind.String => $"{a}, \"{StringAt(w1)}\"",
            Kind.Type => $"{a}, {TypeAt(w1)}",
            Kind.Field => $"{a}, {FieldAt(w1)}",
            Kind.Field1 => FieldAt(w1),
            Kind.Method => MethodAt(w1) is var mm ? $"{a}, {mm.Cls}->{mm.Name}{mm.Proto}" : "",
            Kind.MethodRange => MethodAt(w1) is var mr ? $"{{{w0 >> 8 & 0xF}}}, {mr.Cls}->{mr.Name}{mr.Proto}, v{w2}" : "",
            Kind.RegRegType => $"{a}, {b}, {TypeAt(w1)}",
            Kind.RegRegReg => $"{a}, {b}, v{w1 & 0xF}",
            Kind.RegRegLit8 => $"{a}, {b}, 0x{w1 & 0xFF:X2}",
            Kind.RegRegLit16 => $"{a}, {b}, 0x{w1:X4}",
            Kind.RegLit16 => $"{a}, 0x{w1:X4}",
            Kind.RegLit32 => $"{a}, 0x{w1:X4}{w2:X4}",
            _ => ""
        };
        string bytes = "";
        for (int i = 0; i < Math.Min(units, 4); i++)
            bytes += U16(codeStart + (p + i) * 2).ToString("X4") + " ";
        p += units;
        return $"{bytes,-18} {spec.Name,-22} {operand}".TrimEnd();
    }
}
