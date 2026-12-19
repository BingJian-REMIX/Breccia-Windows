using System.IO;

namespace Breccia.WPF;

/// <summary>Directory batch scanner. Uses lightweight analysis (no full C# decompilation).</summary>
public static class BatchAnalyzer
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".drv", ".apk", ".aab"
    };

    public static WorkspaceResult Scan(string directory, bool recursive)
    {
        var result = new WorkspaceResult { Title = "BATCH SCAN" };
        var root = new ReportNode
        {
            Text = $"BATCH SCAN / {directory}",
            Tone = Tone.Accent,
            Bold = true
        };
        result.Nodes.Add(root);

        var files = new List<string>();
        try
        {
            files.AddRange(Directory.EnumerateFiles(
                directory,
                "*",
                recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly)
                .Where(p => Extensions.Contains(Path.GetExtension(p))));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            root.Add($"目录枚举失败：{ex.Message}", Tone.Danger, true);
            return result;
        }

        var reports = new List<AnalysisReport>();
        var failures = new List<string>();
        foreach (string file in files)
        {
            try
            {
                byte[] bytes = File.ReadAllBytes(file);
                bool apk = ApkAnalyzer.LooksLikeApk(bytes, file);
                var report = apk
                    ? ApkAnalyzer.Analyze(bytes, file)
                    : PeAnalyzer.Analyze(bytes, file, fullCSharp: false);
                reports.Add(report);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                failures.Add($"{Path.GetFileName(file)}: {ex.GetType().Name} {ex.Message}");
            }
        }

        root.Add($"Files   : {files.Count} found / {reports.Count} analyzed / {failures.Count} failed",
            failures.Count > 0 ? Tone.Warn : Tone.Normal, true);
        root.Add($"Size    : {reports.Sum(r => r.FileSize):N0} bytes", Tone.Muted);
        root.Add("Mode    : lightweight (full C# decompilation skipped; open a file individually for EXPORT CS)", Tone.Muted);

        var risk = root.Group("RISK SUMMARY / 风险汇总", Tone.Normal, false);
        foreach (var g in reports.GroupBy(r => r.RiskLevel, StringComparer.OrdinalIgnoreCase)
                     .OrderByDescending(g => g.Count()))
            risk.Add($"{g.Key,-12} {g.Count(),5}  files", g.Key is "CRITICAL" or "HIGH" ? Tone.Danger : Tone.Muted);
        var avg = reports.Count == 0 ? 0.0 : reports.Average(r => r.RiskScore);
        risk.Add($"Average score: {avg:F1}", Tone.Normal);

        var top = root.Group("TOP RISK / 高风险样本", Tone.Normal, false);
        foreach (var r in reports.OrderByDescending(r => r.RiskScore).Take(40))
        {
            string meta = r.IsApk
                ? $"APK {r.Apk?.Package ?? "-"} perms {r.Apk?.PermissionCount ?? 0}"
                : $"{r.Architecture} {r.ReFunctionCount} funcs / {r.ReStringXrefCount} str-xrefs";
            top.Add($"[{r.RiskScore,3}] {r.RiskLevel,-8} {r.FileName,-40} {meta}",
                r.RiskScore >= 70 ? Tone.Danger : r.RiskScore >= 40 ? Tone.Warn : Tone.Muted);
        }
        if (top.Children.Count == 0) top.Add("(none)", Tone.Muted);

        var managed = root.Group("MANAGED .NET / 托管程序集", Tone.Normal, false);
        foreach (var r in reports.Where(r => r.IsDotNet).Take(40))
            managed.Add($"{r.FileName,-44} {r.ReFunctionCount} funcs / {r.ManagedTypeCount} types / C# {r.CSharpLineCount} lines", Tone.Normal);
        if (managed.Children.Count == 0) managed.Add("(none)", Tone.Muted);

        var apks = root.Group("APK / 安卓包", Tone.Normal, false);
        foreach (var r in reports.Where(r => r.IsApk).Take(40))
            apks.Add($"{r.FileName,-44} {r.Apk?.Package ?? "-"}  dangerous {r.Apk?.DangerousPermissionCount ?? 0}  so {r.Apk?.NativeLibCount ?? 0}", Tone.Normal);
        if (apks.Children.Count == 0) apks.Add("(none)", Tone.Muted);

        if (failures.Count > 0)
        {
            var err = root.Group("FAILURES / 失败项", Tone.Warn, false);
            foreach (string line in failures.Take(80)) err.Add(line, Tone.Warn);
        }

        return result;
    }
}
