namespace Breccia.WPF;

/// <summary>Compares two analysis reports and produces a WORK-tab tree.</summary>
public static class DiffAnalyzer
{
    public static WorkspaceResult Compare(AnalysisReport a, AnalysisReport b)
    {
        var result = new WorkspaceResult { Title = "SAMPLE DIFF" };
        var root = new ReportNode
        {
            Text = $"SAMPLE DIFF / {a.FileName}  ->  {b.FileName}",
            Tone = Tone.Accent,
            Bold = true
        };
        result.Nodes.Add(root);

        bool sameHash = string.Equals(a.Sha256, b.Sha256, StringComparison.OrdinalIgnoreCase);
        root.Add($"SHA256: {Short(a.Sha256, 16)}  ->  {Short(b.Sha256, 16)}",
            sameHash ? Tone.Normal : Tone.Danger, true);
        root.Add(sameHash ? "同一文件" : "不同文件", sameHash ? Tone.Normal : Tone.Warn, true);

        var meta = root.Group("METADATA / 元数据", Tone.Normal, false);
        Row(meta, "File size", a.FileSize, b.FileSize);
        Row(meta, "Architecture", a.Architecture, b.Architecture);
        Row(meta, "Image type", a.ImageType, b.ImageType);
        Row(meta, "Entry point", a.EntryPoint, b.EntryPoint);
        Row(meta, "Compile time", a.CompileTime, b.CompileTime);
        Row(meta, "Subsystem", a.Subsystem, b.Subsystem);
        Row(meta, "Imports", a.ImportCount, b.ImportCount);
        Row(meta, "Exports", a.ExportCount, b.ExportCount);
        Row(meta, "Risk score", a.RiskScore, b.RiskScore);
        Row(meta, "Risk level", a.RiskLevel, b.RiskLevel);
        Row(meta, "Managed .NET", a.IsDotNet, b.IsDotNet);

        var sec = root.Group("SECTIONS / 节区", Tone.Normal, false);
        var aSec = a.Sections.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var bSec = b.Sections.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (string name in aSec.Keys.Except(bSec.Keys, StringComparer.OrdinalIgnoreCase))
            sec.Add($"- {name}  removed (VS {aSec[name].VirtualSize}, RS {aSec[name].RawSize})", Tone.Danger);
        foreach (string name in bSec.Keys.Except(aSec.Keys, StringComparer.OrdinalIgnoreCase))
            sec.Add($"+ {name}  added (VS {bSec[name].VirtualSize}, RS {bSec[name].RawSize})", Tone.Warn);
        foreach (string name in aSec.Keys.Intersect(bSec.Keys, StringComparer.OrdinalIgnoreCase))
        {
            var x = aSec[name];
            var y = bSec[name];
            bool changed = x.VirtualSize != y.VirtualSize || x.RawSize != y.RawSize ||
                           !string.Equals(x.Characteristics, y.Characteristics, StringComparison.OrdinalIgnoreCase) ||
                           Math.Abs(x.Entropy - y.Entropy) > 0.01;
            if (changed)
                sec.Add($"~ {name}  VS {x.VirtualSize}->{y.VirtualSize}  RS {x.RawSize}->{y.RawSize}  " +
                        $"entropy {x.Entropy:F2}->{y.Entropy:F2}  flags {x.Characteristics}->{y.Characteristics}", Tone.Warn);
        }
        if (sec.Children.Count == 0) sec.Add("no section differences", Tone.Muted);

        var findings = root.Group("FINDINGS / 风险项", Tone.Normal, false);
        var aFind = a.Findings.GroupBy(x => x.Title, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var bFind = b.Findings.GroupBy(x => x.Title, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (string title in aFind.Keys.Except(bFind.Keys, StringComparer.OrdinalIgnoreCase))
            findings.Add($"- [{aFind[title].Severity}] {title}", Tone.Danger);
        foreach (string title in bFind.Keys.Except(aFind.Keys, StringComparer.OrdinalIgnoreCase))
            findings.Add($"+ [{bFind[title].Severity}] {title}", Tone.Warn);
        foreach (string title in aFind.Keys.Intersect(bFind.Keys, StringComparer.OrdinalIgnoreCase))
        {
            if (aFind[title].Severity != bFind[title].Severity)
                findings.Add($"~ {title}  {aFind[title].Severity}->{bFind[title].Severity}", Tone.Warn);
        }
        if (findings.Children.Count == 0) findings.Add("no finding differences", Tone.Muted);

        var rev = root.Group("REVERSE ARTIFACTS / 逆向产物", Tone.Normal, false);
        var aRev = LeafTexts(a.ReNodes);
        var bRev = LeafTexts(b.ReNodes);
        rev.Add($"REVERSE lines: {aRev.Count}  ->  {bRev.Count}", Tone.Normal, true);
        ShowLimited(rev, "-", aRev.Except(bRev, StringComparer.Ordinal).Take(40), Tone.Danger);
        ShowLimited(rev, "+", bRev.Except(aRev, StringComparer.Ordinal).Take(40), Tone.Warn);

        var counters = root.Group("COUNTERS / 计数", Tone.Normal, false);
        Row(counters, "Functions", a.ReFunctionCount, b.ReFunctionCount);
        Row(counters, "Instructions", a.ReInstructionCount, b.ReInstructionCount);
        Row(counters, "Strings", a.ReStringCount, b.ReStringCount);
        Row(counters, "Sensitive IAT xrefs", a.ReXrefCount, b.ReXrefCount);
        Row(counters, "String xrefs", a.ReStringXrefCount, b.ReStringXrefCount);
        Row(counters, "CFG blocks", a.ReCfgBlockCount, b.ReCfgBlockCount);
        Row(counters, "CFG edges", a.ReCfgEdgeCount, b.ReCfgEdgeCount);
        Row(counters, "C# source lines", a.CSharpLineCount, b.CSharpLineCount);

        if (a.Apk is not null || b.Apk is not null)
        {
            var apk = root.Group("APK", Tone.Normal, false);
            Row(apk, "Package", a.Apk?.Package ?? "-", b.Apk?.Package ?? "-");
            Row(apk, "Version", a.Apk?.VersionName ?? "-", b.Apk?.VersionName ?? "-");
            Row(apk, "Permissions", a.Apk?.PermissionCount ?? 0, b.Apk?.PermissionCount ?? 0);
            Row(apk, "Dangerous permissions", a.Apk?.DangerousPermissionCount ?? 0, b.Apk?.DangerousPermissionCount ?? 0);
            Row(apk, "DEX classes", a.Apk?.ClassCount ?? 0, b.Apk?.ClassCount ?? 0);
            Row(apk, "Native libs", a.Apk?.NativeLibCount ?? 0, b.Apk?.NativeLibCount ?? 0);
        }

        return result;
    }

    private static void Row<T>(ReportNode node, string label, T a, T b)
    {
        bool changed = !Equals(a, b);
        node.Add($"{label,-24} {Format(a)}  ->  {Format(b)}",
            changed ? Tone.Warn : Tone.Muted, changed);
    }

    private static string Format(object? value) => value switch
    {
        null => "-",
        bool b => b ? "yes" : "no",
        long l => l.ToString("N0"),
        int i => i.ToString("N0"),
        _ => value.ToString() ?? "-"
    };

    private static HashSet<string> LeafTexts(List<ReportNode> nodes)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in nodes) Collect(node);
        return set;

        void Collect(ReportNode n)
        {
            if (n.Children.Count == 0)
            {
                if (!string.IsNullOrWhiteSpace(n.Text)) set.Add(n.Text.Trim());
                return;
            }
            foreach (var child in n.Children) Collect(child);
        }
    }

    private static void ShowLimited(ReportNode node, string sign, IEnumerable<string> lines, Tone tone)
    {
        bool any = false;
        foreach (string line in lines)
        {
            node.Add($"{sign} {Short(line, 180)}", tone);
            any = true;
        }
        if (!any) node.Add($"{sign} (none)", Tone.Muted);
    }

    private static string Short(string? text, int max) =>
        text is null ? "-" : text.Length <= max ? text : text[..max] + "...";
}
