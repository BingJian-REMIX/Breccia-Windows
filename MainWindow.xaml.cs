using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;

namespace Breccia.WPF;

public partial class MainWindow : Window
{
    private static readonly SolidColorBrush[] ToneBrushes =
    {
        B("#E9EDF5"), // Normal
        B("#4F8CFF"), // Accent
        B("#EF4444"), // Danger
        B("#F59E0B"), // Warn
        B("#3DDC97"), // Safe
        B("#7C879E")  // Muted
    };

    private static readonly SolidColorBrush Accent = B("#4F8CFF");
    private static readonly SolidColorBrush Muted = B("#7C879E");
    private static readonly SolidColorBrush IdleBorder = B("#243049");
    private static readonly SolidColorBrush IdleBg = B("#0C1220");
    private static readonly SolidColorBrush ActiveBg = B("#111A2E");

    private AnalysisReport? _report;
    private bool _hover;
    private bool _dragOver;
    private bool _busy;
    private int _activeTab;

    public MainWindow()
    {
        InitializeComponent();
        UpdateTabVisuals();
        RenderReport();
    }

    private static SolidColorBrush B(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
        brush.Freeze();
        return brush;
    }

    private static SolidColorBrush ToneBrush(Tone tone) => ToneBrushes[(int)tone];

    public void LoadFile(string path) => Analyze(path);

    // ---- rendering ----

    private static TreeViewItem Render(ReportNode n, bool expandAll)
    {
        var header = new TextBlock
        {
            Text = n.Text,
            Foreground = ToneBrush(n.Tone),
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12.5,
            FontWeight = n.Bold ? FontWeights.SemiBold : FontWeights.Normal,
            ToolTip = n.Text.Length > 60 ? n.Text : null
        };
        var item = new TreeViewItem
        {
            Header = header,
            Foreground = ToneBrush(n.Tone),
            IsExpanded = expandAll,
            Tag = n
        };
        foreach (var child in n.Children) item.Items.Add(Render(child, expandAll));
        return item;
    }

    private void RenderReport(string? filter = null)
    {
        if (_activeTab == 2) return;
        ReportTree.Items.Clear();
        if (_activeTab == 4)
        {
            var workspaceSource = _workspaceNodes;
            if (workspaceSource.Count == 0)
            {
                ReportTree.Items.Add(Render(new ReportNode { Text = "// NO WORKSPACE DATA (run DIFF or BATCH)", Tone = Tone.Muted }, false));
                FilterCount.Text = "";
                return;
            }
            RenderNodes(workspaceSource, filter, false);
            return;
        }
        if (_report is null)
        {
            ReportTree.Items.Add(Render(new ReportNode { Text = "// AWAITING FILE ...", Tone = Tone.Muted }, false));
            FilterCount.Text = "";
            return;
        }

        var source = _activeTab == 1 ? _report.ReNodes : _report.Nodes;
        if (source.Count == 0)
        {
            string msg = _activeTab switch
            {
                1 => "// NO REVERSE DATA (unsupported architecture or stripped image)",
                3 => "// NO APK DATA",
                _ => "// NO STRUCTURE DATA"
            };
            ReportTree.Items.Add(Render(new ReportNode { Text = msg, Tone = Tone.Muted }, false));
            FilterCount.Text = "";
            return;
        }

        RenderNodes(source, filter, _activeTab == 1);
    }

    private void RenderNodes(List<ReportNode> source, string? filter, bool expandReverse)
    {
        bool searching = !string.IsNullOrWhiteSpace(filter);
        var nodes = searching ? Filter(source, filter!.Trim()) : source;
        int index = 0;
        foreach (var n in nodes)
        {
            var item = Render(n, searching);
            item.IsExpanded = searching || index < 2;
            if (expandReverse && !searching)
            {
                item.IsExpanded = true;
                var firstGroup = item.Items.OfType<TreeViewItem>().FirstOrDefault(x => x.HasItems);
                if (firstGroup is not null) firstGroup.IsExpanded = true;
            }
            ReportTree.Items.Add(item);
            index++;
        }
        FilterCount.Text = searching ? $"{nodes.Sum(Count)} matches" : "";
    }

    private static List<ReportNode> Filter(List<ReportNode> nodes, string query)
    {
        var result = new List<ReportNode>();
        foreach (var n in nodes)
        {
            bool selfMatch = n.Text.Contains(query, StringComparison.OrdinalIgnoreCase);
            var children = selfMatch ? n.Children : Filter(n.Children, query);
            if (selfMatch || children.Count > 0)
                result.Add(new ReportNode
                {
                    Text = n.Text, Tone = n.Tone, Bold = n.Bold, Children = children
                });
        }
        return result;
    }

    private static int Count(ReportNode n) => 1 + n.Children.Sum(Count);

    // ---- analysis ----

    private async void Analyze(string path)
    {
        if (_busy) return;
        _busy = true;
        var sw = Stopwatch.StartNew();
        try
        {
            StatusLeft.Text = path;
            StatusRight.Text = "analyzing ...";
            byte[] image = await File.ReadAllBytesAsync(path);
            bool apk = ApkAnalyzer.LooksLikeApk(image, path);
            var report = await Task.Run(() => apk ? ApkAnalyzer.Analyze(image, path) : PeAnalyzer.Analyze(image, path));
            sw.Stop();
            _report = report;
            RenderReport(SearchBox.Text);
            if (apk && _activeTab != 3) SetTab(3);
            else if (!apk && _activeTab == 3) SetTab(0);
            DropTitle.Text = report.FileName;
            DropHint.Text = $"{report.FileSize:N0} bytes  |  {report.Architecture}  |  RISK {report.RiskLevel} ({report.RiskScore}/100)  |  {(report.IsApk ? "APK static reverse" : "drop another file to reload")}";
            ReportMeta.Text = report.IsApk
                ? $"{report.Apk!.Package}  |  {report.Apk.DexCount} dex / {report.Apk.ClassCount:N0} classes / {report.Apk.PermissionCount} permissions ({report.Apk.DangerousPermissionCount} dangerous)  |  {report.Apk.SensitiveApiCount} sensitive API"
                : $"{report.Nodes.Count} groups  |  {report.Findings.Count} findings  |  " +
                  $"{report.ImportCount} imports / {report.ExportCount} exports  |  " +
                  $"RE {report.ReFunctionCount} fn / {report.ReInstructionCount} insn / {report.ReStringCount} str / {report.ReXrefCount} xref";
            StatusLeft.Text = report.FilePath;
            StatusRight.Text = report.IsApk
                ? $"{report.FileSize:N0} B  |  risk {report.RiskScore}/100 {report.RiskLevel}  |  {report.Apk!.NativeLibCount} .so  |  {sw.ElapsedMilliseconds} ms"
                : $"{report.FileSize:N0} B  |  risk {report.RiskScore}/100 {report.RiskLevel}  |  " +
                  $"{report.ReInstructionCount} insn / {report.ReStringXrefCount} str-xref / " +
                  $"{report.ReCfgBlockCount} CFG blocks  |  {sw.ElapsedMilliseconds} ms";
        }
        catch (Exception ex)
        {
            _report = null;
            ReportTree.Items.Clear();
            ReportTree.Items.Add(Render(
                new ReportNode { Text = "PARSE FAILED: " + ex.Message, Tone = Tone.Danger, Bold = true }, false));
            DropTitle.Text = "PARSE FAILED";
            DropHint.Text = Path.GetFileName(path) + "  |  drop another file to retry";
            ReportMeta.Text = "error";
            StatusLeft.Text = path;
            StatusRight.Text = "error";
        }
        finally
        {
            _busy = false;
        }
    }

    // ---- tabs ----

    private void TabStructure_Click(object sender, RoutedEventArgs e) => SetTab(0);
    private void TabReverse_Click(object sender, RoutedEventArgs e) => SetTab(1);

    private void SetTab(int tab)
    {
        if (_activeTab == tab) return;
        _activeTab = tab;
        UpdateTabVisuals();
        ApplyTabLayout();
        if (tab == 2)
        {
            StartDynPolling();
            return;
        }
        RenderReport(SearchBox.Text);
    }

    private void UpdateTabVisuals()
    {
        TabStructure.Foreground = _activeTab == 0 ? Accent : Muted;
        TabStructure.BorderBrush = _activeTab == 0 ? Accent : Brushes.Transparent;
        TabReverse.Foreground = _activeTab == 1 ? Accent : Muted;
        TabReverse.BorderBrush = _activeTab == 1 ? Accent : Brushes.Transparent;
        TabDynamic.Foreground = _activeTab == 2 ? Accent : Muted;
        TabDynamic.BorderBrush = _activeTab == 2 ? Accent : Brushes.Transparent;
        TabApk.Foreground = _activeTab == 3 ? Accent : Muted;
        TabApk.BorderBrush = _activeTab == 3 ? Accent : Brushes.Transparent;
        TabWork.Foreground = _activeTab == 4 ? Accent : Muted;
        TabWork.BorderBrush = _activeTab == 4 ? Accent : Brushes.Transparent;
    }

    // ---- commands ----

    private void OpenFile()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Open PE image",
            Filter = "PE / APK files (*.exe;*.dll;*.sys;*.drv;*.apk;*.aab)|*.exe;*.dll;*.sys;*.drv;*.apk;*.aab|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true) Analyze(dlg.FileName);
    }

    private void Export(bool json)
    {
        if (_report is null)
        {
            StatusRight.Text = "nothing to export";
            return;
        }
        var dlg = new SaveFileDialog
        {
            Title = "Export analysis report",
            Filter = json ? "JSON report (*.json)|*.json" : "Text report (*.txt)|*.txt",
            FileName = $"Breccia_{Path.GetFileNameWithoutExtension(_report.FileName)}_{DateTime.Now:yyyyMMdd_HHmmss}" +
                       (json ? ".json" : ".txt")
        };
        if (dlg.ShowDialog(this) != true) return;
        string content = json
            ? JsonSerializer.Serialize(_report, new JsonSerializerOptions
            {
                WriteIndented = true,
                Converters = { new JsonStringEnumConverter() }
            })
            : ToPlainText(_report);
        File.WriteAllText(dlg.FileName, content, Encoding.UTF8);
        StatusRight.Text = "exported -> " + dlg.FileName;
    }

    private void ExportCfgDot()
    {
        if (_report is null || _report.CfgBlocks.Count == 0)
        {
            StatusRight.Text = "no CFG data to export (load a PE with REVERSE data)";
            return;
        }
        var dlg = new SaveFileDialog
        {
            Title = "Export CFG (Graphviz DOT)",
            Filter = "DOT graph (*.dot)|*.dot|All files (*.*)|*.*",
            FileName = $"Breccia_{Path.GetFileNameWithoutExtension(_report.FileName)}_cfg_{DateTime.Now:yyyyMMdd_HHmmss}.dot"
        };
        if (dlg.ShowDialog(this) != true) return;

        var sb = new StringBuilder();
        sb.AppendLine("digraph BrecciaCFG {");
        sb.AppendLine("  rankdir=TB;");
        sb.AppendLine("  node [shape=box, fontname=\"Consolas\", fontsize=10];");
        int cluster = 0;
        foreach (var g in _report.CfgBlocks.GroupBy(b => b.Function))
        {
            sb.AppendLine($"  subgraph cluster_{cluster} {{");
            sb.AppendLine($"    label=\"{Esc(g.Key)}\"; color=\"#243049\";");
            foreach (var b in g)
            {
                string id = $"b_{b.StartRva:X8}";
                sb.AppendLine($"    {id} [label=\"0x{b.StartRva:X8}\\ninsn {b.InsnCount}\"];");
            }
            foreach (var b in g)
            {
                string from = $"b_{b.StartRva:X8}";
                foreach (var s in b.Successors.Distinct())
                    sb.AppendLine($"    {from} -> b_{s:X8};");
            }
            sb.AppendLine("  }");
            cluster++;
        }
        sb.AppendLine("}");
        try
        {
            File.WriteAllText(dlg.FileName, sb.ToString(), Encoding.UTF8);
            StatusRight.Text = $"CFG exported ({_report.CfgBlocks.Count} blocks) -> {Path.GetFileName(dlg.FileName)}";
        }
        catch (Exception ex)
        {
            StatusRight.Text = "DOT export failed: " + ex.Message;
        }
    }

    private void ExportCSharp()
    {
        if (_report is null || string.IsNullOrEmpty(_report.CSharpSource))
        {
            StatusRight.Text = "no C# source to export (load a managed .NET assembly)";
            return;
        }
        var dlg = new SaveFileDialog
        {
            Title = "Export decompiled C# source",
            Filter = "C# source (*.cs)|*.cs|All files (*.*)|*.*",
            FileName = $"Breccia_{Path.GetFileNameWithoutExtension(_report.FileName)}_decompiled.cs"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dlg.FileName, _report.CSharpSource, new UTF8Encoding(false));
            StatusRight.Text = $"C# exported ({_report.CSharpLineCount} lines) -> {Path.GetFileName(dlg.FileName)}";
        }
        catch (Exception ex)
        {
            StatusRight.Text = "C# export failed: " + ex.Message;
        }
    }

    private static string Esc(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static string ToPlainText(AnalysisReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("BRECCIA // PE STRUCTURE & SECURITY REPORT");
        sb.AppendLine($"Generated  : {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"File       : {r.FilePath}");
        sb.AppendLine($"Size       : {r.FileSize:N0} bytes");
        sb.AppendLine($"Type       : {r.ImageType} / {r.Architecture} / {(r.IsDotNet ? ".NET" : "native")}");
        sb.AppendLine($"CompileTime: {r.CompileTime}");
        sb.AppendLine($"EntryPoint : {r.EntryPoint}");
        sb.AppendLine($"SHA256     : {r.Sha256}");
        sb.AppendLine($"SHA1       : {r.Sha1}");
        sb.AppendLine($"MD5        : {r.Md5}");
        sb.AppendLine($"ImpHash    : {r.ImpHash ?? "n/a"}");
        sb.AppendLine($"Risk       : {r.RiskScore}/100 [{r.RiskLevel}]");
        if (r.IsApk && r.Apk is not null)
        {
            sb.AppendLine($"Package    : {r.Apk.Package}  {r.Apk.VersionName} ({r.Apk.VersionCode})");
            sb.AppendLine($"SDK        : min {r.Apk.MinSdk} / target {r.Apk.TargetSdk}");
            sb.AppendLine($"APK        : {r.Apk.DexCount} dex / {r.Apk.ClassCount} classes / {r.Apk.MethodCount} methods");
            sb.AppendLine($"Perms      : {r.Apk.PermissionCount} ({r.Apk.DangerousPermissionCount} dangerous)");
            sb.AppendLine($"Signature  : {r.Apk.SignatureScheme}");
        }
        sb.AppendLine();

        void Walk(ReportNode n, int depth)
        {
            sb.AppendLine(new string(' ', depth * 2) + n.Text);
            foreach (var c in n.Children) Walk(c, depth + 1);
        }
        foreach (var n in r.Nodes) Walk(n, 0);
        if (r.ReNodes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("=== REVERSE ENGINEERING / 深度逆向 ===");
            foreach (var n in r.ReNodes) Walk(n, 0);
        }
        return sb.ToString();
    }

    private void SetExpanded(bool value)
    {
        foreach (var o in ReportTree.Items)
            if (o is TreeViewItem item) WalkItems(item, value);
    }

    private static void WalkItems(TreeViewItem item, bool value)
    {
        item.IsExpanded = value;
        foreach (var o in item.Items)
            if (o is TreeViewItem child) WalkItems(child, value);
    }

    private void CopySelected(bool subtree)
    {
        if (ReportTree.SelectedItem is not TreeViewItem item || item.Tag is not ReportNode node) return;
        string text = subtree ? Flatten(node) : node.Text;
        try
        {
            Clipboard.SetText(text);
            StatusRight.Text = subtree ? "copied subtree to clipboard" : "copied node to clipboard";
        }
        catch (Exception ex)
        {
            StatusRight.Text = "clipboard error: " + ex.Message;
        }
    }

    private static string Flatten(ReportNode n)
    {
        var sb = new StringBuilder();
        void Walk(ReportNode x, int depth)
        {
            sb.AppendLine(new string(' ', depth * 2) + x.Text);
            foreach (var c in x.Children) Walk(c, depth + 1);
        }
        Walk(n, 0);
        return sb.ToString();
    }

    // ---- event handlers ----

    private void Open_Click(object sender, RoutedEventArgs e) => OpenFile();
    private void ExportJson_Click(object sender, RoutedEventArgs e) => Export(true);
    private void ExportTxt_Click(object sender, RoutedEventArgs e) => Export(false);
    private void ExportDot_Click(object sender, RoutedEventArgs e) => ExportCfgDot();
    private void ExportCSharp_Click(object sender, RoutedEventArgs e) => ExportCSharp();
    private void ExpandAll_Click(object sender, RoutedEventArgs e) => SetExpanded(true);
    private void CollapseAll_Click(object sender, RoutedEventArgs e) => SetExpanded(false);
    private void CopyNode_Click(object sender, RoutedEventArgs e) => CopySelected(false);
    private void CopySubtree_Click(object sender, RoutedEventArgs e) => CopySelected(true);
    private void DropZone_Click(object sender, MouseButtonEventArgs e) => OpenFile();

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        RenderReport(SearchBox.Text);
    }

    private void Window_KeyDown(object sender, KeyEventArgs e)
    {
        if (_activeTab == 2 && Keyboard.Modifiers == ModifierKeys.None)
        {
            switch (e.Key)
            {
                case Key.F5:
                    DynRun_Click(sender, e);
                    e.Handled = true;
                    return;
                case Key.F7:
                    DynStep_Click(sender, e);
                    e.Handled = true;
                    return;
                case Key.F8:
                    DynOver_Click(sender, e);
                    e.Handled = true;
                    return;
                case Key.F9:
                    DynToggleBreakpoint();
                    e.Handled = true;
                    return;
            }
        }
        if (e.KeyboardDevice.Modifiers != ModifierKeys.Control) return;
        switch (e.Key)
        {
            case Key.D1:
                SetTab(0);
                e.Handled = true;
                return;
            case Key.D2:
                SetTab(1);
                e.Handled = true;
                return;
            case Key.D3:
                SetTab(2);
                e.Handled = true;
                return;
            case Key.D4:
                SetTab(3);
                e.Handled = true;
                return;
            case Key.D5:
                SetTab(4);
                e.Handled = true;
                return;
        }
        switch (e.Key)
        {
            case Key.O:
                OpenFile();
                e.Handled = true;
                break;
            case Key.S:
                Export(true);
                e.Handled = true;
                break;
            case Key.F:
                SearchBox.Focus();
                SearchBox.SelectAll();
                e.Handled = true;
                break;
        }
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState != MouseButtonState.Pressed) return;
        if (e.ClickCount == 2)
        {
            ToggleMaximize();
            return;
        }
        if (WindowState == WindowState.Normal) DragMove();
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e) => ToggleMaximize();

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    protected override void OnContentRendered(EventArgs e)
    {
        base.OnContentRendered(e);
        ClampToWorkArea();
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        bool maximized = WindowState == WindowState.Maximized;
        if (MaximizeButton is not null)
        {
            MaximizeButton.Content = maximized ? "\u25A2" : "\u25A1";
            MaximizeButton.ToolTip = maximized ? "Restore" : "Maximize";
        }
        if (!maximized) ClampToWorkArea();
    }

    private void ClampToWorkArea()
    {
        if (WindowState != WindowState.Normal) return;

        var area = SystemParameters.WorkArea;
        if (area.IsEmpty) return;

        MinWidth = Math.Min(MinWidth, area.Width);
        MinHeight = Math.Min(MinHeight, area.Height);

        Width = Math.Min(Math.Max(MinWidth, ActualWidth > 0 ? ActualWidth : Width), area.Width);
        Height = Math.Min(Math.Max(MinHeight, ActualHeight > 0 ? ActualHeight : Height), area.Height);
        Left = Math.Max(area.Left, Math.Min(Left, area.Right - Width));
        Top = Math.Max(area.Top, Math.Min(Top, area.Bottom - Height));
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    protected override void OnClosed(EventArgs e)
    {
        DisposeDynamicSession();
        base.OnClosed(e);
    }

    private void DropZone_MouseEnter(object sender, MouseEventArgs e)
    {
        _hover = true;
        ApplyDropStyle();
    }

    private void DropZone_MouseLeave(object sender, MouseEventArgs e)
    {
        _hover = false;
        ApplyDropStyle();
    }

    private void DropZone_DragEnter(object sender, DragEventArgs e)
    {
        _dragOver = e.Data.GetDataPresent(DataFormats.FileDrop);
        ApplyDropStyle();
        e.Effects = _dragOver ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void DropZone_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy
            : DragDropEffects.None;
        e.Handled = true;
    }

    private void DropZone_DragLeave(object sender, DragEventArgs e)
    {
        _dragOver = false;
        ApplyDropStyle();
    }

    private void DropZone_Drop(object sender, DragEventArgs e)
    {
        _dragOver = false;
        ApplyDropStyle();
        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
            Analyze(paths[0]);
        e.Handled = true;
    }

    private void ApplyDropStyle()
    {
        bool active = _hover || _dragOver;
        DropZone.BorderBrush = active ? Accent : IdleBorder;
        DropZone.Background = active ? ActiveBg : IdleBg;
    }
}
