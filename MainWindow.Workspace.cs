using System.IO;
using System.Text;
using System.Windows;
using Microsoft.Win32;

namespace Breccia.WPF;

public sealed partial class MainWindow
{
    private WorkspaceResult? _workspace;
    private List<ReportNode> _workspaceNodes = new();

    private void TabWork_Click(object sender, RoutedEventArgs e) => SetTab(4);

    private void Diff_Click(object sender, RoutedEventArgs e)
    {
        if (_report is null)
        {
            StatusRight.Text = "load a sample before DIFF";
            return;
        }

        var dlg = new OpenFileDialog
        {
            Title = "Select sample to compare against",
            Filter = "PE / APK files (*.exe;*.dll;*.sys;*.drv;*.apk;*.aab)|*.exe;*.dll;*.sys;*.drv;*.apk;*.aab|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            var other = AnalyzeWorkspaceFile(dlg.FileName);
            _workspace = DiffAnalyzer.Compare(_report, other);
            ShowWorkspace();
            StatusRight.Text = $"diff ready: {_report.FileName} vs {other.FileName}";
        }
        catch (Exception ex)
        {
            StatusRight.Text = "DIFF failed: " + ex.Message;
        }
    }

    private void Batch_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select directory to batch scan",
            UseDescriptionForTitle = true
        };
        if (dlg.ShowDialog() != System.Windows.Forms.DialogResult.OK) return;
        if (string.IsNullOrWhiteSpace(dlg.SelectedPath)) return;

        try
        {
            _workspace = BatchAnalyzer.Scan(dlg.SelectedPath, recursive: true);
            ShowWorkspace();
            StatusRight.Text = "batch scan ready -> WORK tab";
        }
        catch (Exception ex)
        {
            StatusRight.Text = "BATCH failed: " + ex.Message;
        }
    }

    private void ExportWork_Click(object sender, RoutedEventArgs e)
    {
        if (_workspace is null)
        {
            StatusRight.Text = "no workspace data (run DIFF or BATCH first)";
            return;
        }
        var dlg = new SaveFileDialog
        {
            Title = "Export workspace report",
            Filter = "Text report (*.txt)|*.txt|All files (*.*)|*.*",
            FileName = $"Breccia_{_workspace.Title.Replace(' ', '_')}_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dlg.FileName, _workspace.Text, new UTF8Encoding(false));
            StatusRight.Text = "workspace exported -> " + Path.GetFileName(dlg.FileName);
        }
        catch (Exception ex)
        {
            StatusRight.Text = "workspace export failed: " + ex.Message;
        }
    }

    private void ShowWorkspace()
    {
        _workspaceNodes = _workspace?.Nodes.ToList() ?? new List<ReportNode>();
        if (_activeTab == 4) RenderReport(SearchBox.Text);
        else SetTab(4);
    }

    private static AnalysisReport AnalyzeWorkspaceFile(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        return ApkAnalyzer.LooksLikeApk(bytes, path)
            ? ApkAnalyzer.Analyze(bytes, path)
            : PeAnalyzer.Analyze(bytes, path, fullCSharp: false);
    }
}
