using System.Text;

namespace Breccia.WPF;

/// <summary>Result of a workspace operation (diff or batch scan), rendered in the WORK tab.</summary>
public sealed class WorkspaceResult
{
    public List<ReportNode> Nodes { get; } = new();
    public string Title { get; init; } = "WORKSPACE";

    public string Text
    {
        get
        {
            var sb = new StringBuilder();
            sb.AppendLine("BRECCIA // " + Title);
            sb.AppendLine($"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine();
            foreach (var node in Nodes) Append(sb, node, 0);
            return sb.ToString();
        }
    }

    private static void Append(StringBuilder sb, ReportNode node, int depth)
    {
        sb.Append(' ', depth * 2).AppendLine(node.Text);
        foreach (var child in node.Children) Append(sb, child, depth + 1);
    }
}
