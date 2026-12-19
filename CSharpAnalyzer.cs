using System.IO;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;

namespace Breccia.WPF;

/// <summary>ILSpy-engine source-level C# decompilation for managed assemblies.</summary>
public sealed class CSharpResult
{
    public string Source { get; init; } = "";
    public string Error { get; init; } = "";
    public int LineCount { get; init; }
    public int CharCount { get; init; }
    public bool Skipped { get; init; }
    public bool Ok => Error.Length == 0 && Source.Length > 0;
}

public static class CSharpAnalyzer
{
    public static CSharpResult TryDecompile(byte[] assemblyBytes)
    {
        string temp = Path.Combine(Path.GetTempPath(), "breccia-il-" + Guid.NewGuid().ToString("N") + ".dll");
        try
        {
            File.WriteAllBytes(temp, assemblyBytes);
            var settings = new DecompilerSettings
            {
                ThrowOnAssemblyResolveErrors = false,
                UseDebugSymbols = false
            };
            var decompiler = new CSharpDecompiler(temp, settings);
            string source = decompiler.DecompileWholeModuleAsString();
            if (string.IsNullOrWhiteSpace(source))
                return new CSharpResult { Error = "decompiler returned empty source" };

            return new CSharpResult
            {
                Source = source,
                LineCount = source.Count(c => c == '\n') + 1,
                CharCount = source.Length
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new CSharpResult { Error = ex.GetType().Name + ": " + ex.Message };
        }
        finally
        {
            try { File.Delete(temp); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
