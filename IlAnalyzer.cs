using System.IO;
using System.IO.Compression;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Breccia.WPF;

/// <summary>Managed .NET pass: metadata inventory, IL listing and stack-based pseudo-C.</summary>
public sealed class IlResult
{
    public ReportNode Node { get; init; } = new();
    public int TypeCount { get; init; }
    public int MethodCount { get; init; }
    public string ModuleName { get; init; } = "";
    public string CSharpSource { get; init; } = "";
    public string CSharpError { get; init; } = "";
    public int CSharpLineCount { get; init; }
}

public static class IlAnalyzer
{
    private const int MaxTypesShown = 80;
    private const int MaxMethodsShown = 16;
    private const int MaxIlLines = 80;
    private const int MaxPseudoLines = 48;
    private const int MaxCSharpLines = 80;

    public static IlResult? TryAnalyze(byte[] bytes, string? sourcePath = null, bool fullCSharp = true)
    {
        if (bytes.Length < 64) return null;

        var bundle = TryAnalyzeBundle(bytes, sourcePath, fullCSharp);
        if (bundle is not null) return bundle;

        try
        {
            // dnlib owns the stream; no file handles are kept after Load returns.
            using var stream = new MemoryStream(bytes, writable: false);
            using var module = ModuleDefMD.Load(stream);
            var types = module.GetTypes().Where(t => t.Name != "<Module>").ToList();
            if (types.Count == 0) return null;

            var allMethods = types.SelectMany(t => t.Methods).ToList();
            int methodCount = allMethods.Count(m => m.HasBody);
            var csharp = fullCSharp
                ? CSharpAnalyzer.TryDecompile(bytes)
                : new CSharpResult { Skipped = true, Error = "full C# decompilation skipped in batch mode" };
            return new IlResult
            {
                ModuleName = module.Name,
                TypeCount = types.Count,
                MethodCount = methodCount,
                CSharpSource = csharp.Source,
                CSharpError = csharp.Error,
                CSharpLineCount = csharp.LineCount,
                Node = BuildNode(module, types, allMethods, csharp)
            };
        }
        catch (BadImageFormatException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static readonly byte[] BundleSignature =
    {
        0x8B, 0x12, 0x02, 0xB9, 0x6A, 0x61, 0x20, 0x38,
        0x72, 0x7B, 0x93, 0x02, 0x14, 0xD7, 0xA0, 0x32,
        0x13, 0xF5, 0xB9, 0xE6, 0xEF, 0xAE, 0x33, 0x18,
        0xEE, 0x3B, 0x2D, 0xCE, 0x24, 0xB3, 0x6A, 0xAE
    };

    private sealed record BundleEntry(long Offset, long Size, long CompressedSize, byte Type, string Path);

    private static IlResult? TryAnalyzeBundle(byte[] bytes, string? sourcePath, bool fullCSharp)
    {
        int sig = IndexOf(bytes, BundleSignature);
        if (sig < 8) return null;

        long headerOffset = BitConverter.ToInt64(bytes, sig - 8);
        if (headerOffset <= 0 || headerOffset >= bytes.Length) return null;

        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            stream.Position = headerOffset;
            using var reader = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);

            uint major = reader.ReadUInt32();
            uint minor = reader.ReadUInt32();
            int count = reader.ReadInt32();
            string bundleId = reader.ReadString();
            if (major < 1 || major > 8 || count < 1 || count > 20_000) return null;

            if (major >= 2)
            {
                reader.ReadInt64(); // deps offset
                reader.ReadInt64(); // deps size
                reader.ReadInt64(); // runtimeconfig offset
                reader.ReadInt64(); // runtimeconfig size
                reader.ReadUInt64(); // flags
            }

            var entries = new List<BundleEntry>(count);
            for (int i = 0; i < count; i++)
            {
                long offset = reader.ReadInt64();
                long size = reader.ReadInt64();
                long compressed = major >= 6 ? reader.ReadInt64() : 0;
                byte type = reader.ReadByte();
                string path = reader.ReadString();
                entries.Add(new BundleEntry(offset, size, compressed, type, path));
            }

            string configStem = entries
                .Select(e => ConfigStem(e.Path))
                .FirstOrDefault(s => s.Length > 0) ?? "";
            string sourceStem = Path.GetFileNameWithoutExtension(sourcePath ?? "");

            var main = entries.FirstOrDefault(e => e.Type == 1 && configStem.Length > 0 &&
                            e.Path.EndsWith(configStem + ".dll", StringComparison.OrdinalIgnoreCase))
                ?? entries.FirstOrDefault(e => e.Type == 1 && sourceStem.Length > 0 &&
                            e.Path.EndsWith(sourceStem + ".dll", StringComparison.OrdinalIgnoreCase))
                ?? entries.FirstOrDefault(e => e.Type == 1 && IsUserAssembly(e.Path))
                ?? entries.FirstOrDefault(e => e.Type == 1);
            if (main is null) return null;

            byte[]? assembly = ReadBundleEntry(bytes, main);
            if (assembly is null) return null;

            var inner = TryAnalyze(assembly, main.Path, fullCSharp);
            if (inner is null) return null;

            var root = new ReportNode
            {
                Text = ".NET SINGLE-FILE / 单文件包解包",
                Tone = Tone.Accent,
                Bold = true
            };
            root.Add($"Host      : {Path.GetFileName(sourcePath ?? "<memory>")}  bundle {major}.{minor}  id {bundleId}", Tone.Muted);
            root.Add($"Entries   : {count}  extracted {main.Path}  offset 0x{main.Offset:X}  size {main.Size}" +
                     (main.CompressedSize > 0 ? $"  compressed {main.CompressedSize}" : ""), Tone.Normal, true);
            root.Add("单文件中的托管程序集已解包，以下 IL 来自嵌入的程序集。", Tone.Warn);
            root.Children.Add(inner.Node);

            return new IlResult
            {
                ModuleName = inner.ModuleName,
                TypeCount = inner.TypeCount,
                MethodCount = inner.MethodCount,
                CSharpSource = inner.CSharpSource,
                CSharpError = inner.CSharpError,
                CSharpLineCount = inner.CSharpLineCount,
                Node = root
            };
        }
        catch (EndOfStreamException)
        {
            return null;
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static string ConfigStem(string path)
    {
        string name = Path.GetFileName(path);
        if (name.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase))
            return name.Substring(0, name.Length - ".deps.json".Length);
        if (name.EndsWith(".runtimeconfig.json", StringComparison.OrdinalIgnoreCase))
            return name.Substring(0, name.Length - ".runtimeconfig.json".Length);
        return "";
    }

    private static bool IsUserAssembly(string path)
    {
        string name = Path.GetFileName(path);
        return name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
               !name.StartsWith("System.", StringComparison.OrdinalIgnoreCase) &&
               !name.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) &&
               !name.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase) &&
               !name.Contains("runtimepack", StringComparison.OrdinalIgnoreCase);
    }

    private static byte[]? ReadBundleEntry(byte[] bytes, BundleEntry entry)
    {
        long length = entry.CompressedSize > 0 ? entry.CompressedSize : entry.Size;
        if (entry.Offset < 0 || length <= 0 || entry.Offset + length > bytes.Length || length > int.MaxValue)
            return null;

        if (entry.CompressedSize <= 0)
        {
            var raw = new byte[(int)length];
            Buffer.BlockCopy(bytes, (int)entry.Offset, raw, 0, raw.Length);
            return raw;
        }

        if (entry.Size <= 0 || entry.Size > int.MaxValue) return null;

        using var compressed = new MemoryStream(bytes, (int)entry.Offset, (int)length, writable: false);
        using var deflate = new DeflateStream(compressed, CompressionMode.Decompress);
        var output = new byte[(int)entry.Size];
        deflate.ReadExactly(output);
        return output;
    }

    private static int IndexOf(byte[] data, byte[] pattern)
    {
        for (int i = 0; i <= data.Length - pattern.Length; i++)
        {
            if (data[i] != pattern[0]) continue;
            bool match = true;
            for (int j = 1; j < pattern.Length; j++)
            {
                if (data[i + j] != pattern[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    private static ReportNode BuildNode(ModuleDefMD module, List<TypeDef> types, List<MethodDef> methods, CSharpResult csharp)
    {
        var root = new ReportNode
        {
            Text = ".NET IL / 托管反编译",
            Tone = Tone.Accent,
            Bold = true
        };

        var asm = module.Assembly;
        root.Add($"Assembly  : {asm?.FullName ?? "<module only>"}", Tone.Normal, true);
        root.Add($"Module    : {module.Name}   MVID {module.Mvid}", Tone.Muted);
        root.Add($"Metadata  : {module.RuntimeVersion}   types {types.Count}   methods with body {methods.Count(m => m.HasBody)}", Tone.Muted);
        root.Add("C# 源码由 ILSpy 引擎生成，可用 EXPORT CS 导出完整 .cs；下方 PSEUDO-C 为栈推导降级视图。", Tone.Muted);

        var csharpNode = root.Group(
            $".NET C# / 源码级反编译 [{csharp.LineCount} lines / {csharp.CharCount} chars]",
            csharp.Ok ? Tone.Accent : Tone.Warn, false);
        if (csharp.Ok)
        {
            csharpNode.Add("ILSpy engine · ICSharpCode.Decompiler · 完整源码请用工具栏 EXPORT CS 导出。", Tone.Muted);
            string[] lines = csharp.Source.Split('\n');
            foreach (string line in lines.Take(MaxCSharpLines))
                csharpNode.Add(line.TrimEnd('\r'), Tone.Normal);
            if (lines.Length > MaxCSharpLines)
                csharpNode.Add($"... 另有 {lines.Length - MaxCSharpLines} 行，导出 .cs 查看完整源码", Tone.Muted);
        }
        else if (csharp.Skipped)
        {
            csharpNode.Add("批量扫描模式：已跳过完整 C# 反编译以控制耗时。", Tone.Warn, true);
            csharpNode.Add("单文件打开并使用 EXPORT CS 可导出完整源码。", Tone.Muted);
        }
        else
        {
            csharpNode.Add($"反编译失败：{csharp.Error}", Tone.Danger, true);
            csharpNode.Add("下方仍提供 IL 与栈推导 PSEUDO-C 作为降级视图。", Tone.Warn);
        }

        var typeNode = root.Group($"TYPE INVENTORY / 类型清单 [{types.Count}]", Tone.Normal, false);
        foreach (var t in types.Take(MaxTypesShown))
        {
            string flags = TypeFlags(t);
            string baseName = t.BaseType?.FullName ?? "-";
            typeNode.Add($"{t.FullName,-60} base {baseName,-38} fields {t.Fields.Count,-3} methods {t.Methods.Count,-3}{flags}",
                flags.Length > 0 ? Tone.Warn : Tone.Normal);
        }
        if (types.Count > MaxTypesShown)
            typeNode.Add($"... 另有 {types.Count - MaxTypesShown} 个类型未展开", Tone.Muted);

        var selected = SelectMethods(methods);
        var methodNode = root.Group($"METHOD IL / 方法反编译 [{selected.Count} shown]", Tone.Normal, false);
        foreach (var m in selected)
        {
            var group = methodNode.Group($"{m.DeclaringType?.Name}.{m.Name}  [{m.MethodSig.RetType.FullName}]  IL {m.Body.Instructions.Count}",
                Tone.Accent, false);

            if (m.Body.Variables.Count > 0)
            {
                group.Add("locals:", Tone.Muted);
                foreach (var v in m.Body.Variables)
                    group.Add($"   V_{v.Index} : {v.Type.FullName}", Tone.Muted);
            }
            if (m.Body.ExceptionHandlers.Count > 0)
            {
                group.Add($"exception handlers: {m.Body.ExceptionHandlers.Count}", Tone.Warn);
                foreach (var h in m.Body.ExceptionHandlers)
                    group.Add($"   {h.HandlerType} try IL_{h.TryStart.Offset:X4}-IL_{h.TryEnd.Offset:X4} " +
                              $"handler IL_{h.HandlerStart.Offset:X4}-IL_{h.HandlerEnd.Offset:X4}", Tone.Warn);
            }

            group.Add("IL:", Tone.Muted);
            foreach (var line in IlLines(m).Take(MaxIlLines))
                group.Add("   " + line, Tone.Normal);

            group.Add("PSEUDO-C:", Tone.Muted);
            foreach (var line in Pseudo(m).Take(MaxPseudoLines))
                group.Add("   " + line, Tone.Normal);
        }

        return root;
    }

    private static List<MethodDef> SelectMethods(List<MethodDef> methods)
    {
        return methods
            .Where(m => m.HasBody && !IsCompilerGenerated(m.DeclaringType) && !m.Name.String.StartsWith('<'))
            .OrderByDescending(Score)
            .ThenBy(m => m.Name.String, StringComparer.Ordinal)
            .Take(MaxMethodsShown)
            .ToList();

        static int Score(MethodDef m)
        {
            int score = m.Body.Instructions.Count;
            string name = m.Name.String;
            if (name == "Main") score += 1000;
            if (name.Contains("Analyze", StringComparison.OrdinalIgnoreCase)) score += 300;
            if (m.IsConstructor) score += 150;
            if (name.Contains("Decompile", StringComparison.OrdinalIgnoreCase)) score += 200;
            if (name.Contains("LoadFile", StringComparison.OrdinalIgnoreCase)) score += 120;
            return score;
        }
    }

    private static bool IsCompilerGenerated(TypeDef? t)
    {
        if (t is null) return true;
        return t.Name.String.Contains('<') ||
               t.CustomAttributes.Any(a => a.TypeFullName.Contains("CompilerGenerated", StringComparison.Ordinal));
    }

    private static string TypeFlags(TypeDef t)
    {
        var sb = new StringBuilder();
        if (t.IsInterface) sb.Append(" INTERFACE");
        if (t.IsEnum) sb.Append(" ENUM");
        if (t.IsAbstract) sb.Append(" ABSTRACT");
        if (t.IsSealed) sb.Append(" SEALED");
        if (t.IsNested) sb.Append(" NESTED");
        if (t.CustomAttributes.Any(a => a.TypeFullName.Contains("CompilerGenerated", StringComparison.Ordinal)))
            sb.Append(" COMPILER-GENERATED");
        return sb.ToString();
    }

    private static IEnumerable<string> IlLines(MethodDef m)
    {
        foreach (var ins in m.Body.Instructions)
        {
            string operand = OperandText(ins);
            string text = operand.Length == 0 ? ins.OpCode.Name : ins.OpCode.Name + " " + operand;
            yield return $"IL_{ins.Offset:X4}: {text,-52} // {ins.OpCode.Code}";
        }
    }

    private static string OperandText(Instruction ins)
    {
        switch (ins.Operand)
        {
            case null:
                return "";
            case Instruction target:
                return $"IL_{target.Offset:X4}";
            case IList<Instruction> targets:
                return string.Join(", ", targets.Select(t => $"IL_{t.Offset:X4}"));
            case string s:
                return Quote(s);
            case IMethod method:
                return method.FullName;
            case IField field:
                return field.FullName;
            case IType type:
                return type.FullName;
            case Local local:
                return $"V_{local.Index}";
            case Parameter parameter:
                return $"A_{parameter.Index}";
            case float f:
                return f.ToString("R") + "f";
            case double d:
                return d.ToString("R");
            case long l:
                return l.ToString();
            case ulong ul:
                return ul.ToString();
            case IConvertible value:
                return value.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
            default:
                return ins.Operand.ToString() ?? "";
        }
    }

    private static List<string> Pseudo(MethodDef m)
    {
        var lines = new List<string>();
        var stack = new Stack<string>();
        int temps = 0;

        string Arg(int index) => m.IsStatic ? $"arg{index}" : index == 0 ? "this" : $"arg{index - 1}";
        string Local(int index) => index >= 0 && index < m.Body.Variables.Count
            ? $"v{index}"
            : $"v{index}?";
        string Pop() => stack.Count > 0 ? stack.Pop() : "<stack-empty>";
        string[] PopMany(int count)
        {
            var values = new string[count];
            for (int i = count - 1; i >= 0; i--) values[i] = Pop();
            return values;
        }
        void Push(string value) => stack.Push(value);
        void Line(string text)
        {
            if (lines.Count < MaxPseudoLines * 2) lines.Add(text);
        }
        string Temp(string value)
        {
            string name = "t" + temps++;
            Line($"{name} = {value};");
            return name;
        }
        void Binary(string op)
        {
            var values = PopMany(2);
            Push($"({values[0]} {op} {values[1]})");
        }
        void Branch(Instruction ins, string? condition)
        {
            string target = ins.Operand is Instruction t ? $"IL_{t.Offset:X4}" : "?";
            Line(condition is null
                ? $"goto {target};"
                : $"if ({condition}) goto {target}; // IL_{ins.Offset:X4}");
        }

        foreach (var ins in m.Body.Instructions)
        {
            switch (ins.OpCode.Code)
            {
                case Code.Nop:
                    break;
                case Code.Ldnull:
                    Push("null");
                    break;
                case Code.Ldstr:
                    Push(ins.Operand is string s ? Quote(s) : "\"?\"");
                    break;

                case Code.Ldc_I4_M1: Push("-1"); break;
                case Code.Ldc_I4_0: Push("0"); break;
                case Code.Ldc_I4_1: Push("1"); break;
                case Code.Ldc_I4_2: Push("2"); break;
                case Code.Ldc_I4_3: Push("3"); break;
                case Code.Ldc_I4_4: Push("4"); break;
                case Code.Ldc_I4_5: Push("5"); break;
                case Code.Ldc_I4_6: Push("6"); break;
                case Code.Ldc_I4_7: Push("7"); break;
                case Code.Ldc_I4_8: Push("8"); break;
                case Code.Ldc_I4_S:
                case Code.Ldc_I4:
                case Code.Ldc_I8:
                case Code.Ldc_R4:
                case Code.Ldc_R8:
                    Push(OperandText(ins));
                    break;

                case Code.Ldarg_0: Push(Arg(0)); break;
                case Code.Ldarg_1: Push(Arg(1)); break;
                case Code.Ldarg_2: Push(Arg(2)); break;
                case Code.Ldarg_3: Push(Arg(3)); break;
                case Code.Ldarg:
                case Code.Ldarg_S:
                case Code.Ldarga:
                case Code.Ldarga_S:
                    Push(ins.Operand is Parameter p ? Arg(p.Index) : "arg?");
                    break;

                case Code.Ldloc_0: Push(Local(0)); break;
                case Code.Ldloc_1: Push(Local(1)); break;
                case Code.Ldloc_2: Push(Local(2)); break;
                case Code.Ldloc_3: Push(Local(3)); break;
                case Code.Ldloc:
                case Code.Ldloc_S:
                case Code.Ldloca:
                case Code.Ldloca_S:
                    Push(ins.Operand is Local l ? Local(l.Index) : "v?");
                    break;
                case Code.Stloc_0: Line($"{Local(0)} = {Pop()};"); break;
                case Code.Stloc_1: Line($"{Local(1)} = {Pop()};"); break;
                case Code.Stloc_2: Line($"{Local(2)} = {Pop()};"); break;
                case Code.Stloc_3: Line($"{Local(3)} = {Pop()};"); break;
                case Code.Stloc:
                case Code.Stloc_S:
                    Line($"{Local(ins.Operand is Local sl ? sl.Index : -1)} = {Pop()};");
                    break;

                case Code.Ldfld:
                case Code.Ldflda:
                    if (ins.Operand is IField f1) Push($"{Pop()}.{f1.Name}"); else Push(Pop() + ".?");
                    break;
                case Code.Ldsfld:
                    if (ins.Operand is IField f2)
                        Push($"{f2.DeclaringType?.Name ?? "?"}.{f2.Name}");
                    else
                        Push("static?");
                    break;
                case Code.Stfld:
                    if (ins.Operand is IField f3)
                    {
                        string value = Pop(), obj = Pop();
                        Line($"{obj}.{f3.Name} = {value};");
                    }
                    else
                        Line($"{Pop()} = {Pop()};");
                    break;
                case Code.Stsfld:
                    if (ins.Operand is IField f4)
                        Line($"{f4.DeclaringType?.Name ?? "?"}.{f4.Name} = {Pop()};");
                    else
                        Line($"static? = {Pop()};");
                    break;

                case Code.Newobj:
                    if (ins.Operand is IMethod ctor)
                    {
                        var args = PopMany(ctor.MethodSig.Params.Count);
                        Push($"new {ctor.DeclaringType?.Name ?? "?"}({string.Join(", ", args)})");
                    }
                    else
                        Push("new ?()");
                    break;
                case Code.Call:
                case Code.Callvirt:
                case Code.Jmp:
                    if (ins.Operand is IMethod call)
                    {
                        int count = call.MethodSig.Params.Count + (call.MethodSig.HasThis ? 1 : 0);
                        var args = PopMany(count);
                        string expr = $"{call.DeclaringType?.Name ?? "?"}.{call.Name}({string.Join(", ", args)})";
                        if (call.MethodSig.RetType.FullName == "System.Void") Line(expr + ";");
                        else Push(ins.OpCode.Code == Code.Callvirt ? Temp(expr) : expr);
                    }
                    else
                        Push("call?");
                    break;

                case Code.Add: Binary("+"); break;
                case Code.Sub: Binary("-"); break;
                case Code.Mul: Binary("*"); break;
                case Code.Div: Binary("/"); break;
                case Code.Div_Un: Binary("/"); break;
                case Code.Rem: Binary("%"); break;
                case Code.Rem_Un: Binary("%"); break;
                case Code.And: Binary("&"); break;
                case Code.Or: Binary("|"); break;
                case Code.Xor: Binary("^"); break;
                case Code.Shl: Binary("<<"); break;
                case Code.Shr:
                case Code.Shr_Un: Binary(">>"); break;
                case Code.Ceq: Binary("=="); break;
                case Code.Cgt:
                case Code.Cgt_Un: Binary(">"); break;
                case Code.Clt:
                case Code.Clt_Un: Binary("<"); break;

                case Code.Br:
                case Code.Br_S:
                    Branch(ins, null);
                    break;
                case Code.Brtrue:
                case Code.Brtrue_S:
                    Branch(ins, Pop());
                    break;
                case Code.Brfalse:
                case Code.Brfalse_S:
                    Branch(ins, $"!({Pop()})");
                    break;
                case Code.Beq:
                case Code.Beq_S:
                case Code.Bne_Un:
                case Code.Bne_Un_S:
                case Code.Bge:
                case Code.Bge_S:
                case Code.Bge_Un:
                case Code.Bge_Un_S:
                case Code.Bgt:
                case Code.Bgt_S:
                case Code.Bgt_Un:
                case Code.Bgt_Un_S:
                case Code.Ble:
                case Code.Ble_S:
                case Code.Ble_Un:
                case Code.Ble_Un_S:
                case Code.Blt:
                case Code.Blt_S:
                case Code.Blt_Un:
                case Code.Blt_Un_S:
                    var pair = PopMany(2);
                    Branch(ins, $"{pair[0]} {CompareOperator(ins.OpCode.Code)} {pair[1]}");
                    break;

                case Code.Dup:
                    if (stack.Count > 0) Push(stack.Peek());
                    else Push("<stack-empty>");
                    break;
                case Code.Pop:
                    Pop();
                    break;
                case Code.Newarr:
                    if (ins.Operand is IType arrayType)
                        Push($"new {arrayType.FullName}[{Pop()}]");
                    else
                        Push($"new ?[{Pop()}]");
                    break;
                case Code.Ldlen: Push($"{Pop()}.Length"); break;
                case Code.Castclass:
                case Code.Isinst:
                    Push($"({OperandText(ins)}){Pop()}");
                    break;
                case Code.Box:
                case Code.Unbox_Any:
                    Push($"({OperandText(ins)}){Pop()}");
                    break;
                case Code.Throw:
                    Line($"throw {Pop()};");
                    break;
                case Code.Ret:
                    Line(stack.Count > 0 ? $"return {Pop()};" : "return;");
                    break;
                default:
                    Line($"// IL_{ins.Offset:X4} {ins.OpCode.Name} {OperandText(ins)}");
                    Push($"<{ins.OpCode.Name}>");
                    break;
            }
        }

        return lines;
    }

    private static string CompareOperator(Code code) => code switch
    {
        Code.Beq or Code.Beq_S => "==",
        Code.Bne_Un or Code.Bne_Un_S => "!=",
        Code.Bge or Code.Bge_S or Code.Bge_Un or Code.Bge_Un_S => ">=",
        Code.Bgt or Code.Bgt_S or Code.Bgt_Un or Code.Bgt_Un_S => ">",
        Code.Ble or Code.Ble_S or Code.Ble_Un or Code.Ble_Un_S => "<=",
        Code.Blt or Code.Blt_S or Code.Blt_Un or Code.Blt_Un_S => "<",
        _ => "?"
    };

    private static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7F) sb.Append($"\\u{(int)c:X4}");
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }
}
