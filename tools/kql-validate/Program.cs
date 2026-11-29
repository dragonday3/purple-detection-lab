// Usage: dotnet run --project tools/kql-validate -- queries/kql
// Parses every *.kql under the folder with Kusto.Language and writes _validated.json
// ({rule: "ok" | syntax errors}). Syntax only: tables and columns are not checked (no schema).
using System.Text.Json;
using Kusto.Language;

var dir = args.Length > 0 ? args[0] : "queries/kql";
var results = new SortedDictionary<string, string>(StringComparer.Ordinal);
foreach (var file in Directory.EnumerateFiles(dir, "*.kql", SearchOption.AllDirectories))
{
    var rel = Path.GetRelativePath(dir, file).Replace('\\', '/');
    rel = rel[..^".kql".Length];
    var code = KustoCode.Parse(File.ReadAllText(file));
    var errors = code.GetSyntaxDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
    results[rel] = errors.Count == 0 ? "ok" : string.Join("; ", errors.Select(e => e.Message));
}
File.WriteAllText(Path.Combine(dir, "_validated.json"),
    JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }) + "\n");
var bad = results.Count(kv => kv.Value != "ok");
Console.WriteLine($"KQL syntax: {results.Count - bad}/{results.Count} parse without errors");
foreach (var kv in results.Where(kv => kv.Value != "ok")) Console.WriteLine($"  {kv.Key}: {kv.Value}");
return bad == 0 ? 0 : 1;
