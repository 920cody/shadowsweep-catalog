using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ShadowSweepWindows.KeyGen;

/// <summary>
/// Admin commands for the license service on the website (www.shadowsweep.net/api/admin/..., the functions folder of
/// the website project): sswkeygen online issue | lookup | release | disable | enable | extend | seats.
/// The address and admin token come from --server/--token or the SSW_LICENSE_SERVER/SSW_ADMIN_TOKEN environment
/// variables. The address defaults to https://www.shadowsweep.net/api.
/// </summary>
public static class OnlineLicenses
{
    public const string ServerVariable = "SSW_LICENSE_SERVER";
    public const string TokenVariable = "SSW_ADMIN_TOKEN";
    public const string DefaultServer = "https://www.shadowsweep.net/api";

    public static int Run(string[] args, bool json, Func<string[], string, string?> option, Func<string[], string, bool> has)
    {
        var sub = args.Length > 1 ? args[1].ToLowerInvariant() : "";
        var server = option(args, "--server") ?? Environment.GetEnvironmentVariable(ServerVariable) ?? DefaultServer;
        var token = option(args, "--token") ?? Environment.GetEnvironmentVariable(TokenVariable) ?? "";
        if (sub is "" or "help")
        {
            Console.WriteLine(Help);
            return CommandLine.Ok;
        }
        if (token.Length == 0)
            throw new ArgumentException($"Set the admin token first: --token, or the {TokenVariable} environment variable.");

        JsonObject? body = null;
        string path;
        switch (sub)
        {
            case "issue":
                var email = option(args, "--email") ?? "";
                if (email.Length == 0)
                    throw new ArgumentException("online issue needs --email.");
                body = new JsonObject
                {
                    ["email"] = email, ["name"] = option(args, "--name") ?? "",
                    ["days"] = Days(args, option) ?? 365, ["seats"] = Seats(args, option) ?? 1
                };
                path = "/admin/issue";
                break;
            case "lookup":
                var q = args.Length > 2 && !args[2].StartsWith("--", StringComparison.Ordinal) ? args[2] : option(args, "--search") ?? "";
                if (q.Length == 0)
                    throw new ArgumentException("online lookup needs an email address, a key (SSW-...) or a Creem order ID (ord_...).");
                var field = q.Contains('@') ? "email" : q.Trim().StartsWith("SSW", StringComparison.OrdinalIgnoreCase) && q.Count(c => c == '-') >= 4 ? "key" : "order";
                path = "/admin/lookup?" + field + "=" + Uri.EscapeDataString(q.Trim());
                break;
            case "release":
            case "disable":
            case "enable":
            case "extend":
            case "seats":
                var key = option(args, "--key") ?? option(args, "--id") ?? "";
                if (key.Length == 0)
                    throw new ArgumentException($"online {sub} needs --key SSW-XXXXX-XXXXX-XXXXX-XXXXX (find it with: sswkeygen online lookup <email>).");
                body = new JsonObject { ["key"] = key };
                path = "/admin/" + sub switch { "disable" => "revoke", "enable" => "restore", _ => sub };
                if (sub == "disable") body["reason"] = option(args, "--reason") ?? "turned off with sswkeygen";
                if (sub == "extend") body["days"] = Days(args, option) ?? throw new ArgumentException("online extend needs --days <number of days to add>.");
                if (sub == "seats") body["seats"] = Seats(args, option) ?? throw new ArgumentException("online seats needs --seats <number of computers>.");
                break;
            default:
                throw new ArgumentException($"Unknown online command “{sub}”. Run: sswkeygen online help");
        }

        var (status, text) = Send(server, token, path, body);
        if (json)
        {
            Console.WriteLine(text);
            return status < 300 ? CommandLine.Ok : CommandLine.Failure;
        }

        JsonNode? result;
        try { result = JsonNode.Parse(text); } catch (JsonException) { result = null; }
        if (status >= 300 || result == null || result["ok"]?.GetValue<bool>() == false)
        {
            Console.Error.WriteLine(result?["error"]?.ToString() ?? result?["message"]?.ToString() ?? $"The license service answered {status}: {text}");
            return status == 401 ? CommandLine.KeyProblem : CommandLine.Failure;
        }

        switch (sub)
        {
            case "issue":
                var k = result["key"]?.ToString();
                var seats = result["seats"]?.GetValue<int>() ?? 1;
                if (has(args, "--message"))
                    Console.WriteLine(CustomerMessage(option(args, "--name") ?? "", k ?? "", seats));
                else
                {
                    Console.WriteLine(k);
                    Console.Error.WriteLine($"License ID {result["licenseId"]}, {seats} computer{(seats == 1 ? "" : "s")}.");
                }
                break;
            case "lookup":
                var list = result["licenses"]?.AsArray() ?? new JsonArray();
                foreach (var lic in list)
                {
                    if (lic == null) continue;
                    var st = lic["status"]?.ToString() ?? "";
                    var flags = st == "active" ? "" : "  " + st.ToUpperInvariant();
                    var n = lic["seats"]?.GetValue<int>() ?? 1;
                    Console.WriteLine($"{lic["license_id"],-26} {lic["email"],-28} {n,2} PC{(n == 1 ? " " : "s")}  until {lic["expires_at"]?.ToString()[..10]}{flags}");
                    Console.WriteLine($"    key {lic["license_key"]}" + (lic["merged_into"]?.ToString() is { Length: > 0 } m ? $"   (renewal, added to {m})" : ""));
                    foreach (var c in lic["computers"]?.AsArray() ?? new JsonArray())
                    {
                        if (c == null) continue;
                        var ended = c["ended_at"]?.ToString() is { Length: >= 10 } at ? $"ended {at[..10]} ({c["ended_reason"]})" : "ACTIVE";
                        Console.WriteLine($"    {c["role"],-7} {c["display_name"],-22} {c["machine_name"],-16} from {c["activated_at"]?.ToString()[..10]}  last seen {c["last_seen_at"]?.ToString()[..10]}  {ended}");
                    }
                }
                Console.WriteLine($"{list.Count} license(s).");
                break;
            default:
                Console.WriteLine(sub switch
                {
                    "extend" => $"Now valid until {result["expiresAt"]?.ToString()[..10]}.",
                    "seats" => $"Now covers {result["seats"]} computer(s).",
                    "release" => "Released. The customer can activate the key on any PC (on a plan: that PC becomes the main PC), and the yearly moves are reset.",
                    "disable" => "Turned off. It stops working at each PC's next check-in.",
                    _ => "Turned back on."
                });
                break;
        }
        return CommandLine.Ok;
    }

    /// <summary>The license service address: SSW_LICENSE_SERVER if set, otherwise the website.</summary>
    public static string Server =>
        Environment.GetEnvironmentVariable(ServerVariable) is { Length: > 0 } s ? s : DefaultServer;

    /// <summary>A license made by the license service (the License Generator's Online license mode).</summary>
    public sealed record Issued(string Key, string LicenseId, int Seats, DateTime? ExpiresAt, string Name, string Email);

    /// <summary>Asks the license service for a new online license (same as: sswkeygen online issue).</summary>
    public static Issued Issue(string server, string token, string email, string name, int days, int seats)
    {
        email = (email ?? "").Trim();
        name = (name ?? "").Trim();
        if (email.Length == 0)
            throw new ArgumentException("Enter the customer's email address. Online licenses are tied to it.");
        if (seats is < 1 or > 100)
            throw new ArgumentException("The number of computers must be from 1 to 100.");
        if (days < 1)
            throw new ArgumentException("Pick an end date after today.");
        if (string.IsNullOrWhiteSpace(token))
            throw new ArgumentException("Enter the website admin token.");

        var body = new JsonObject { ["email"] = email, ["name"] = name, ["days"] = days, ["seats"] = seats };
        var (status, text) = Send(server, token.Trim(), "/admin/issue", body);
        JsonNode? result;
        try { result = JsonNode.Parse(text); } catch (JsonException) { result = null; }
        if (status == 401 || status == 403)
            throw new InvalidOperationException("The license service didn't accept the admin token. Check it matches ADMIN_TOKEN on the website.");
        if (status >= 300 || result == null || result["ok"]?.GetValue<bool>() == false || result["key"] == null)
            throw new InvalidOperationException(result?["error"]?.ToString() ?? result?["message"]?.ToString() ?? $"The license service answered {status}.");

        DateTime? expires = DateTime.TryParse(result["expiresAt"]?.ToString(), CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var e) ? e : null;
        return new Issued(result["key"]!.ToString(), result["licenseId"]?.ToString() ?? "",
            result["seats"]?.GetValue<int>() ?? seats, expires, name, email);
    }

    /// <summary>A license found by Lookup, with every computer that has used it.</summary>
    public sealed record Found(string LicenseId, string Key, string Email, string Name, int Seats, DateTime? ExpiresAt,
        string Status, string MergedInto, IReadOnlyList<FoundComputer> Computers);

    public sealed record FoundComputer(string Role, string DisplayName, string MachineName, DateTime? ActivatedAt,
        DateTime? LastSeenAt, DateTime? EndedAt, string EndedReason);

    /// <summary>Finds licenses by email, key (SSW-...) or Creem order ID (same as: sswkeygen online lookup).</summary>
    public static List<Found> Lookup(string server, string token, string query)
    {
        var q = (query ?? "").Trim();
        if (q.Length == 0)
            throw new ArgumentException("Enter an email address, a key (SSW-...) or a Creem order ID (ord_...).");
        if (string.IsNullOrWhiteSpace(token))
            throw new ArgumentException("Enter the website admin token.");
        var field = q.Contains('@') ? "email" : q.StartsWith("SSW", StringComparison.OrdinalIgnoreCase) && q.Count(c => c == '-') >= 4 ? "key" : "order";
        var (status, text) = Send(server, token.Trim(), "/admin/lookup?" + field + "=" + Uri.EscapeDataString(q), null);
        JsonNode? result;
        try { result = JsonNode.Parse(text); } catch (JsonException) { result = null; }
        if (status == 401 || status == 403)
            throw new InvalidOperationException("The license service didn't accept the admin token. Check it matches ADMIN_TOKEN on the website.");
        if (status >= 300 || result == null || result["ok"]?.GetValue<bool>() == false)
            throw new InvalidOperationException(result?["error"]?.ToString() ?? result?["message"]?.ToString() ?? $"The license service answered {status}.");

        static string S(JsonNode? n, string p) => n?[p]?.ToString() ?? "";
        static DateTime? D(JsonNode? n, string p) =>
            DateTime.TryParse(S(n, p), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
        var found = new List<Found>();
        foreach (var lic in result["licenses"]?.AsArray() ?? new JsonArray())
        {
            if (lic == null) continue;
            var computers = (lic["computers"]?.AsArray() ?? new JsonArray())
                .Where(c => c != null)
                .Select(c => new FoundComputer(S(c, "role"), S(c, "display_name"), S(c, "machine_name"),
                    D(c, "activated_at"), D(c, "last_seen_at"), D(c, "ended_at"), S(c, "ended_reason")))
                .ToList();
            var seats = int.TryParse(S(lic, "seats"), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 1;
            found.Add(new Found(S(lic, "license_id"), S(lic, "license_key"), S(lic, "email"), S(lic, "name"), seats,
                D(lic, "expires_at"), S(lic, "status"), S(lic, "merged_into"), computers));
        }
        return found;
    }

    private static int? Days(string[] args, Func<string[], string, string?> option) =>
        option(args, "--days") is { } d
            ? int.TryParse(d, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : throw new ArgumentException("--days must be a whole number of 1 or more.")
            : null;

    private static int? Seats(string[] args, Func<string[], string, string?> option) =>
        option(args, "--seats") is { } s
            ? int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n is >= 1 and <= 100 ? n : throw new ArgumentException("--seats must be a number from 1 to 100.")
            : null;

    internal static string CustomerMessage(string name, string key, int seats)
    {
        var first = name.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        var plan = seats > 1 ? $"ShadowSweep Pro {seats} (up to {seats} computers)" : "ShadowSweep Pro";
        var how = seats > 1
            ? "That computer becomes your plan's main PC. To add your other computers, click Computers on the main PC, then\nAdd a computer, give it a name, and type the join code it shows into ShadowSweep on the other computer\n(Settings & license > Join a plan)."
            : "It works on one computer at a time. To move it to a new PC, click \"Deactivate this PC\" on the old one, or\nactivate it on the new one and choose \"Move it here\".";
        return $"""
            {(first == null ? "Hi," : $"Hi {first},")}

            Thank you for choosing {plan}! Your license key is:

            {key}

            To turn on Pro: open ShadowSweep on the computer you want, click "Settings & license", paste the key into
            License key and click Activate.

            {how}

            Questions? Email support@shadowsweep.net or visit https://www.shadowsweep.net/support

            The ShadowSweep team
            """;
    }

    private static (int Status, string Text) Send(string server, string token, string path, JsonObject? body)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        using var request = new HttpRequestMessage(body == null ? HttpMethod.Get : HttpMethod.Post, server.TrimEnd('/') + path);
        if (body != null)
            request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        try
        {
            using var response = http.Send(request);
            using var reader = new StreamReader(response.Content.ReadAsStream());
            return ((int)response.StatusCode, reader.ReadToEnd());
        }
        catch (HttpRequestException ex)
        {
            throw new InvalidOperationException($"Couldn't reach the license service at {server}: {ex.Message}");
        }
    }

    public const string Help = """
  online issue   --email jane@example.com [--name "Jane Doe"] [--days 365] [--seats 5] [--message]
                 Makes a license key (SSW-...) by hand: a gift, a reviewer, a replacement. --message prints an email to send.
  online lookup  <email, key or Creem order ID>                Shows keys, their plan and every computer on them.
  online release --key SSW-...    Frees it from its PC (a plan: from its main PC) and resets the yearly move limit.
  online disable --key SSW-... [--reason "chargeback"]    Turns it off. "online enable" turns it back on.
  online extend  --key SSW-... --days 30     Adds days to the end date.
  online seats   --key SSW-... --seats 10    Changes how many computers it covers.
                 Address and admin token: --server/--token or SSW_LICENSE_SERVER / SSW_ADMIN_TOKEN
                 (address defaults to https://www.shadowsweep.net/api).
""";
}
