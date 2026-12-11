// Fixture: vulnerable C# (intentionally insecure — scanner must flag)
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.IO.Compression;
using Microsoft.IdentityModel.Tokens;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using MongoDB.Bson;
using MongoDB.Driver;
using Newtonsoft.Json;

public class Vulnerable
{
    public void Run(HttpRequest Request, HttpResponse Response, string[] args, SqlConnection conn)
    {
        var apiKey = "abcdabcdabcdabcdabcdabcd"; // SEC001
        string password = "hunter2secret!"; // SEC002

        var id = Request.Query["id"]; // tainted
        var name = Request.Form["name"]; // tainted
        var userInput = Request.Query["cmd"]; // tainted
        var query = Request.Query["q"]; // tainted
        var stream = Request.Body; // tainted

        var cmd = new SqlCommand($"SELECT * FROM users WHERE id = {id}", conn); // SQLI006 (interpolation)
        var q = "SELECT * FROM users WHERE name = '" + name + "'"; // formatted
        var cmd2 = new SqlCommand(q, conn); // SQLI006 (formatted var)
        var cmd3 = new SqlCommand("SELECT * FROM users WHERE id = '" + id + "'", conn); // SQLI006 (concat)
        var cmd4 = new SqlCommand(query, conn); // SQLI006 (tainted var)
        var q2 = string.Format("SELECT * FROM users WHERE id = '{0}'", id);
        var cmd5 = new SqlCommand(q2, conn); // SQLI006 (String.Format)
        var cmd6 = new SqlCommand();
        cmd6.CommandText = $"SELECT * FROM users WHERE id = {id}"; // SQLI006 (CommandText)
        var safeCmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
        safeCmd.Parameters.AddWithValue("@id", id); // safe: parameter

        Process.Start("cmd.exe", "/c " + userInput); // CMD006 (shell)
        Process.Start("powershell", "-Command " + userInput); // CMD006 (powershell)
        Process.Start(userInput); // CMD006 (tainted)
        var psi = new ProcessStartInfo("cmd.exe", "/c " + userInput); // CMD006 (ProcessStartInfo)
        Process.Start(psi);
        var psi2 = new ProcessStartInfo();
        psi2.Arguments = "/c " + userInput; // CMD006 (Arguments)
        Process.Start("notepad.exe"); // safe: literal
        Process.Start("notepad.exe", "file.txt"); // safe: literal args

        Response.Write(name); // XSS008 (tainted)
        Response.Write($"Hello {name}"); // XSS008 (interpolation)
        Response.Write("Hello " + name); // XSS008 (concat)
        Response.Write("Hello, world!"); // safe: literal
        Response.Write(HttpUtility.HtmlEncode(name)); // safe: encoded

        // --- Issue #848: XSS005 Html.Raw escaping bypass (C# / Razor) ---
        var rawName = Html.Raw(name); // XSS005 (tainted)
        var rawInterp = Html.Raw($"Hello {name}"); // XSS005 (interpolation)
        var rawConcat = Html.Raw("Hello " + name); // XSS005 (concatenation)
        var rawDirect = Html.Raw(Request.Query["bio"]); // XSS005 (direct source)
        var rawLiteral = Html.Raw("<b>static</b>"); // safe: literal
        var rawEncoded = Html.Raw(HttpUtility.HtmlEncode(name)); // safe: encoded

        var formatter = new BinaryFormatter();
        var obj = formatter.Deserialize(stream); // DESER004 (tainted)
        var data = File.ReadAllBytes("data.bin");
        var obj2 = formatter.Deserialize(new MemoryStream(data)); // DESER004 (dynamic data, medium)
        // Issue #505: the other unsafe .NET deserializers
        var obj3 = new NetDataContractSerializer().ReadObject(Request.InputStream); // DESER004 (tainted)
        var obj4 = new LosFormatter().Deserialize(Request["viewstate"]); // DESER004 (tainted)
        var soap = new SoapFormatter();
        var obj5 = soap.Deserialize(stream); // DESER004 (tainted)
        var obj6 = new LosFormatter().Deserialize("aGVsbG8="); // safe: constant payload

        // Issue #842: Json.NET with TypeNameHandling.All
        var userJson = Request.Query["json"]; // tainted
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        var deserObj = JsonConvert.DeserializeObject<object>(userJson, settings); // DESER001
        JsonConvert.DeserializeObject<object>(Request.Query["payload"], settings); // DESER001
        var payload = File.ReadAllText("data.json");
        var deserObj3 = JsonConvert.DeserializeObject<object>(payload, settings); // DESER001
        var deserModel = new User();
        JsonConvert.PopulateObject(userJson, deserModel, settings); // DESER001
        var deserObj4 = JsonConvert.DeserializeObject<object>( // DESER001
            userJson, settings);

        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => true; // TLS005
        ServicePointManager.ServerCertificateValidationCallback += (sender, certificate, chain, sslPolicyErrors) => true; // TLS005
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // TLS005
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => errors == SslPolicyErrors.None; // safe: validates

        // TLS002 (issue #701): pinning TLS 1.0/1.1 in .NET
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11; // TLS002
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls11; // TLS002
        var tlsOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls }; // TLS002
        handler.SslProtocols = SslProtocols.Tls10; // TLS002

        var token = Request.Headers["Authorization"]; // tainted
        var jwtHandler = new JwtSecurityTokenHandler();
        var jwt = new JwtSecurityToken(token); // JWT001 (parse-only, no verification)
        var userId = jwt.Subject;
        var parsed = jwtHandler.ReadJwtToken(token); // JWT001
        var parsed2 = jwtHandler.ReadToken(token); // JWT001
        var weakParams = new TokenValidationParameters { ValidateIssuerSigningKey = false }; // JWT001

        var hash = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY001
        var hash2 = SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY002
        var hash3 = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY006
        var weakHash = BCrypt.Net.BCrypt.HashPassword(password, 4); // CRY007
        var des = DES.Create(); // CRY003
        var tripleDes = TripleDES.Create(); // CRY003
        var sha = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes("static-pepper")); // safe: SHA-256 of a static string, not a password
        // NOSQL001 (issue #473): MongoDB.Driver queries built from user input
        var client = new MongoClient("mongodb://localhost");
        var users = client.GetDatabase("app").GetCollection<User>("users");
        var found = users.Find(BsonDocument.Parse(Request.Query["filter"])).FirstOrDefault(); // NOSQL001 (BsonDocument.Parse of request data)
        var byId = users.Find(Builders<User>.Filter.Eq(u => u.Id, id)).FirstOrDefault(); // NOSQL001 (tainted filter)
        // LOG001 (issue #590): ILogger / Serilog calls writing secrets to logs
        _logger.LogInformation("User login with password {Password}", password); // LOG001
        Log.Warning("Auth token {Token} rejected", token); // LOG001 (Serilog)
        // LOG002 (issue #703): user input built into the log message
        var logUser = Request.Query["username"]; // tainted
        _logger.LogInformation($"User login: {logUser}"); // LOG002 (interpolated)
        _logger.LogWarning("User login: " + logUser); // LOG002 (concatenated)
        Log.Information($"Login failed for {logUser}"); // LOG002 (Serilog interpolated)
        var safeUser = users.Find(Builders<User>.Filter.Eq(u => u.Id, "507f1f77bcf86cd799439011")).FirstOrDefault(); // safe: literal filter
        // LDAP injection (issue #569): DirectorySearcher filter built from user input
        var ldapUid = Request.Query["uid"]; // tainted
        using var searcher = new DirectorySearcher(entry);
        searcher.Filter = "(uid=" + ldapUid + ")"; // LDAP001
        var ldapResult = searcher.FindOne();
        // --- Issue #499: positive fixtures for SEC003/SEC004/SEC005 on C# ---
        var privateKey = "-----BEGIN PRIVATE KEY-----"; // SEC003
        var awsAccessKey = "AKIAIOSFODNN7EXAMPLE"; // SEC004
        var apiToken = "Zx9kQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA"; // SEC005

        var uploadPath = Request.Query["archive"]; // tainted
        var destDir = "/tmp/unpacked";
        ZipFile.ExtractToDirectory(uploadPath, destDir); // ZIP001
        using (var archive = ZipFile.OpenRead(uploadPath))
        {
            foreach (var entry in archive.Entries)
            {
                entry.ExtractToFile(Path.Combine(destDir, entry.FullName)); // ZIP001
            }
        }
    }

    // SSRF001 (issue #476): HttpClient calls with a user-controlled URL
    public async Task FetchUrl(HttpRequest Request)
    {
        var http = new HttpClient();
        var target = Request.Query["url"]; // tainted
        var resp = await http.GetAsync(target); // SSRF001 (tainted var)
        var resp2 = await http.PostAsync(Request.Query["endpoint"], null); // SSRF001 (direct source)
        var resp3 = await http.GetStringAsync("https://api.example.com/" + target); // SSRF001 (concat)
        var resp4 = await http.GetAsync($"https://api.example.com/{target}"); // SSRF001 (interpolation)
        var safe = await http.GetAsync("https://api.example.com/health"); // safe: literal URL
    }

    public void ConfigureApp(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args); // HDR001: no headers set
        var app = builder.Build();
        app.MapGet("/", () => "Hello World");
        app.Run();
    }

    public static void Main(string[] args)
    {
        var input = Console.ReadLine(); // tainted
        var first = args[0]; // tainted
        Process.Start("cmd.exe", "/c " + input); // CMD006 (shell via stdin)
        Response.Write(first); // XSS008 (tainted via args)
    }
}

// AUTH001: ASP.NET Core controller on a sensitive route with no [Authorize]
[Route("admin/users")]
public class AdminController : ControllerBase
{
    public IActionResult ListUsers() // AUTH001
    {
        return Ok();
    }

    [HttpGet("admin/settings")]
    public IActionResult GetSettings() // AUTH001
    {
        return Ok();
    }

    [AllowAnonymous]
    [HttpGet("admin/public-list")]
    public IActionResult PublicList() // AUTH001 ([AllowAnonymous])
    {
        return Ok();
    }

    [Authorize]
    public IActionResult SafeAction()
    {
        return Ok();
    }
    // EXC001: empty catch swallows the error
    public void SwallowError()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException)
        {
        }
    }

    // EXC001: bare catch, body holds only a comment
    public void SwallowBare()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch
        {
            // nothing to see here
        }
    }
}

// SEC006: a provider token in a known leaked format
internal static class LeakedProviderToken { internal const string Value = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"; }
// CRY005: ECB mode and an all-zero IV
public void WeakAes()
{
    using var aes = Aes.Create();
    aes.Mode = CipherMode.ECB;
    aes.IV = new byte[16];
}
// CRY004: fixed IV bytes assigned to a symmetric cipher
public void FixedIv()
{
    using var aes = Aes.Create();
    aes.IV = Encoding.UTF8.GetBytes("0123456789abcdef"); // CRY004
    aes.IV = Convert.FromBase64String("AAECAwQFBgcICQoLDA0ODw=="); // CRY004
    aes.IV = new byte[16] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }; // CRY004
}
// SQLI006 (issue #481): EF Core's raw-SQL escape hatch with interpolation
public List<User> WeakEfCore(AppDbContext db, string name)
{
    return db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'").ToList();
}


[HttpPost]
public async Task<IActionResult> Upload(IFormFile file)
{
    using var stream = System.IO.File.Create(Path.Combine("uploads", file.FileName)); // UPL001
    await file.CopyToAsync(stream);
    return Ok();
}

public string ReadTraversal(HttpRequest Request)
{
    return File.ReadAllText("data/../" + Request.Query["f"]); // PATH002
}

public IActionResult OpenRedirect(HttpRequest Request)
{
    return Redirect(Request.Query["next"]); // REDIR001
}

// BIND001 (issue #695): Kestrel / TcpListener bound to all interfaces.
public class BindAllInterfaces
{
    public void Configure(WebApplicationBuilder builder)
    {
        builder.WebHost.UseUrls("http://0.0.0.0:5000"); // BIND001
        builder.WebHost.UseUrls("http://*:5000"); // BIND001
        builder.WebHost.ConfigureKestrel(o => o.ListenAnyIP(5000)); // BIND001
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Any, 5000)); // BIND001
        var listener = new TcpListener(IPAddress.Any, 8080); // BIND001
        var endpoint = new IPEndPoint(IPAddress.Any, 8080); // BIND001
        var listenerParse = new TcpListener(IPAddress.Parse("0.0.0.0"), 8080); // BIND001 (issue #770)
        var endpointIpv6 = new IPEndPoint(IPAddress.IPv6Any, 8080); // BIND001 (issue #770)
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.IPv6Any, 5000)); // BIND001 (issue #770)
    }
}

public TokenValidationParameters WeakTokenValidation()
{
    return new TokenValidationParameters
    {
        ValidateIssuerSigningKey = false, // JWT002
        ValidAlgorithms = new[] { SecurityAlgorithms.None } // JWT002
    };
}

public async Task<string> FetchNoTimeout(string url)
{
    var http = new HttpClient(); // TIMEOUT001
    return await http.GetStringAsync(url);
}

public XmlNode LookupUserXpath(HttpRequest req)
{
    var name = req.Query["name"];
    var doc = new XmlDocument();
    doc.Load("users.xml");
    return doc.SelectSingleNode("//user[name='" + name + "']"); // XPATH001
}

public XmlDocument ParseUnsafeXml(string userXml)
{
    var doc = new XmlDocument();
    doc.LoadXml(userXml); // XXE001
    return doc;
}

// --- Issue #785: CLEAR001 cleartext FTP via FtpWebRequest ---
public void DownloadFtpFile()
{
    var ftpRequest = (FtpWebRequest)WebRequest.Create("ftp://example.com/file.txt"); // CLEAR001
    ftpRequest.Method = WebRequestMethods.Ftp.DownloadFile;
    var ftpRequest2 = FtpWebRequest.Create(new Uri("ftp://example.com/file.txt")); // CLEAR001
    var ftpRequest3 = WebRequest.Create("ftp://example.com/file.txt"); // CLEAR001
}

// --- Issue #783: DBG001 developer exception page wired unconditionally ---
public void ConfigureDebugPage(WebApplication app)
{
    app.UseDeveloperExceptionPage(); // DBG001
}

// --- Issue #777: CRLF001 user input written into response headers (C#) ---
public void SetUserHeader(HttpRequest Request, HttpResponse Response)
{
    var headerUser = Request.Query["name"]; // tainted
    Response.Headers.Add("X-User", headerUser); // CRLF001
    Response.Headers.Add("X-User", $"Hello {headerUser}"); // CRLF001 (interpolated)
    Response.Headers.Add("X-User", "Hello " + headerUser); // CRLF001 (concatenated)
    Response.Headers["X-User"] = headerUser; // CRLF001 (indexer)
    Response.Headers.Append("X-User", Request.Query["name"]); // CRLF001 (direct source)
}

public bool CheckToken(string providedToken, string storedToken, string apiKey, string storedKey)
{
    if (providedToken == storedToken) { return true; } // CMP001
    if (apiKey.Equals(storedKey)) { return true; } // CMP001
    if (string.Equals(providedToken, storedToken)) { return true; } // CMP001
    return false;
}
// --- Issue #839: PERM001 Everyone granted FullControl via ACL ---
public void GrantEveryone(string path)
{
    var rule = new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Allow); // PERM001
    var usersRule = new FileSystemAccessRule("BUILTIN\\Users", FileSystemRights.Modify, AccessControlType.Allow); // PERM001
    var worldRule = new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Write, AccessControlType.Allow); // PERM001
    var security = new FileSecurity();
    security.AddAccessRule(rule);
    File.SetAccessControl(path, security);
// --- Issue #851: ASSERT001 Debug.Assert / Trace.Assert as runtime validation ---
public void Transfer(Account account, decimal amount, HttpRequest Request, string currentUser, string token)
{
    Debug.Assert(account.Owner == currentUser); // ASSERT001
    Debug.Assert(Request.Query["role"] == "admin"); // ASSERT001
    Debug.Assert(token == "expected"); // ASSERT001
    Trace.Assert(User.Identity.IsAuthenticated); // ASSERT001
    Debug.Assert(Request.Form["amount"] == amount.ToString()); // ASSERT001
}

// --- Issue #846: DISP001 dynamic dispatch via reflection (C#) ---
public object DispatchMethod(HttpRequest Request, object target, object obj, Type type, object value)
{
    var methodName = Request.Query["method"]; // tainted
    var m = target.GetType().GetMethod(methodName); // DISP001
    var result = m.Invoke(target, null);
    var direct = type.GetMethod(Request.Query["method"]).Invoke(obj, null); // DISP001 (direct source)
    var concat = target.GetType().GetMethod("Do" + methodName).Invoke(target, null); // DISP001 (concatenation)
    var interp = target.GetType().GetMethod($"Run_{methodName}"); // DISP001 (interpolation)
    var multi = target.GetType().GetMethod( // DISP001 (multi-line call)
        methodName).Invoke(target, null);
    var propName = Request.Query["prop"]; // tainted
    target.GetType().GetProperty(propName).SetValue(target, value); // DISP001 (property set)
    var fieldName = Request.Query["field"]; // tainted
    var field = target.GetType().GetField(fieldName); // DISP001 (field set)
    field.SetValue(target, value);
    return result;}

// --- Issue #920: DOS001 unbounded Request.Body read (C#) ---
public async Task UploadBody(HttpRequest Request)
{
    using var ms = new MemoryStream();
    await Request.Body.CopyToAsync(ms); // DOS001
    var text = await new StreamReader(Request.Body).ReadToEndAsync(); // DOS001
    var sync = new StreamReader(Request.Body).ReadToEnd(); // DOS001
    Request.Body.CopyTo(ms); // DOS001
}
public async Task UploadBodyReq(HttpRequest req)
{
    using var ms2 = new MemoryStream();
    await req.Body.CopyToAsync(ms2); // DOS001
    var text2 = await new StreamReader(req.Body).ReadToEndAsync(); // DOS001
}
public async Task UploadBodyCtx(HttpContext context)
{
    using var ms3 = new MemoryStream();
    await context.Request.Body.CopyToAsync(ms3); // DOS001
}

// --- Issue #711: SSH001 SSH.NET host key accepted unconditionally ---
public void ConnectSshUnverified()
{
    var sshClient = new SshClient("example.com", "alice", "password");
    sshClient.HostKeyReceived += (sender, e) => { e.CanTrust = true; }; // SSH001
    sshClient.HostKeyReceived += (sender, e) => e.CanTrust = true; // SSH001
    sshClient.HostKeyReceived += delegate(object sender, HostKeyEventArgs e) { e.CanTrust = true; }; // SSH001
    sshClient.HostKeyReceived += TrustAnyHostKey; // SSH001
    sshClient.Connect();
}

public void TrustAnyHostKey(object sender, HostKeyEventArgs e)
{
    e.CanTrust = true;
}

// --- Issue #781: CORS002 C# — AllowAnyOrigin + AllowCredentials / SetIsOriginAllowed(_ => true) ---
public void ConfigureCorsInsecure(CorsPolicyBuilder policy)
{
    policy.AllowAnyOrigin().AllowCredentials(); // CORS002
    policy.SetIsOriginAllowed(_ => true); // CORS002
}

// SSTI001 (issue #705): C# template engines rendering user input AS the template.
public async Task RenderUserTemplate(HttpRequest Request)
{
    var userTemplate = Request.Query["template"]; // tainted
    var engine = new RazorLightEngineBuilder().Build();
    var html = await engine.CompileRenderStringAsync("key", userTemplate, null); // SSTI001 (tainted template)
    var html2 = await engine.CompileRenderStringAsync("key", "Hello " + userTemplate, null); // SSTI001 (concat)
    var html3 = await engine.CompileRenderStringAsync("key", $"Hello {userTemplate}", null); // SSTI001 (interpolation)
    var keyed = await engine.CompileRenderAsync(userTemplate, null); // SSTI001 (dynamic key)
    var parsed = Scriban.Template.Parse(userTemplate); // SSTI001 (Scriban, tainted)
    var parsed2 = Scriban.Template.Parse("Hello " + userTemplate); // SSTI001 (Scriban, concat)
    var compiled = RazorEngine.Engine.Razor.RunCompile(userTemplate, "key", null, null); // SSTI001 (RazorEngine)
    var parsedRazor = RazorEngine.Engine.Razor.Parse(userTemplate, null); // SSTI001 (RazorEngine Parse)

// --- Issue #700: EVAL001 ported to C# — Roslyn CSharpScript evaluation ---
public async Task<object> EvalUserFormula(string userFormula)
{
    return await CSharpScript.EvaluateAsync<object>(userFormula); // EVAL001
}

public async Task<int> EvalTaintedQuery()
{
    var code = Request.Query["code"];
    return await CSharpScript.EvaluateAsync<int>(code); // EVAL001
}

public async Task<object> EvalInterpolated(string name)
{
    return await CSharpScript.EvaluateAsync<object>($"return {name};"); // EVAL001
}

public async Task<object> EvalConcatenated(string suffix)
{
    return await CSharpScript.EvaluateAsync<object>("return " + suffix); // EVAL001
}

public async Task<object> EvalFormatted(string op)
{
    return await CSharpScript.EvaluateAsync<object>(string.Format("return {0};", op)); // EVAL001
}

public async Task<object> EvalDirectSource()
{
    return await CSharpScript.EvaluateAsync<object>(Request.Query["code"]); // EVAL001
}

public async Task<object> EvalNonGeneric(string code)
{
    return await CSharpScript.EvaluateAsync(code); // EVAL001
}

public async Task<object> EvalBare(string code)
{
    return await EvaluateAsync<object>(code); // EVAL001
}

public async Task<object> EvalCreateRun(string userCode)
{
    var script = CSharpScript.Create(userCode); // EVAL001
    return await script.RunAsync(); // EVAL001
}

public async Task<object> EvalCreateTainted()
{
    var script = CSharpScript.Create(Request.Query["code"]); // EVAL001
    return await script.RunAsync(); // EVAL001
}
}
