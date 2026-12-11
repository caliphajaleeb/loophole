// Fixture: clean C# — the scanner must report ZERO findings here.
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.IdentityModel.Tokens;
using MongoDB.Bson;
using MongoDB.Driver;
using Newtonsoft.Json;

public class Clean
{
    public void Run(HttpRequest Request, HttpResponse Response, string[] args, SqlConnection conn)
    {
        string apiKey = Environment.GetEnvironmentVariable("API_KEY");
        string password = Environment.GetEnvironmentVariable("APP_PASSWORD");

        var id = Request.Query["id"];
        var name = Request.Form["name"];

        var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        var cmd2 = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
        cmd2.Parameters.AddWithValue("@name", name);

        Process.Start("notepad.exe");
        Process.Start("notepad.exe", "file.txt");

        Response.Write("Hello, world!");
        Response.Write(HttpUtility.HtmlEncode(name));

        // XSS005-safe (issue #848): a literal marked raw, and a value
        // encoded first, stay silent.
        var rawLiteral = Html.Raw("<b>static</b>");
        var rawEncoded = Html.Raw(HttpUtility.HtmlEncode(name));
        var rawEncoder = Html.Raw(HtmlEncoder.Default.Encode(name));
        // Html.Raw(name); // XSS005-safe: commented out

        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => errors == SslPolicyErrors.None;

        // TLS002-safe (issue #701): TLS 1.2/1.3 only
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13; // TLS002-safe
        var tlsOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 }; // TLS002-safe
        handler.SslProtocols = SslProtocols.Tls12; // TLS002-safe

        var token = Request.Headers["Authorization"];
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("JWT_KEY"))),
        };
        var principal = new JwtSecurityTokenHandler().ValidateToken(token, validationParameters, out var validatedToken);
        Console.WriteLine(principal.Identity.Name);

        var sha = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes("static-pepper"));
        var strongHash = BCrypt.Net.BCrypt.HashPassword(password, 12); // CRY007-safe: recommended cost
        var checksum = MD5.Create().ComputeHash(File.ReadAllBytes("logo.png"));

        var stream = Request.Body;
        var user = JsonSerializer.Deserialize<User>(stream);
        // DESER004 clean (issue #505): a constant payload is inert
        var state = new LosFormatter().Deserialize("aGVsbG8=");

        // Issue #842: default settings and TypeNameHandling.None stay silent
        var safeDeser = JsonConvert.DeserializeObject<User>(name);
        var noneSettings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        var safeDeser2 = JsonConvert.DeserializeObject<object>(name, noneSettings);
        var safeDeser3 = JsonConvert.DeserializeObject<object>("{\"name\": \"x\"}", noneSettings);

        var input = Console.ReadLine();
        var first = args[0];
        Console.WriteLine(input);
        Console.WriteLine(first);
        // NOSQL001 clean (issue #473): literal filter only, no user input
        var client = new MongoClient("mongodb://localhost");
        var users = client.GetDatabase("app").GetCollection<User>("users");
        var safeUser = users.Find(Builders<User>.Filter.Eq(u => u.Id, "507f1f77bcf86cd799439011")).FirstOrDefault();
        var doc = BsonDocument.Parse("{ \"_id\": \"507f1f77bcf86cd799439011\" }");

        // LOG001 clean (issue #590): non-sensitive values stay silent
        _logger.LogInformation("User {User} logged in", username);
        Log.Information("Request completed in {Elapsed} ms", elapsed);
        // LOG002 clean (issue #703): structured template parameter,
        // newline-stripped value and a bare variable stay silent
        var logName = Request.Query["username"];
        _logger.LogInformation("User login: {Username}", logName);
        _logger.LogInformation("User login: " + logName.Replace("\n", "").Replace("\r", ""));
        _logger.LogInformation(logName);

        // LDAP001 clean (issue #569): a static filter stays silent
        using var searcher = new DirectorySearcher(entry);
        searcher.Filter = "(objectClass=user)";
        var ldapResult = searcher.FindOne();

        // Guarded extraction: each entry's resolved path is checked
        // against the destination before writing (ZIP001 stays silent).
        var destDir = "/tmp/unpacked";
        using (var archive = ZipFile.OpenRead("upload.zip"))
        {
            foreach (var entry in archive.Entries)
            {
                var target = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
                if (!target.StartsWith(Path.GetFullPath(destDir) + Path.DirectorySeparatorChar)) continue;
                entry.ExtractToFile(target);
            }
        }
    }

    public void ConfigureApp(string[] args)
    {
        // HDR001-safe: HSTS plus middleware setting the baseline headers.
        var builder = WebApplication.CreateBuilder(args);
        var app = builder.Build();
        app.UseHsts();
        app.Use(async (context, next) =>
        {
            context.Response.Headers["Content-Security-Policy"] = "default-src 'self'";
            context.Response.Headers["X-Frame-Options"] = "DENY";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            await next();
        });
        app.MapGet("/", () => "Hello World");
        app.Run();
    }

    // SSRF001 clean (issue #476): fixed URLs stay silent
    public async Task FetchHealth()
    {
        var http = new HttpClient();
        var health = await http.GetAsync("https://api.example.com/health");
        var status = await http.GetStringAsync("https://status.example.com/");
    }
}

// AUTH001 clean: authorized controller on a sensitive route
[Authorize(Roles = "Admin")]
[Route("admin/users")]
public class CleanAdminController : ControllerBase
{
    public IActionResult ListUsers()
    {
        return Ok();
    }
}

// AUTH001 clean: no [Authorize] needed on a non-sensitive route
[Route("api/public")]
public class PublicController : ControllerBase
{
    public IActionResult Index()
    {
        return Ok();
    }
}

// EXC001 clean: handled, rethrown and narrowed catches are not swallowed
public class ErrorHandling
{
    public void Handled()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine(ex.Message);
        }
    }

    public void Rethrown()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException)
        {
            throw;
        }
    }

    public void Narrowed()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException) when (Environment.GetEnvironmentVariable("AUDIT") == "1")
        {
        }
    }
}
// CRY005 clean: AES-GCM, and CBC with a fresh random IV
public void StrongAes()
{
    using var gcm = new AesGcm(key);
    using var aes = Aes.Create();
    aes.Mode = CipherMode.CBC;
    aes.IV = RandomNumberGenerator.GetBytes(16);
}
// CRY004 clean: a generated IV, and IV bytes built from variables
public void VariableIv(string ivText, string ivBase64)
{
    using var aes = Aes.Create();
    aes.GenerateIV();
    aes.IV = Encoding.UTF8.GetBytes(ivText);
    aes.IV = Convert.FromBase64String(ivBase64);
}
// SQLI006: the parameterised forms EF Core provides for raw SQL
public List<User> SafeEfCore(AppDbContext db, string name)
{
    var first = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = {0}", name).ToList();
    var second = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = @p0", name).ToList();
    return db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}").ToList();
}


public async Task<IActionResult> SafeUpload(IFormFile file)
{
    var ext = Path.GetExtension(file.FileName).ToLowerInvariant();
    if (ext != ".png" && ext != ".jpg") return BadRequest();
    using var stream = System.IO.File.Create(Path.Combine("uploads", Guid.NewGuid() + ext));
    await file.CopyToAsync(stream);
    return Ok();
}

public string ReadStaticRelative()
{
    return File.ReadAllText("../data/x.txt"); // PATH002-safe: static literal
}

public IActionResult SafeRedirect(string next)
{
    if (Url.IsLocalUrl(next))
    {
        return LocalRedirect(next); // REDIR001-safe
    }
    return Redirect("/home"); // REDIR001-safe
}

// BIND001-safe (issue #695): loopback-only binds stay silent.
public class BindLoopbackOnly
{
    public void Configure(WebApplicationBuilder builder)
    {
        builder.WebHost.UseUrls("http://127.0.0.1:5000"); // BIND001-safe: loopback only
        builder.WebHost.ConfigureKestrel(o => o.ListenLocalhost(5000)); // BIND001-safe: localhost only
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 5000)); // BIND001-safe: loopback only
        var listener = new TcpListener(IPAddress.Loopback, 8080); // BIND001-safe: loopback only
        var endpoint = new IPEndPoint(IPAddress.Loopback, 8080); // BIND001-safe: loopback only
        var listenerParse = new TcpListener(IPAddress.Parse("127.0.0.1"), 8080); // BIND001-safe: loopback only (issue #770)
        var endpointIpv6 = new IPEndPoint(IPAddress.IPv6Loopback, 8080); // BIND001-safe: IPv6 loopback only (issue #770)
    }
}

public TokenValidationParameters SafeTokenValidation(SecurityKey key)
{
    return new TokenValidationParameters
    {
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = key,
        ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 }
    };
}

public async Task<string> FetchWithTimeout(string url)
{
    using var http = new HttpClient();
    http.Timeout = TimeSpan.FromSeconds(30); // TIMEOUT001-safe
    return await http.GetStringAsync(url);
}

public XmlNode SafeXpath(XmlDocument doc)
{
    return doc.SelectSingleNode("//user[name='alice']");
}

public XmlDocument ParseHardenedXml(string userXml)
{
    var doc = new XmlDocument();
    doc.XmlResolver = null;
    doc.LoadXml(userXml);
    return doc;
}

// --- Issue #785: CLEAR001 stays silent for HTTPS (not FTP) ---
public void DownloadHttpsFile()
{
    var httpsRequest = WebRequest.Create("https://example.com/file.txt"); // CLEAR001-safe: HTTPS, not FTP
    var httpsRequest2 = (HttpWebRequest)WebRequest.Create("https://example.com/file.txt"); // CLEAR001-safe: HTTPS, not FTP
}

// --- Issue #783: DBG001-safe developer exception page gated on Development ---
public void ConfigureDebugPage(WebApplication app)
{
    if (app.Environment.IsDevelopment())
    {
        app.UseDeveloperExceptionPage(); // DBG001-safe: Development only
    }
    if (!app.Environment.IsDevelopment())
    {
        app.UseExceptionHandler("/Error");
    }
    else
    {
        app.UseDeveloperExceptionPage(); // DBG001-safe: else of negated check
    }
    // app.UseDeveloperExceptionPage(); // DBG001-safe: commented out
}

// --- Issue #777: CRLF001-safe fixed header values (C#) ---
public void SetStaticHeader(HttpResponse Response)
{
    Response.Headers.Add("X-Static", "fixed-value"); // CRLF001-safe: literal
    Response.Headers["X-Static"] = "fixed-value"; // CRLF001-safe: literal
    Response.Headers.Append("X-Static", "fixed-value"); // CRLF001-safe: literal
    // Response.Headers.Add("X-User", userInput); // CRLF001-safe: commented out
}

public bool CheckTokenSafe(string providedToken, string storedToken, string apiKey, string storedKey, string name)
{
    if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(providedToken), Encoding.UTF8.GetBytes(storedToken))) { return true; } // CMP001-safe: constant-time compare
    if (providedToken == null) { return false; } // CMP001-safe: null check
    if (providedToken == "") { return false; } // CMP001-safe: empty check
    if (name == "admin") { return false; } // CMP001-safe: non-secret comparison
    if (apiKey.Equals("")) { return false; } // CMP001-safe: literal
    return false;
}
// --- Issue #839: PERM001-safe narrow ACLs ---
public void GrantServiceAccount(string path)
{
    var named = new FileSystemAccessRule("CONTOSO\\svc-app", FileSystemRights.FullControl, AccessControlType.Allow); // PERM001-safe: named account
    var readOnly = new FileSystemAccessRule("Everyone", FileSystemRights.Read, AccessControlType.Allow); // PERM001-safe: read-only
    var denied = new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Deny); // PERM001-safe: deny rule
    // var commented = new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Allow); // PERM001-safe: commented out
    var quoted = "new FileSystemAccessRule(\"Everyone\", FileSystemRights.FullControl, AccessControlType.Allow)"; // PERM001-safe: string literal
// --- Issue #851: ASSERT001-safe internal-invariant asserts and real checks ---
public void TransferChecked(Account account, decimal amount, string currentUser)
{
    Debug.Assert(amount > 0); // ASSERT001-safe: internal invariant, no user/auth value
    Debug.Assert(account != null); // ASSERT001-safe: null check on a local object
    if (account.Owner != currentUser) throw new UnauthorizedAccessException(); // ASSERT001-safe: real check
    // Debug.Assert(User.Identity.IsAuthenticated); // ASSERT001-safe: commented out
    var s = "Debug.Assert(User.Identity.IsAuthenticated)"; // ASSERT001-safe: inside a string
}

// --- Issue #846: DISP001-safe reflection dispatch (C#) ---
public object DispatchMethodSafely(HttpRequest Request, object target, object value)
{
    var methodName = Request.Query["method"]; // tainted
    var allowed = new[] { "Save", "Load" };
    if (allowed.Contains(methodName)) // DISP001-safe: allowlisted
    {
        var m = target.GetType().GetMethod(methodName);
        return m.Invoke(target, null);
    }
    var literal = target.GetType().GetMethod("Save"); // DISP001-safe: literal
    var guarded = Request.Query["op"]; // tainted
    if (!allowed.Contains(guarded)) return null; // DISP001-safe: exit guard
    var g = target.GetType().GetMethod(guarded);
    var propName = Request.Query["prop"]; // tainted
    var prop = target.GetType().GetProperty(propName);
    var current = prop.GetValue(target); // DISP001-safe: read, not a set
    switch (methodName) // DISP001-safe: literal switch case
    {
        case "Save":
            return target.GetType().GetMethod(methodName).Invoke(target, null);
        default:
            return null;
    }}

// --- Issue #920: DOS001-safe bounded Request.Body read (C#) ---
[RequestSizeLimit(1048576)]
public async Task UploadBodyLimited(HttpRequest Request)
{
    using var ms = new MemoryStream();
    await Request.Body.CopyToAsync(ms); // DOS001-safe: size limit attribute
    var text = await new StreamReader(Request.Body).ReadToEndAsync(); // DOS001-safe: size limit attribute
}
public async Task UploadBodyContentLength(HttpRequest Request)
{
    if (Request.ContentLength > 1048576) return; // DOS001-safe: byte-count guard
    using var ms2 = new MemoryStream();
    await Request.Body.CopyToAsync(ms2); // DOS001-safe: byte-count guard
}
public async Task UploadBodyCommented(HttpRequest Request)
{
    // await Request.Body.CopyToAsync(ms); // DOS001-safe: commented out
    var s = "Request.Body.CopyToAsync(ms)"; // DOS001-safe: inside a string
    var t = "new StreamReader(Request.Body).ReadToEndAsync()"; // DOS001-safe: inside a string
}

// --- Issue #711: SSH001-safe SSH.NET host key pinned before trusting ---
public void ConnectSshVerified()
{
    var pinnedKey = new byte[] { 0x01, 0x02 };
    var sshClient = new SshClient("example.com", "alice", "password");
    sshClient.HostKeyReceived += (sender, e) => { if (e.FingerPrint.SequenceEqual(pinnedKey)) { e.CanTrust = true; } }; // SSH001-safe: fingerprint pinned
    sshClient.HostKeyReceived += (sender, e) => { if (e.FingerPrint == _pinnedFingerprint) e.CanTrust = true; }; // SSH001-safe: fingerprint compared
    sshClient.HostKeyReceived += VerifyHostKey; // SSH001-safe: method compares fingerprint
    sshClient.HostKeyReceived += (sender, e) => { e.CanTrust = e.FingerPrint.SequenceEqual(pinnedKey); }; // SSH001-safe: trust from comparison
    sshClient.Connect();
}

public void VerifyHostKey(object sender, HostKeyEventArgs e)
{
    if (e.FingerPrint.SequenceEqual(_pinnedKey)) e.CanTrust = true;
}

// --- Issue #781: CORS002 C# safe counterparts (must stay silent) ---
public void ConfigureCorsSafe(CorsPolicyBuilder policy)
{
    policy.WithOrigins("https://app.example.com").AllowCredentials(); // CORS002-safe: explicit allowlist
}

// SSTI001-safe (issue #705): fixed templates, user data only as the model.
public async Task RenderFixedTemplate(HttpRequest Request)
{
    var engine = new RazorLightEngineBuilder().Build();
    var html = await engine.CompileRenderStringAsync("key", "<h1>Hello</h1>", null);
    var keyed = await engine.CompileRenderAsync("welcome", null);
    var parsed = Scriban.Template.Parse("<h1>Hello</h1>");
    var compiled = RazorEngine.Engine.Razor.RunCompile("<h1>Hello</h1>", "key", null, null);
    var parsedRazor = RazorEngine.Engine.Razor.Parse("<h1>Hello</h1>", null);
    var withModel = Scriban.Template.Parse("<h1>{{ name }}</h1>").Render(new { name = Request.Query["name"] });

// --- Issue #700: EVAL001 stays silent for constant scripts ---
public async Task<object> EvalConstant()
{
    return await CSharpScript.EvaluateAsync<object>("1+1");
}

public async Task<int> EvalConstantVerbatim()
{
    return await CSharpScript.EvaluateAsync<int>(@"1+1");
}

public async Task<object> EvalCreateConstant()
{
    var script = CSharpScript.Create("1+1");
    return await script.RunAsync();
}

public async Task<object> EvalUnrelatedRunAsync()
{
    var job = new Job();
    return await job.RunAsync();
}

public async Task<object> EvalCommentOnly()
{
    // CSharpScript.EvaluateAsync(userCode) in a comment is not code
    var note = "CSharpScript.EvaluateAsync(userCode) in a string is not code";
    return await CSharpScript.EvaluateAsync<object>("1+1");
}
}
