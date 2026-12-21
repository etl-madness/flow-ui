using System.Reflection;
using System.Security.Claims;
using System.Security.Principal;
using FlowUI.Components;
using FlowUI.Config;
using FlowUI.Services;
using FlowUI.Services.Auth;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Hosting.WindowsServices;
using Radzen;

if (args.Any(a => a is "--version" or "-v"))
{
    var ver = Assembly.GetExecutingAssembly()
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)
        ?? "1.3.1";
    var plusIdx = ver.IndexOf('+');
    if (plusIdx > 0)
    {
        ver = ver[..plusIdx];
    }
    Console.WriteLine($"FlowUI {ver}");
    return;
}

if (args.Any(a => a is "--help" or "-h" or "-?"))
{
    Console.WriteLine("""
        ETL Madness FlowUI (Flow Builder Studio)

        Usage:
          flow-ui [options]

        Options:
          --env-file <path>       Load KEY=VALUE environment configuration file before startup
          --service-name <name>   Windows Service name when hosted under Windows SCM (default: FlowUI)
          --urls <urls>           Semicolon-separated listen URLs (e.g., http://0.0.0.0:5185)
          --contentRoot <path>    Override ASP.NET Core content root directory
          -v, --version           Print version information and exit
          -h, --help              Show this help message and exit

        Key Environment Variables:
          FLOW_API_URL            Full FlowAPI base URL (e.g., https://localhost:8080)
          FLOW_API_HOST           FlowAPI host (used if FLOW_API_URL is unset)
          FLOW_API_PORT           FlowAPI port (used with FLOW_API_HOST)
          FLOW_API_CA_CERT_PATH   Optional PEM CA bundle for FlowAPI TLS verification
          FLOW_API_CLIENT_CERT_PATH Optional client certificate (.pfx or .pem) for FlowAPI mTLS
          FLOW_INSIGHTS_API_URL   FlowInsights base URL (default: http://localhost:8081)
          FLOW_INSIGHTS_CA_CERT_PATH  Optional PEM CA bundle for FlowInsights TLS verification
          FLOW_INSIGHTS_CLIENT_CERT_PATH Optional client certificate (.pfx or .pem) for FlowInsights mTLS
          FLOW_INSIGHTS_CLIENT_KEY_PATH  PEM private key for FLOW_INSIGHTS_CLIENT_CERT_PATH
          FLOW_INSIGHTS_CLIENT_CERT_PASSWORD Password for the .pfx or encrypted PEM key
          FLOW_UI_PORT            UI listen port (ignored if ASPNETCORE_URLS is set)
          FLOW_UI_SCHEME          UI scheme when using FLOW_UI_PORT (https or http)
          FLOW_UI_HOST            UI bind host when using FLOW_UI_PORT (default: localhost, 0.0.0.0 in containers)
          FLOW_UI_CERT_PATH       HTTPS server certificate (.pfx/.p12 or PEM); falls back to FLOW_API_CLIENT_CERT_PATH
          FLOW_UI_KEY_PATH        PEM private key for FLOW_UI_CERT_PATH
          FLOW_UI_CERT_PASSWORD   Password for the .pfx or encrypted PEM key
          FLOW_UI_AUTH_MODE       UI authentication mode: ApiBasic (default), Windows, or WindowsCredentials
          FLOW_UI_NEGOTIATE_SSO   Enable Browser Windows SSO via HTTP Negotiate (default: true)
          FLOW_UI_SSO_PRIVATE_KEY Asymmetric ES256/Ed25519 private key for UI -> API SSO assertion signing
          ASPNETCORE_URLS         Explicit Kestrel listen URLs (e.g., http://0.0.0.0:5185)
          FLOW_UI_ENV_FILE        Default path to KEY=VALUE environment file
        """);
    return;
}

var hostArgs = EnvFileLoader.ExtractHostArgs(args, out var envFilePath, out var serviceName);
if (!string.IsNullOrWhiteSpace(envFilePath))
{
    EnvFileLoader.LoadFile(envFilePath);
}

var hasExplicitContentRoot = hostArgs.Any(a =>
    a.Equals("--contentRoot", StringComparison.OrdinalIgnoreCase) ||
    a.StartsWith("--contentRoot=", StringComparison.OrdinalIgnoreCase));

var contentRootPath = !hasExplicitContentRoot &&
    (WindowsServiceHelpers.IsWindowsService() ||
     Directory.Exists(Path.Combine(AppContext.BaseDirectory, "wwwroot")))
    ? AppContext.BaseDirectory
    : null;

var webAppOptions = new WebApplicationOptions
{
    Args = hostArgs,
    ContentRootPath = contentRootPath
};

var builder = WebApplication.CreateBuilder(webAppOptions);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = string.IsNullOrWhiteSpace(serviceName) ? "FlowUI" : serviceName;
});
builder.Services.AddSystemd();

if (!string.IsNullOrWhiteSpace(AppConfig.UiPort) &&
    string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ASPNETCORE_URLS")))
{
    var inContainer = string.Equals(
        Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"),
        "true",
        StringComparison.OrdinalIgnoreCase);
    var configuredHost = Environment.GetEnvironmentVariable(AppConfig.EnvUiHost)?.Trim();
    var bindHost = !string.IsNullOrEmpty(configuredHost)
        ? configuredHost
        : inContainer ? "0.0.0.0" : "localhost";
    builder.WebHost.UseUrls($"{AppConfig.UiScheme}://{bindHost}:{AppConfig.UiPort}");
}

// Use the configured certificate for any https endpoint instead of the ASP.NET Core dev certificate
var uiServerCert = AppConfig.LoadUiServerCertificate();
if (uiServerCert is not null)
{
    Console.WriteLine($"FlowUI HTTPS: using server certificate '{uiServerCert.Subject}' (expires {uiServerCert.NotAfter:u}).");
    builder.WebHost.ConfigureKestrel(kestrel =>
        kestrel.ConfigureHttpsDefaults(https => https.ServerCertificate = uiServerCert));
}
else
{
    Console.WriteLine("FlowUI HTTPS: no FLOW_UI_CERT_PATH or FLOW_API_CLIENT_CERT_PATH set; https endpoints will require the ASP.NET Core dev certificate.");
}

// Add Razor Components (Interactive Server) & Radzen UI Services
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.AddRadzenComponents();
builder.Services.AddHttpContextAccessor();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddSingleton<ProductInfoService>();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "FlowUI.Sso";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
    })
    .AddNegotiate();
builder.Services.AddAuthorization();

// Circuit-scoped authentication session store shared across FlowApiClient and FlowInsightsClient
builder.Services.AddScoped<AuthSessionStore>();

// Dedicated refresh client (no FlowAuthHeaderHandler) used by FlowAuthHeaderHandler to call POST /api/v1/auth/refresh
builder.Services.AddHttpClient("FlowApiRefresh", client =>
{
    if (!string.IsNullOrWhiteSpace(AppConfig.ApiBaseUrl))
    {
        client.BaseAddress = new Uri(AppConfig.ApiBaseUrl.TrimEnd('/') + "/");
    }
    client.Timeout = TimeSpan.FromSeconds(30);
}).ConfigurePrimaryHttpMessageHandler(() => AppConfig.CreateApiHttpMessageHandler());

// Backend FlowAPI Client (Scoped per Blazor circuit; shares AuthSessionStore + FlowAuthHeaderHandler with FlowInsightsClient)
builder.Services.AddHttpClient("FlowApi", client =>
{
    if (!string.IsNullOrWhiteSpace(AppConfig.ApiBaseUrl))
    {
        client.BaseAddress = new Uri(AppConfig.ApiBaseUrl.TrimEnd('/') + "/");
    }
    client.Timeout = TimeSpan.FromMinutes(5);
}).ConfigurePrimaryHttpMessageHandler(() => AppConfig.CreateApiHttpMessageHandler());
builder.Services.AddScoped<FlowApiClient>(sp =>
{
    var sessionStore = sp.GetRequiredService<AuthSessionStore>();
    var httpFactory = sp.GetRequiredService<IHttpClientFactory>();
    var handlerFactory = sp.GetRequiredService<IHttpMessageHandlerFactory>();
    var authHandler = new FlowAuthHeaderHandler(
        sessionStore,
        httpFactory,
        sp.GetService<ILogger<FlowAuthHeaderHandler>>())
    {
        InnerHandler = handlerFactory.CreateHandler("FlowApi")
    };
    var httpClient = new HttpClient(authHandler, disposeHandler: true)
    {
        Timeout = TimeSpan.FromMinutes(5)
    };
    if (!string.IsNullOrWhiteSpace(AppConfig.ApiBaseUrl))
    {
        httpClient.BaseAddress = new Uri(AppConfig.ApiBaseUrl.TrimEnd('/') + "/");
    }
    var logger = sp.GetRequiredService<ILogger<FlowApiClient>>();
    return new FlowApiClient(httpClient, logger, sessionStore);
});

builder.Services.AddHttpClient("FlowInsights", client =>
{
    client.BaseAddress = new Uri(AppConfig.InsightsBaseUrl.TrimEnd('/') + "/");
    client.Timeout = TimeSpan.FromMinutes(5);
}).ConfigurePrimaryHttpMessageHandler(() => AppConfig.CreateInsightsHttpMessageHandler());
builder.Services.AddScoped<FlowInsightsClient>(sp =>
{
    var sessionStore = sp.GetRequiredService<AuthSessionStore>();
    var httpFactory = sp.GetRequiredService<IHttpClientFactory>();
    var handlerFactory = sp.GetRequiredService<IHttpMessageHandlerFactory>();
    var authHandler = new FlowAuthHeaderHandler(
        sessionStore,
        httpFactory,
        sp.GetService<ILogger<FlowAuthHeaderHandler>>())
    {
        InnerHandler = handlerFactory.CreateHandler("FlowInsights")
    };
    var httpClient = new HttpClient(authHandler, disposeHandler: true)
    {
        BaseAddress = new Uri(AppConfig.InsightsBaseUrl.TrimEnd('/') + "/"),
        Timeout = TimeSpan.FromMinutes(5)
    };
    var logger = sp.GetRequiredService<ILogger<FlowInsightsClient>>();
    return new FlowInsightsClient(httpClient, logger, sessionStore);
});

// Pluggable UI Authentication Providers (API Basic Auth, Windows Integrated, & Windows Credentials)
builder.Services.AddScoped<IUiAuthProvider, FlowApiPassthroughAuthProvider>();
builder.Services.AddScoped<IUiAuthProvider, WindowsIntegratedUiAuthProvider>();
builder.Services.AddScoped<IUiAuthProvider, WindowsCredentialsUiAuthProvider>();

// Central Authentication Service & Blazor AuthenticationStateProvider
builder.Services.AddScoped<UiAuthenticationService>();
builder.Services.AddScoped<FlowUI.Services.Auth.IAuthenticationService>(sp => sp.GetRequiredService<UiAuthenticationService>());
builder.Services.AddScoped<AuthenticationStateProvider>(sp => sp.GetRequiredService<UiAuthenticationService>());

// Flow Builder Studio Services
builder.Services.AddSingleton<CatalogService>();
builder.Services.AddSingleton<XmlGeneratorService>();
builder.Services.AddSingleton<XmlImporterService>();
builder.Services.AddSingleton<DocsService>();
builder.Services.AddSingleton<FlowCryptoService>();
builder.Services.AddScoped<StudioStateService>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

// Allow 'unload' in Permissions-Policy so Visual Studio Browser Link does not log a console violation in Chromium
app.Use(async (context, next) =>
{
    context.Response.Headers["Permissions-Policy"] = "unload=(self)";
    await next();
});

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/auth/negotiate", async (HttpContext context) =>
{
    if (!AppConfig.NegotiateSsoEnabled)
    {
        return Results.BadRequest("Browser Negotiate SSO is disabled (FLOW_UI_NEGOTIATE_SSO=false).");
    }

    var result = await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
    if (!result.Succeeded || result.Principal?.Identity?.IsAuthenticated != true)
    {
        await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme);
        return Results.Empty;
    }

    var rawName = result.Principal.Identity.Name ?? string.Empty;
    var canonicalName = WindowsIntegratedUiAuthProvider.NormalizeKerberosPrincipal(rawName);
    var claims = new List<Claim>
    {
        new(ClaimTypes.Name, canonicalName),
        new("auth_method", "Negotiate")
    };

    var cookiePrincipal = new ClaimsPrincipal(
        new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, cookiePrincipal);

    return Results.Redirect("/?sso=1");
});

app.MapGet("/auth/logout-sso", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/");
});

app.UseAntiforgery();
app.MapStaticAssets();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

await app.RunAsync();