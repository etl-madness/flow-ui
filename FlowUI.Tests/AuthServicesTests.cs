using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FlowUI.Config;
using FlowUI.Models;
using FlowUI.Services;
using FlowUI.Services.Auth;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;

namespace FlowUI.Tests;

internal sealed class FakeUiAuthProvider : IUiAuthProvider
{
    public string ProviderName { get; init; } = "ApiBasic";
    public string DisplayName { get; init; } = "Fake Provider";
    public string Description { get; init; } = "Fake auth provider for unit testing";
    public bool SupportsAutoLogin
    {
        get; init;
    }
    public Func<AuthRequest, Task<AuthResult>> Handler
    {
        get; set;
    } =
        req => Task.FromResult(AuthResult.Success(new AppUser
        {
            Username = string.IsNullOrEmpty(req.Username) ? "auto_user" : req.Username,
            IsAdmin = true,
            IsActive = true,
            AuthProvider = "ApiBasic"
        }, "ApiBasic"));

    public Task<AuthResult> AuthenticateAsync(AuthRequest request, CancellationToken ct = default) =>
        Handler(request);
}

public class AuthServicesTests
{
    private static FlowApiClient CreateApiClient(FakeHttpMessageHandler? handler = null)
    {
        handler ??= new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}"));
        var http = new HttpClient(handler) { BaseAddress = new Uri("http://localhost:8080") };
        return new FlowApiClient(http, NullLogger<FlowApiClient>.Instance);
    }

    private static FlowInsightsClient CreateInsightsClient()
    {
        var http = new HttpClient(new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}")))
        {
            BaseAddress = new Uri("http://localhost:8081")
        };
        return new FlowInsightsClient(http, NullLogger<FlowInsightsClient>.Instance);
    }

    private static HttpContext CreateNegotiateHttpContext(string principalName) =>
        new DefaultHttpContext
        {
            User = new ClaimsPrincipal(
                new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.Name, principalName),
                    new Claim("auth_method", "Negotiate")
                ], "Cookies"))
        };

    [Fact]
    public async Task UiAuthenticationService_Login_Claims_SwitchProvider_Refresh_And_Logout_WorkCorrectly()
    {
        Assert.Throws<InvalidOperationException>(() => new UiAuthenticationService([], CreateApiClient()));

        var basicProvider = new FakeUiAuthProvider { ProviderName = "ApiBasic", SupportsAutoLogin = false };
        var winProvider = new FakeUiAuthProvider { ProviderName = "Windows", SupportsAutoLogin = true };

        var handler = new FakeHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/v1/users")
            {
                return FakeHttpMessageHandler.JsonResponse("""
                    {"users":[{"username":"alice","permission":"execution-only","is_active":true,"description":"Updated perm"}]}
                    """);
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });
        var apiClient = CreateApiClient(handler);
        var authService = new UiAuthenticationService([basicProvider, winProvider], apiClient);

        Assert.False(authService.IsAuthenticated);
        Assert.False(authService.CanRead);
        Assert.False(authService.CanCreate);
        Assert.False(authService.CanUpdate);
        Assert.False(authService.CanDelete);
        Assert.False(authService.CanExecute);
        Assert.False(authService.IsAdmin);
        Assert.Equal(2, authService.AvailableProviders.Count);
        Assert.Equal(2, authService.GetAvailableProviders().Count);
        Assert.NotNull(authService.ActiveProvider);
        Assert.NotNull(authService.CurrentPermissions);

        await authService.RefreshCurrentUserPermissionsAsync();

        var autoFail = await authService.TryAutoLoginAsync();
        Assert.False(autoFail.Succeeded);

        UiAuthenticationService iAuth = authService;
        var loginRes = await iAuth.LoginAsync("alice", "pw123", "ApiBasic");
        Assert.True(loginRes.Succeeded);
        Assert.True(authService.IsAuthenticated);
        Assert.True(authService.IsAdmin);
        Assert.True(authService.CanCreate);
        Assert.True(authService.CanUpdate);
        Assert.True(authService.CanDelete);
        Assert.True(authService.CanExecute);

        var autoAlready = await authService.TryAutoLoginAsync();
        Assert.True(autoAlready.Succeeded);
        Assert.Equal("alice", autoAlready.User?.Username);

        var authState = await authService.GetAuthenticationStateAsync();
        Assert.Equal("alice", authState.User.Identity?.Name);
        Assert.True(authState.User.IsInRole("Admin"));
        Assert.Equal("True", authState.User.FindFirstValue("is_admin"));

        await authService.RefreshCurrentUserPermissionsAsync();
        Assert.False(authService.IsAdmin);
        Assert.False(authService.CanCreate);
        Assert.True(authService.CanExecute);
        Assert.True(authService.CanRead);

        var nonAdminState = await authService.GetAuthenticationStateAsync();
        Assert.False(nonAdminState.User.IsInRole("Admin"));

        await iAuth.LogoutAsync();
        Assert.False(authService.IsAuthenticated);

        authService.SetActiveProvider("  ");
        authService.SetActiveProvider("NonExistent");
        authService.SetActiveProvider("Windows");
        Assert.Equal("Windows", authService.ActiveProviderName);
        var autoOk = await authService.TryAutoLoginAsync();
        Assert.True(autoOk.Succeeded);
        Assert.True(authService.IsAuthenticated);
    }

    [Fact]
    public async Task FlowApiPassthroughAuthProvider_BearerLogin_LegacyFallback_And_ErrorHandling()
    {
        var apiClient = CreateApiClient();
        Func<HttpRequestMessage, HttpResponseMessage> responder = _ =>
            FakeHttpMessageHandler.JsonResponse("""{"error":"invalid credentials"}""", HttpStatusCode.Unauthorized);
        bool throwOnSend = false;

        var factory = new ConfigurableHttpClientFactory(req =>
        {
            if (throwOnSend) throw new HttpRequestException("Connection refused");
            return responder(req);
        });

        var provider = new FlowApiPassthroughAuthProvider(factory, apiClient, CreateInsightsClient());

        Assert.Equal("ApiBasic", provider.ProviderName);
        Assert.NotEmpty(provider.DisplayName);
        Assert.NotEmpty(provider.Description);
        Assert.False(provider.SupportsAutoLogin);
        Assert.True(((IUiAuthProvider)provider).RequiresPasswordPrompt);

        // 1. Empty credentials
        var emptyRes = await provider.AuthenticateAsync(new AuthRequest { Username = "", Password = "" });
        Assert.False(emptyRes.Succeeded);
        Assert.Contains("Username and password are required", emptyRes.ErrorMessage);

        // 2. 401 Unauthorized on /api/v1/auth/login surfaces exact API error
        var unauthRes = await provider.AuthenticateAsync(new AuthRequest { Username = "bob", Password = "bad" });
        Assert.False(unauthRes.Succeeded);
        Assert.Contains("invalid credentials", unauthRes.ErrorMessage);

        // 3. 200 OK from /api/v1/auth/login with Bearer JWT
        responder = _ => FakeHttpMessageHandler.JsonResponse("""
            {"status":"ok","token":"jwt-local-bob","token_type":"Bearer","authenticated_as":"bob","permission":"write","auth_source":"local"}
            """, HttpStatusCode.OK);
        var okRes = await provider.AuthenticateAsync(new AuthRequest { Username = "bob", Password = "pw" });
        Assert.True(okRes.Succeeded);
        Assert.Equal("bob", okRes.User?.Username);
        Assert.True(okRes.User?.CanCreate);

        // 4. Legacy 404 fallback to /api/v1/health BasicAuth
        responder = req =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/v1/auth/login")
                return FakeHttpMessageHandler.JsonResponse("{}", HttpStatusCode.NotFound);
            return FakeHttpMessageHandler.JsonResponse("""{"authenticated_as":"legacy_bob","permission":"read-only"}""", HttpStatusCode.OK);
        };
        var legacyRes = await provider.AuthenticateAsync(new AuthRequest { Username = "legacy_bob", Password = "pw" });
        Assert.True(legacyRes.Succeeded);
        Assert.Equal("legacy_bob", legacyRes.User?.Username);

        // 5. Network exception
        throwOnSend = true;
        var exRes = await provider.AuthenticateAsync(new AuthRequest { Username = "bob", Password = "pw" });
        Assert.False(exRes.Succeeded);
        Assert.Contains("Could not reach FlowAPI", exRes.ErrorMessage);
    }

    [Fact]
    public async Task WindowsProviders_PreventServerAccountFallback_ValidateADViaApi_And_ExchangeSignedSsoAssertions()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privPem = ecdsa.ExportPkcs8PrivateKeyPem();
        var pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var origSsoKey = Environment.GetEnvironmentVariable(AppConfig.EnvUiSsoPrivateKey);
        var origDom = Environment.GetEnvironmentVariable("AD_DOMAIN");
        var origRealm = Environment.GetEnvironmentVariable("AD_REALM");
        var origWinUser = Environment.GetEnvironmentVariable("FLOW_WINDOWS_USER");

        try
        {
            Environment.SetEnvironmentVariable("AD_DOMAIN", "EXAMPLE");
            Environment.SetEnvironmentVariable("AD_REALM", "EXAMPLE.COM");
            // Even if FLOW_WINDOWS_USER is set on the server, unauthenticated HTTP sessions MUST NOT inherit it!
            Environment.SetEnvironmentVariable("FLOW_WINDOWS_USER", "EXAMPLE\\SVC_FLOW_UI");
            Environment.SetEnvironmentVariable(AppConfig.EnvUiSsoPrivateKey, Convert.ToBase64String(Encoding.UTF8.GetBytes(privPem)));

            string? capturedSsoAssertion = null;
            string? capturedLoginProvider = null;
            HttpStatusCode nextStatus = HttpStatusCode.OK;

            var handler = new FakeHttpMessageHandler(req =>
            {
                var path = req.RequestUri!.AbsolutePath;
                if (nextStatus != HttpStatusCode.OK)
                {
                    return FakeHttpMessageHandler.JsonResponse("""{"error":"windows group 'EXAMPLE\\Revoked' is disabled"}""", nextStatus);
                }
                if (path == "/api/v1/auth/login")
                {
                    var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                    using var doc = JsonDocument.Parse(body);
                    capturedLoginProvider = doc.RootElement.GetProperty("provider").GetString();
                    return FakeHttpMessageHandler.JsonResponse("""
                        {"status":"ok","token":"jwt-ad-creds","authenticated_as":"EXAMPLE\\alice","permission":"write,template-viewer","groups":["EXAMPLE\\Finance_Devs"],"auth_source":"ad"}
                        """);
                }
                if (path == "/api/v1/auth/sso-exchange")
                {
                    var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                    using var doc = JsonDocument.Parse(body);
                    capturedSsoAssertion = doc.RootElement.GetProperty("assertion").GetString();
                    return FakeHttpMessageHandler.JsonResponse("""
                        {"status":"ok","token":"jwt-ad-sso","authenticated_as":"EXAMPLE\\USER1","permission":"all","groups":["EXAMPLE\\ETL_Admins"],"auth_source":"ad"}
                        """);
                }
                if (path == "/api/v1/permissions/effective")
                {
                    return FakeHttpMessageHandler.JsonResponse("""
                        {"username":"EXAMPLE\\alice","global_permission":"write,template-viewer","strict_acl":true,"groups":["EXAMPLE\\Finance_Devs"],"can_write_templates":true,"can_view_all_templates":true,"can_manage_all_templates":false,"pipelines":[{"pipeline":"fin_etl","actions":{"read":true,"execute":true}}]}
                        """);
                }
                return FakeHttpMessageHandler.JsonResponse("{}");
            });

            var apiClient = CreateApiClient(handler);

            // 1. Unauthenticated HttpContext MUST NOT fall back to WindowsIdentity.GetCurrent() or FLOW_WINDOWS_USER
            var unauthAccessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
            var winUnauthProvider = new WindowsIntegratedUiAuthProvider(apiClient, unauthAccessor);
            Assert.Empty(WindowsIntegratedUiAuthProvider.GetAuthenticatedBrowserIdentity(unauthAccessor.HttpContext));

            var noSsoRes = await winUnauthProvider.AuthenticateAsync(new AuthRequest());
            Assert.False(noSsoRes.Succeeded);
            Assert.Contains("Browser Windows SSO", noSsoRes.ErrorMessage);

            var explicitNoPw = await winUnauthProvider.AuthenticateAsync(new AuthRequest { Username = "EXAMPLE\\alice", Password = "" });
            Assert.False(explicitNoPw.Succeeded);
            Assert.Contains("password is required", explicitNoPw.ErrorMessage);

            // 2. Interactive AD credentials via WindowsCredentialsUiAuthProvider -> POST /api/v1/auth/login (provider="ad")
            var credProvider = new WindowsCredentialsUiAuthProvider(apiClient, unauthAccessor);
            Assert.False(credProvider.SupportsAutoLogin);

            var missingUser = await credProvider.AuthenticateAsync(new AuthRequest { Username = "", Password = "pw" });
            Assert.False(missingUser.Succeeded);
            var missingPw = await credProvider.AuthenticateAsync(new AuthRequest { Username = "EXAMPLE\\alice", Password = "" });
            Assert.False(missingPw.Succeeded);

            var adLoginOk = await credProvider.AuthenticateAsync(new AuthRequest { Username = "EXAMPLE\\alice", Password = "ValidADPassword!" });
            Assert.True(adLoginOk.Succeeded);
            Assert.Equal("ad", capturedLoginProvider);
            Assert.Equal("EXAMPLE\\alice", adLoginOk.User?.Username);
            Assert.True(adLoginOk.User!.CanExecute);
            Assert.True(adLoginOk.User.CanViewAllTemplates);
            Assert.Contains("EXAMPLE\\Finance_Devs", adLoginOk.User.Groups);

            // 3. Authenticated Browser Negotiate HttpContext -> signs ES256 assertion & exchanges via /api/v1/auth/sso-exchange
            var ssoAccessor = new HttpContextAccessor { HttpContext = CreateNegotiateHttpContext("USER1@EXAMPLE.COM") };
            var winSsoProvider = new WindowsIntegratedUiAuthProvider(apiClient, ssoAccessor);

            // Impersonating a different user without password is still blocked even when Browser SSO is active
            var diffUserNoPw = await winSsoProvider.AuthenticateAsync(new AuthRequest { Username = "EXAMPLE\\OTHER", Password = "" });
            Assert.False(diffUserNoPw.Succeeded);
            Assert.Contains("different account", diffUserNoPw.ErrorMessage);

            var ssoOk = await winSsoProvider.AuthenticateAsync(new AuthRequest());
            Assert.True(ssoOk.Succeeded);
            Assert.Equal("EXAMPLE\\USER1", ssoOk.User?.Username);
            Assert.True(ssoOk.User!.IsAdmin);
            Assert.NotNull(capturedSsoAssertion);

            // Cryptographically verify the generated ES256 JWS signature using the matching public key!
            var parts = capturedSsoAssertion!.Split('.');
            Assert.Equal(3, parts.Length);
            using var verifier = ECDsa.Create();
            verifier.ImportFromPem(pubPem);
            var sigBytes = Base64UrlDecode(parts[2]);
            var validSig = verifier.VerifyData(
                Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
                sigBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            Assert.True(validSig);

            // Verify aud == "FlowAPI"
            using var payloadDoc = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            Assert.Equal("FlowAPI", payloadDoc.RootElement.GetProperty("aud").GetString());
            Assert.Equal("flowUI", payloadDoc.RootElement.GetProperty("iss").GetString());

            // Verify optional kid header emission for multi-key SSO rotation
            var kidAssertion = WindowsIntegratedUiAuthProvider.SignSsoAssertionJwt("EXAMPLE\\USER1", privPem, 30, keyId: "ui-2026");
            var kidParts = kidAssertion.Split('.');
            Assert.Equal(3, kidParts.Length);
            using var kidHeaderDoc = JsonDocument.Parse(Base64UrlDecode(kidParts[0]));
            Assert.Equal("ui-2026", kidHeaderDoc.RootElement.GetProperty("kid").GetString());
            using var kidPayloadDoc = JsonDocument.Parse(Base64UrlDecode(kidParts[1]));
            Assert.Equal("FlowAPI", kidPayloadDoc.RootElement.GetProperty("aud").GetString());

            // 4. API 401/403 rejection surfaces exact API reason (e.g. disabled AD group)
            nextStatus = HttpStatusCode.Unauthorized;
            var ssoRejected = await winSsoProvider.AuthenticateAsync(new AuthRequest());
            Assert.False(ssoRejected.Succeeded);
            Assert.Contains("Revoked", ssoRejected.ErrorMessage);
        }
        finally
        {
            Environment.SetEnvironmentVariable(AppConfig.EnvUiSsoPrivateKey, origSsoKey);
            Environment.SetEnvironmentVariable("AD_DOMAIN", origDom);
            Environment.SetEnvironmentVariable("AD_REALM", origRealm);
            Environment.SetEnvironmentVariable("FLOW_WINDOWS_USER", origWinUser);
        }
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }

    [Theory]
    [InlineData("EXAMPLE\\USER1", "EXAMPLE\\USER1", true)]
    [InlineData("USER1", "EXAMPLE\\USER1", true)]
    [InlineData("OTHER\\USER1", "EXAMPLE\\USER1", false)]
    [InlineData("USER1@example.com", "EXAMPLE\\USER1", false)]
    [InlineData("", "EXAMPLE\\USER1", false)]
    [InlineData("EXAMPLE\\USER1", "", false)]
    public void IsSameWindowsAccount_ValidatesAccountMatching(string candidate, string ambient, bool expected)
    {
        Assert.Equal(expected, WindowsIntegratedUiAuthProvider.IsSameWindowsAccount(candidate, ambient));
    }

    [Theory]
    [InlineData("CN=ETL_Admins,OU=Groups,DC=example,DC=com", "ETL_Admins")]
    [InlineData("OU=Groups, cn=Flow_Runners ,DC=example,DC=com", "Flow_Runners")]
    [InlineData("OU=Groups,DC=example,DC=com", "")]
    [InlineData("   ", "")]
    public void ExtractCnFromDn_ParsesCommonName(string dn, string expected)
    {
        Assert.Equal(expected, WindowsIntegratedUiAuthProvider.ExtractCnFromDn(dn));
    }

    [Fact]
    public void EscapeLdapFilterValue_EscapesSpecialCharacters()
    {
        var escaped = WindowsIntegratedUiAuthProvider.EscapeLdapFilterValue(@"a\b*c(d)e" + '\0');
        Assert.Equal(@"a\5cb\2ac\28d\29e\00", escaped);
    }

    [Fact]
    public async Task UiAuthenticationService_RefreshPermissions_HandlesInactiveLogout_EffectivePerms_AndPrincipalMatching()
    {
        bool userActive = true;
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/api/v1/users")
            {
                return FakeHttpMessageHandler.JsonResponse($$"""
                {
                  "users": [
                    {"username":"OTHERDOM\\alice","permission":"all","is_active":true},
                    {"username":"alice","permission":"write","is_active":{{(userActive ? "true" : "false")}},"groups":["team_a"]}
                  ]
                }
                """);
            }
            if (path == "/api/v1/permissions/effective")
            {
                return FakeHttpMessageHandler.JsonResponse("""
                {
                  "username":"CORP\\alice",
                  "global_permission":"write,template-viewer",
                  "strict_acl":false,
                  "groups":["team_b"],
                  "can_write_templates":true,
                  "can_view_all_templates":true,
                  "can_manage_all_templates":false,
                  "pipelines":[]
                }
                """);
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var apiClient = CreateApiClient(handler);
        var provider = new FakeUiAuthProvider
        {
            Handler = _ => Task.FromResult(AuthResult.Success(new AppUser
            {
                Username = "alice@corp.com",
                ApiPermission = "read-only",
                CanRead = true,
                IsActive = true,
                AuthProvider = "ApiBasic"
            }, "ApiBasic"))
        };
        var auth = new UiAuthenticationService([provider], apiClient);

        await auth.RefreshCurrentUserPermissionsAsync();
        Assert.False(auth.IsAuthenticated);

        var login = await auth.LoginAsync("alice@corp.com", "pw");
        Assert.True(login.Succeeded);

        var already = await auth.TryAutoLoginAsync();
        Assert.True(already.Succeeded);

        await auth.RefreshCurrentUserPermissionsAsync();
        Assert.True(auth.CurrentUser!.CanViewAllTemplates);
        Assert.Contains("team_a", auth.CurrentUser.Groups);
        Assert.Contains("team_b", auth.CurrentUser.Groups);

        userActive = false;
        await auth.RefreshCurrentUserPermissionsAsync();
        Assert.False(auth.IsAuthenticated);
    }

    [Fact]
    public void AppConfig_ResolvesUrls_Schemes_NegotiateSso_And_MtlsHandler()
    {
        var origUrl = Environment.GetEnvironmentVariable(AppConfig.EnvApiUrl);
        var origHost = Environment.GetEnvironmentVariable(AppConfig.EnvApiHost);
        var origPort = Environment.GetEnvironmentVariable(AppConfig.EnvApiPort);
        var origScheme = Environment.GetEnvironmentVariable(AppConfig.EnvUiScheme);
        var origNeg = Environment.GetEnvironmentVariable(AppConfig.EnvUiNegotiateSso);
        var origCa = Environment.GetEnvironmentVariable(AppConfig.EnvApiCaCertPath);
        var origCliCert = Environment.GetEnvironmentVariable(AppConfig.EnvApiClientCertPath);
        var origCliKey = Environment.GetEnvironmentVariable(AppConfig.EnvApiClientKeyPath);

        var resolveUrlMethod = typeof(AppConfig).GetMethod("ResolveApiBaseUrl", BindingFlags.Static | BindingFlags.NonPublic)!;
        var resolveSchemeMethod = typeof(AppConfig).GetMethod("ResolveUiScheme", BindingFlags.Static | BindingFlags.NonPublic)!;

        var tempDir = Path.Combine(Path.GetTempPath(), "flowui-mtls-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            Environment.SetEnvironmentVariable(AppConfig.EnvApiUrl, "http://api.local:9000/");
            Assert.Equal("http://api.local:9000", (string)resolveUrlMethod.Invoke(null, null)!);

            Environment.SetEnvironmentVariable(AppConfig.EnvApiUrl, null);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiHost, "myhost");
            Environment.SetEnvironmentVariable(AppConfig.EnvApiPort, "8085");
            Assert.Equal("http://myhost:8085", (string)resolveUrlMethod.Invoke(null, null)!);

            Environment.SetEnvironmentVariable(AppConfig.EnvApiHost, "https://securehost/");
            Environment.SetEnvironmentVariable(AppConfig.EnvApiPort, "");
            Assert.Equal("https://securehost", (string)resolveUrlMethod.Invoke(null, null)!);

            Environment.SetEnvironmentVariable(AppConfig.EnvUiScheme, "http");
            Assert.Equal("http", (string)resolveSchemeMethod.Invoke(null, null)!);

            Environment.SetEnvironmentVariable(AppConfig.EnvUiScheme, "https");
            Assert.Equal("https", (string)resolveSchemeMethod.Invoke(null, null)!);

            Environment.SetEnvironmentVariable(AppConfig.EnvUiNegotiateSso, "false");
            Assert.False(AppConfig.NegotiateSsoEnabled);
            Environment.SetEnvironmentVariable(AppConfig.EnvUiNegotiateSso, "true");
            Assert.True(AppConfig.NegotiateSsoEnabled);

            var crypto = new FlowCryptoService();
            var (privPem, certPem, _) = crypto.GenerateSelfSignedCertLocal("flowui-client");
            var caPath = Path.Combine(tempDir, "ca.pem");
            var certPath = Path.Combine(tempDir, "client.pem");
            var keyPath = Path.Combine(tempDir, "client.key");
            File.WriteAllText(caPath, certPem);
            File.WriteAllText(certPath, certPem);
            File.WriteAllText(keyPath, privPem);

            Environment.SetEnvironmentVariable(AppConfig.EnvApiCaCertPath, caPath);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiClientCertPath, certPath);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiClientKeyPath, keyPath);

            using var handler = AppConfig.CreateApiHttpMessageHandler();
            Assert.NotNull(handler.SslOptions.ClientCertificates);
            Assert.Single(handler.SslOptions.ClientCertificates);
            Assert.NotNull(handler.SslOptions.RemoteCertificateValidationCallback);
        }
        finally
        {
            Environment.SetEnvironmentVariable(AppConfig.EnvApiUrl, origUrl);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiHost, origHost);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiPort, origPort);
            Environment.SetEnvironmentVariable(AppConfig.EnvUiScheme, origScheme);
            Environment.SetEnvironmentVariable(AppConfig.EnvUiNegotiateSso, origNeg);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiCaCertPath, origCa);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiClientCertPath, origCliCert);
            Environment.SetEnvironmentVariable(AppConfig.EnvApiClientKeyPath, origCliKey);
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private sealed class ConfigurableHttpClientFactory : IHttpClientFactory
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public ConfigurableHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        public HttpClient CreateClient(string name) =>
            new(new FakeHttpMessageHandler(_responder))
            {
                BaseAddress = new Uri("http://localhost:8080/")
            };
    }
}
