using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FlowUI.Config;
using FlowUI.Models;

namespace FlowUI.Services.Auth;

/// <summary>
/// Windows / Active Directory authentication provider.
/// Supports:
///   1. Passwordless Browser Windows SSO via ASP.NET Core HTTP Negotiate (Kerberos SPNEGO / NTLM),
///      exchanging a short-lived ES256-signed assertion with FlowAPI (/api/v1/auth/sso-exchange).
///   2. Interactive Active Directory credentials (DOMAIN\user or user@domain + password) validated
///      authoritatively by FlowAPI (/api/v1/auth/login), returning a short-lived Bearer JWT.
/// Never falls back to the FlowUI server process account for unauthenticated remote web requests.
/// </summary>
public class WindowsIntegratedUiAuthProvider : IUiAuthProvider
{
    protected readonly FlowApiClient _apiClient;
    protected readonly FlowInsightsClient? _insightsClient;
    protected readonly IHttpContextAccessor _httpContextAccessor;

    public WindowsIntegratedUiAuthProvider(
        FlowApiClient apiClient,
        IHttpContextAccessor httpContextAccessor)
        : this(apiClient, null, httpContextAccessor)
    {
    }

    public WindowsIntegratedUiAuthProvider(
        FlowApiClient apiClient,
        FlowInsightsClient? insightsClient,
        IHttpContextAccessor httpContextAccessor)
    {
        _apiClient = apiClient;
        _insightsClient = insightsClient;
        _httpContextAccessor = httpContextAccessor;
    }

    public virtual string ProviderName => "Windows";
    public virtual string DisplayName => "Windows Integrated SSO / Active Directory";
    public virtual string Description => "Authenticates via Browser Windows SSO (HTTP Negotiate) or Active Directory credentials, with authoritative user/group validation at FlowAPI.";
    public virtual bool SupportsAutoLogin => true;

    public async Task<AuthResult> AuthenticateAsync(AuthRequest request, CancellationToken ct = default)
    {
        bool requiresPassword = !SupportsAutoLogin;
        var trimmedUser = request.Username?.Trim() ?? string.Empty;

        if (requiresPassword)
        {
            if (string.IsNullOrWhiteSpace(trimmedUser))
            {
                return AuthResult.Fail("Windows username (e.g. DOMAIN\\user or user@domain.com) is required.", ProviderName);
            }
            if (string.IsNullOrEmpty(request.Password))
            {
                return AuthResult.Fail("Windows password is required.", ProviderName);
            }
        }

        // Path A: Interactive Active Directory credentials -> validated authoritatively by FlowAPI (/api/v1/auth/login)
        if (requiresPassword || !string.IsNullOrEmpty(request.Password))
        {
            if (string.IsNullOrWhiteSpace(trimmedUser))
            {
                trimmedUser = GetAuthenticatedBrowserIdentity(_httpContextAccessor.HttpContext);
            }
            if (string.IsNullOrWhiteSpace(trimmedUser))
            {
                return AuthResult.Fail("Windows username (e.g. DOMAIN\\user or user@domain.com) is required.", ProviderName);
            }

            var (loginOk, tokenDto, _, loginErr) = await _apiClient.LoginWithCredentialsAsync(trimmedUser, request.Password, "ad", ct);
            if (!loginOk || tokenDto is null)
            {
                _apiClient.ClearAuth();
                _insightsClient?.SetBearerToken(null);
                return AuthResult.Fail(loginErr ?? "Active Directory authentication failed at FlowAPI.", ProviderName);
            }

            return await BuildMappedUserResultAsync(tokenDto, ct);
        }

        // Path B: Passwordless Browser Windows SSO -> strictly requires an authenticated HttpContext principal (/auth/negotiate)
        var browserPrincipal = GetAuthenticatedBrowserIdentity(_httpContextAccessor.HttpContext);
        if (string.IsNullOrWhiteSpace(browserPrincipal))
        {
            if (!string.IsNullOrEmpty(trimmedUser))
            {
                return AuthResult.Fail(
                    $"A Windows password is required to sign in as '{trimmedUser}', or click 'Browser Windows SSO' to sign in via Kerberos/SPNEGO.",
                    ProviderName);
            }

            return AuthResult.Fail(
                "Browser Windows SSO session is not active. Click 'Browser Windows SSO' to authenticate via Kerberos/SPNEGO, or enter your AD username and password.",
                ProviderName);
        }

        if (!string.IsNullOrEmpty(trimmedUser) && !IsSameWindowsAccount(trimmedUser, browserPrincipal))
        {
            return AuthResult.Fail(
                $"A Windows password is required to sign in as a different account ('{trimmedUser}'). Leave the account blank to use '{browserPrincipal}', or enter the password.",
                ProviderName);
        }

        var rawPrivateKey = AppConfig.ResolveSsoPrivateKeyRaw();
        if (string.IsNullOrWhiteSpace(rawPrivateKey))
        {
            return AuthResult.Fail(
                "FLOW_UI_SSO_PRIVATE_KEY is not configured on FlowUI. Generate an SSO keypair with 'FlowAPI -gen-sso-keys' and configure FLOW_UI_SSO_PRIVATE_KEY (UI) and FLOW_UI_SSO_PUBLIC_KEY (API).",
                ProviderName);
        }

        string assertionJwt;
        try
        {
            assertionJwt = SignSsoAssertionJwt(browserPrincipal, rawPrivateKey, ttlSeconds: 30, keyId: AppConfig.ResolveSsoKeyId());
        }
        catch (Exception ex)
        {
            return AuthResult.Fail($"Failed signing FlowUI SSO assertion: {ex.Message}", ProviderName);
        }

        var (ssoOk, ssoDto, ssoErr) = await _apiClient.ExchangeSsoAssertionAsync(assertionJwt, ct);
        if (!ssoOk || ssoDto is null)
        {
            _apiClient.ClearAuth();
            _insightsClient?.SetBearerToken(null);
            return AuthResult.Fail(ssoErr ?? "FlowAPI rejected the Windows SSO assertion.", ProviderName);
        }

        return await BuildMappedUserResultAsync(ssoDto, ct);
    }

    private async Task<AuthResult> BuildMappedUserResultAsync(ApiAuthTokenResponseDto dto, CancellationToken ct)
    {
        // Both the AD-credentials path and the Negotiate SSO path end here; share the FlowAPI session JWT with Insights.
        DateTimeOffset? expiresAt = dto.ExpiresAt.HasValue
            ? new DateTimeOffset(DateTime.SpecifyKind(dto.ExpiresAt.Value, DateTimeKind.Utc))
            : null;
        _insightsClient?.SetBearerToken(dto.Token, expiresAt);

        var perm = string.IsNullOrWhiteSpace(dto.Permission) ? "scoped" : dto.Permission;
        var mappedUser = FlowApiClient.MapApiPermissionToUser(
            dto.AuthenticatedAs,
            perm,
            ProviderName,
            $"{DisplayName} ({dto.AuthenticatedAs}) — API permission: {perm}",
            isActive: true,
            groups: dto.Groups);

        if (!mappedUser.IsAdmin)
        {
            try
            {
                var eff = await _apiClient.GetEffectivePermissionsAsync(ct: ct);
                FlowApiClient.ApplyEffectivePermissions(mappedUser, eff);
            }
            catch
            {
                // Ignore if /api/v1/permissions/effective is unavailable
            }
        }

        return AuthResult.Success(mappedUser, ProviderName);
    }

    /// <summary>
    /// Returns the normalized Active Directory identity authenticated on the current HTTP request via Negotiate/Cookie SSO,
    /// or empty string when unauthenticated (never falls back to the server process OS identity).
    /// </summary>
    public static string GetAuthenticatedBrowserIdentity(HttpContext? httpContext)
    {
        if (httpContext?.User?.Identity is { IsAuthenticated: true } httpId &&
            !string.IsNullOrWhiteSpace(httpId.Name))
        {
            return NormalizeKerberosPrincipal(httpId.Name);
        }
        return string.Empty;
    }

    /// <summary>
    /// Signs a short-lived single-use ES256/ES384 JWS assertion (RFC 7518 IEEE P1363 signature format)
    /// verified by FlowAPI (/api/v1/auth/sso-exchange) using FLOW_UI_SSO_PUBLIC_KEY or FLOW_UI_SSO_PUBLIC_KEYS.
    /// </summary>
    public static string SignSsoAssertionJwt(string principal, string privateKeyPemOrBase64, int ttlSeconds = 30, string? keyId = null)
    {
        if (string.IsNullOrWhiteSpace(principal))
        {
            throw new ArgumentException("Principal cannot be empty.", nameof(principal));
        }
        if (string.IsNullOrWhiteSpace(privateKeyPemOrBase64))
        {
            throw new ArgumentException("SSO private key cannot be empty.", nameof(privateKeyPemOrBase64));
        }

        var pemText = DecodePemOrBase64(privateKeyPemOrBase64);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pemText);

        var isP384 = ecdsa.KeySize == 384;
        var alg = isP384 ? "ES384" : "ES256";
        var hashAlg = isP384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var effectiveTtl = Math.Clamp(ttlSeconds, 5, 120);

        var trimmedKid = keyId?.Trim();
        var headerBytes = string.IsNullOrEmpty(trimmedKid)
            ? JsonSerializer.SerializeToUtf8Bytes(new
            {
                alg,
                typ = "JWT"
            })
            : JsonSerializer.SerializeToUtf8Bytes(new
            {
                alg,
                typ = "JWT",
                kid = trimmedKid
            });
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            iss = "flowUI",
            aud = "FlowAPI",
            sub = principal.Trim(),
            jti = Guid.NewGuid().ToString("N"),
            iat = now,
            nbf = now - 5,
            exp = now + effectiveTtl
        });

        var signingInput = $"{Base64UrlEncode(headerBytes)}.{Base64UrlEncode(payloadBytes)}";
        var sigBytes = ecdsa.SignData(
            Encoding.ASCII.GetBytes(signingInput),
            hashAlg,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return $"{signingInput}.{Base64UrlEncode(sigBytes)}";
    }

    private static string DecodePemOrBase64(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            return trimmed.Replace("\\n", "\n", StringComparison.Ordinal);
        }
        var decoded = Convert.FromBase64String(trimmed);
        return Encoding.UTF8.GetString(decoded);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static bool IsSameWindowsAccount(string candidate, string ambient)
    {
        var a = candidate.Trim();
        var b = ambient.Trim();
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b))
        {
            return false;
        }
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (!a.Contains('\\') && !a.Contains('@'))
        {
            var slashIdx = b.LastIndexOf('\\');
            if (slashIdx >= 0 && slashIdx + 1 < b.Length)
            {
                return string.Equals(a, b[(slashIdx + 1)..], StringComparison.OrdinalIgnoreCase);
            }
        }
        return false;
    }

    internal static string ExtractCnFromDn(string dn)
    {
        if (string.IsNullOrWhiteSpace(dn)) return string.Empty;
        foreach (var part in dn.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[3..].Trim();
            }
        }
        return string.Empty;
    }

    internal static string EscapeLdapFilterValue(string value) =>
        value
            .Replace("\\", "\\5c", StringComparison.Ordinal)
            .Replace("*", "\\2a", StringComparison.Ordinal)
            .Replace("(", "\\28", StringComparison.Ordinal)
            .Replace(")", "\\29", StringComparison.Ordinal)
            .Replace("\0", "\\00", StringComparison.Ordinal);

    /// <summary>
    /// Converts a Kerberos UPN principal (e.g. "USER1@EXAMPLE.COM") produced by Negotiate/SPNEGO
    /// into canonical NetBIOS "DOMAIN\user" format ("EXAMPLE\USER1") when AD_DOMAIN is configured.
    /// </summary>
    internal static string NormalizeKerberosPrincipal(string rawName)
    {
        var trimmed = rawName?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('\\'))
        {
            return trimmed;
        }
        var atIdx = trimmed.IndexOf('@');
        if (atIdx > 0 && atIdx + 1 < trimmed.Length)
        {
            var userPart = trimmed[..atIdx].Trim();
            var realmPart = trimmed[(atIdx + 1)..].Trim();
            var configuredDomain = Environment.GetEnvironmentVariable("AD_DOMAIN")?.Trim()
                ?? Environment.GetEnvironmentVariable("HOST_USERDOMAIN")?.Trim();
            var configuredRealm = Environment.GetEnvironmentVariable("AD_REALM")?.Trim();

            if (!string.IsNullOrWhiteSpace(configuredDomain) &&
                (string.IsNullOrWhiteSpace(configuredRealm) ||
                 string.Equals(realmPart, configuredRealm, StringComparison.OrdinalIgnoreCase)))
            {
                return $"{configuredDomain}\\{userPart}";
            }
            var firstLabel = realmPart.Split('.')[0];
            if (!string.IsNullOrWhiteSpace(firstLabel))
            {
                return $"{firstLabel.ToUpperInvariant()}\\{userPart}";
            }
        }
        return trimmed;
    }

    [SupportedOSPlatform("windows")]
    internal static void ExtractWindowsGroups(WindowsIdentity identity, HashSet<string> groups)
    {
        if (identity.Groups is null) return;
        foreach (var sid in identity.Groups)
        {
            try
            {
                var ntAccount = sid.Translate(typeof(NTAccount))?.Value;
                if (!string.IsNullOrWhiteSpace(ntAccount))
                {
                    var trimmedGroup = ntAccount.Trim();
                    groups.Add(trimmedGroup);

                    var slashIdx = trimmedGroup.LastIndexOf('\\');
                    if (slashIdx >= 0 && slashIdx + 1 < trimmedGroup.Length)
                    {
                        groups.Add(trimmedGroup[(slashIdx + 1)..]);
                    }
                }
            }
            catch
            {
                // Ignore untranslatable SIDs
            }
        }
    }
}

/// <summary>
/// Interactive Windows / Active Directory Credentials provider (DOMAIN\user or user@domain + password).
/// Prompts explicitly for an Active Directory username and password, validating credentials and nested AD group
/// permissions authoritatively at FlowAPI (/api/v1/auth/login).
/// </summary>
public sealed class WindowsCredentialsUiAuthProvider : WindowsIntegratedUiAuthProvider
{
    public WindowsCredentialsUiAuthProvider(
        FlowApiClient apiClient,
        IHttpContextAccessor httpContextAccessor)
        : base(apiClient, null, httpContextAccessor)
    {
    }

    public WindowsCredentialsUiAuthProvider(
        FlowApiClient apiClient,
        FlowInsightsClient? insightsClient,
        IHttpContextAccessor httpContextAccessor)
        : base(apiClient, insightsClient, httpContextAccessor)
    {
    }

    public override string ProviderName => "WindowsCredentials";
    public override string DisplayName => "Windows / AD Credentials (DOMAIN\\User + Password)";
    public override string Description => "Validates Active Directory username (DOMAIN\\user or UPN) and password via FlowAPI and resolves nested AD group permissions.";
    public override bool SupportsAutoLogin => false;
}