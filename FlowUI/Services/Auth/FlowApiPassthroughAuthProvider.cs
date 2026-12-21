using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FlowUI.Config;
using FlowUI.Models;

namespace FlowUI.Services.Auth;

/// <summary>
/// Authenticates UI users directly against FlowAPI local accounts via POST /api/v1/auth/login
/// (issuing a short-lived signed Bearer JWT), with graceful Basic Auth fallback for legacy servers.
/// </summary>
public sealed class FlowApiPassthroughAuthProvider : IUiAuthProvider
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly FlowApiClient _apiClient;
    private readonly FlowInsightsClient? _insightsClient;

    public FlowApiPassthroughAuthProvider(
        IHttpClientFactory httpClientFactory,
        FlowApiClient apiClient,
        FlowInsightsClient? insightsClient = null)
    {
        _httpClientFactory = httpClientFactory;
        _apiClient = apiClient;
        _insightsClient = insightsClient;
    }

    public string ProviderName => "ApiBasic";
    public string DisplayName => "FlowAPI Local Auth";
    public string Description => "Validates local username/password against FlowAPI (/api/v1/auth/login) and obtains a signed Bearer session token.";
    public bool SupportsAutoLogin => false;

    public async Task<AuthResult> AuthenticateAsync(AuthRequest request, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrEmpty(request.Password))
        {
            return AuthResult.Fail("Username and password are required for API Basic Auth.", ProviderName);
        }

        var username = request.Username.Trim();

        try
        {
            using var loginClient = _httpClientFactory.CreateClient("FlowApi");
            if (loginClient.BaseAddress is null && !string.IsNullOrWhiteSpace(AppConfig.ApiBaseUrl))
            {
                loginClient.BaseAddress = new Uri(AppConfig.ApiBaseUrl.TrimEnd('/') + "/");
            }
            loginClient.Timeout = TimeSpan.FromSeconds(15);

            var loginPayload = new { username, password = request.Password, provider = "local" };
            using var content = new StringContent(JsonSerializer.Serialize(loginPayload), Encoding.UTF8, "application/json");
            using var loginResp = await loginClient.PostAsync("/api/v1/auth/login", content, ct);

            if (loginResp.IsSuccessStatusCode)
            {
                var loginBody = await loginResp.Content.ReadAsStringAsync(ct);
                var dto = JsonSerializer.Deserialize<ApiAuthTokenResponseDto>(loginBody, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });

                if (dto is null || string.IsNullOrWhiteSpace(dto.Token) || string.IsNullOrWhiteSpace(dto.AuthenticatedAs) || string.IsNullOrWhiteSpace(dto.Permission))
                {
                    return AuthResult.Fail("Invalid username or password rejected by FlowAPI.", ProviderName);
                }

                DateTimeOffset? expiresAt = dto.ExpiresAt.HasValue
                    ? new DateTimeOffset(DateTime.SpecifyKind(dto.ExpiresAt.Value, DateTimeKind.Utc))
                    : null;
                _apiClient.SetBearerToken(dto.Token, expiresAt);
                _insightsClient?.SetBearerToken(dto.Token, expiresAt);
                return await BuildAuthenticatedUserResultAsync(dto.AuthenticatedAs, dto.Permission, dto.Groups, ct);
            }

            if (loginResp.StatusCode != HttpStatusCode.NotFound && loginResp.StatusCode != HttpStatusCode.MethodNotAllowed)
            {
                var errBody = await loginResp.Content.ReadAsStringAsync(ct);
                var errDetail = TryExtractError(errBody);
                var msg = string.IsNullOrWhiteSpace(errDetail)
                    ? $"FlowAPI rejected credentials (HTTP {(int)loginResp.StatusCode})."
                    : $"FlowAPI rejected credentials: {errDetail}";
                return AuthResult.Fail(msg, ProviderName);
            }

            // Legacy fallback when talking to an older FlowAPI instance without /api/v1/auth/login
            var rawCreds = $"{username}:{request.Password}";
            var base64Token = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCreds));
            loginClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", base64Token);
            using var response = await loginClient.GetAsync("/api/v1/health", ct);
            if (!response.IsSuccessStatusCode)
            {
                return AuthResult.Fail($"FlowAPI rejected credentials (HTTP {(int)response.StatusCode}).", ProviderName);
            }

            var body = await response.Content.ReadAsStringAsync(ct);
            string? apiPerm = null;
            string? authenticatedAs = null;
            var healthGroups = new List<string>();

            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("permission", out var permElem) && permElem.ValueKind == JsonValueKind.String)
                {
                    apiPerm = permElem.GetString();
                }
                if (doc.RootElement.TryGetProperty("authenticated_as", out var authElem) && authElem.ValueKind == JsonValueKind.String)
                {
                    authenticatedAs = authElem.GetString();
                }
                if (doc.RootElement.TryGetProperty("groups", out var grpElem) && grpElem.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in grpElem.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                        {
                            healthGroups.Add(item.GetString()!);
                        }
                    }
                }
            }
            catch
            {
                // Fallback if health response has no JSON permission field
            }

            if (string.IsNullOrWhiteSpace(authenticatedAs) || string.IsNullOrWhiteSpace(apiPerm))
            {
                return AuthResult.Fail("Invalid username or password rejected by FlowAPI.", ProviderName);
            }

            // Only propagate credentials to Insights once FlowAPI has accepted them (avoids stale creds on failed login).
            _apiClient.SetBasicAuthToken(base64Token);
            _insightsClient?.SetBasicAuthCredentials(username, request.Password);
            return await BuildAuthenticatedUserResultAsync(authenticatedAs, apiPerm, healthGroups, ct);
        }
        catch (Exception ex)
        {
            return AuthResult.Fail($"Could not reach FlowAPI at {AppConfig.ApiBaseUrl}: {ex.Message}", ProviderName);
        }
    }

    private async Task<AuthResult> BuildAuthenticatedUserResultAsync(
        string authenticatedAs,
        string apiPerm,
        IEnumerable<string>? groups,
        CancellationToken ct)
    {
        var apiUser = FlowApiClient.MapApiPermissionToUser(
            authenticatedAs,
            apiPerm,
            ProviderName,
            $"Authenticated via FlowAPI ({apiPerm})",
            isActive: true,
            groups: groups);

        if (!apiUser.IsAdmin)
        {
            try
            {
                var eff = await _apiClient.GetEffectivePermissionsAsync(ct: ct);
                FlowApiClient.ApplyEffectivePermissions(apiUser, eff);
            }
            catch
            {
                // Older FlowAPI instances or mocked tests may not implement /api/v1/permissions/effective
            }
        }

        return AuthResult.Success(apiUser, ProviderName);
    }

    private static string? TryExtractError(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
                return errProp.GetString();
            }
        }
        catch
        {
            // Ignore
        }
        return null;
    }
}