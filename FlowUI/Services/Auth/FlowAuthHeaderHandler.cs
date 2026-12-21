using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using FlowUI.Models;

namespace FlowUI.Services.Auth;

/// <summary>
/// Shared DelegatingHandler for FlowApiClient and FlowInsightsClient that attaches the
/// circuit-scoped Authorization header from AuthSessionStore and transparently refreshes
/// expiring Bearer JWTs via FlowAPI POST /api/v1/auth/refresh.
/// </summary>
public sealed class FlowAuthHeaderHandler : DelegatingHandler
{
    private static readonly TimeSpan RefreshWindow = TimeSpan.FromMinutes(5);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly AuthSessionStore _sessionStore;
    private readonly Func<HttpClient> _refreshClientFactory;
    private readonly ILogger<FlowAuthHeaderHandler>? _logger;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    public FlowAuthHeaderHandler(
        AuthSessionStore sessionStore,
        IHttpClientFactory httpClientFactory,
        ILogger<FlowAuthHeaderHandler>? logger = null)
        : this(sessionStore, () => httpClientFactory.CreateClient("FlowApiRefresh"), logger)
    {
    }

    internal FlowAuthHeaderHandler(
        AuthSessionStore sessionStore,
        Func<HttpClient> refreshClientFactory,
        ILogger<FlowAuthHeaderHandler>? logger = null)
    {
        _sessionStore = sessionStore;
        _refreshClientFactory = refreshClientFactory;
        _logger = logger;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri?.AbsolutePath ?? string.Empty;
        var isAuthExchangeEndpoint =
            path.EndsWith("/api/v1/auth/login", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith("/api/v1/auth/sso-exchange", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith("/api/v1/auth/refresh", StringComparison.OrdinalIgnoreCase);

        if (!isAuthExchangeEndpoint && request.Headers.Authorization is null)
        {
            if (_sessionStore.NeedsRefresh(RefreshWindow))
            {
                await TryRefreshBearerTokenAsync(cancellationToken);
            }

            var header = _sessionStore.GetAuthorizationHeader();
            if (header is not null)
            {
                request.Headers.Authorization = header;
            }
        }

        var response = await base.SendAsync(request, cancellationToken);

        if (!isAuthExchangeEndpoint &&
            response.StatusCode == HttpStatusCode.Unauthorized &&
            _sessionStore.HasBearerToken &&
            CanSafelyRetry(request))
        {
            var priorToken = request.Headers.Authorization?.Parameter;
            if (await TryRefreshBearerTokenAsync(cancellationToken, priorToken))
            {
                var updatedHeader = _sessionStore.GetAuthorizationHeader();
                if (updatedHeader is not null)
                {
                    response.Dispose();
                    request.Headers.Authorization = updatedHeader;
                    return await base.SendAsync(request, cancellationToken);
                }
            }
        }

        return response;
    }

    private static bool CanSafelyRetry(HttpRequestMessage request) =>
        request.Content is null ||
        request.Method == HttpMethod.Get ||
        request.Method == HttpMethod.Head ||
        request.Method == HttpMethod.Delete;

    private async Task<bool> TryRefreshBearerTokenAsync(CancellationToken ct, string? failedToken = null)
    {
        await _refreshLock.WaitAsync(ct);
        try
        {
            var currentToken = _sessionStore.Token;
            if (!_sessionStore.HasBearerToken || string.IsNullOrWhiteSpace(currentToken))
            {
                return false;
            }

            // Another concurrent request already refreshed the token
            if (!string.IsNullOrWhiteSpace(failedToken) &&
                !string.Equals(currentToken, failedToken, StringComparison.Ordinal))
            {
                return true;
            }

            using var refreshClient = _refreshClientFactory();
            using var req = new HttpRequestMessage(HttpMethod.Post, "api/v1/auth/refresh");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", currentToken);

            using var resp = await refreshClient.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                if (resp.StatusCode == HttpStatusCode.Unauthorized)
                {
                    _sessionStore.Clear();
                }
                return false;
            }

            var body = await resp.Content.ReadAsStringAsync(ct);
            var dto = JsonSerializer.Deserialize<ApiAuthTokenResponseDto>(body, JsonOptions);
            if (dto is null || string.IsNullOrWhiteSpace(dto.Token))
            {
                return false;
            }

            DateTimeOffset? expiresAt = dto.ExpiresAt.HasValue
                ? new DateTimeOffset(DateTime.SpecifyKind(dto.ExpiresAt.Value, DateTimeKind.Utc))
                : null;
            _sessionStore.SetBearerToken(dto.Token, expiresAt);
            return true;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Bearer token refresh failed.");
            return false;
        }
        finally
        {
            _refreshLock.Release();
        }
    }
}
