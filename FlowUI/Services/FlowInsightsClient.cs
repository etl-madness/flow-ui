using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FlowUI.Config;
using FlowUI.Services.Auth;

namespace FlowUI.Services;

public sealed class FlowInsightsClient
{
    private readonly HttpClient _http;
    private readonly ILogger<FlowInsightsClient> _logger;
    private readonly AuthSessionStore? _sessionStore;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public FlowInsightsClient(HttpClient http, ILogger<FlowInsightsClient> logger, AuthSessionStore? sessionStore = null)
    {
        _http = http;
        _logger = logger;
        _sessionStore = sessionStore;
        if (_http.BaseAddress is null)
        {
            _http.BaseAddress = new Uri(AppConfig.InsightsBaseUrl.TrimEnd('/') + "/");
        }
    }

    public void SetBasicAuthCredentials(string username, string password)
    {
        if (_sessionStore is not null)
        {
            _http.DefaultRequestHeaders.Authorization = null;
            _sessionStore.SetBasicAuthCredentials(username, password);
            return;
        }
        var raw = $"{username.Trim()}:{password}";
        _http.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)));
    }

    public void SetBearerToken(string? token, DateTimeOffset? expiresAt = null)
    {
        if (_sessionStore is not null)
        {
            _http.DefaultRequestHeaders.Authorization = null;
            _sessionStore.SetBearerToken(token, expiresAt);
            return;
        }
        if (string.IsNullOrWhiteSpace(token))
        {
            _http.DefaultRequestHeaders.Authorization = null;
            return;
        }
        _http.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", token);
    }

    public async Task<List<DashboardRecord>> ListDashboardsAsync(CancellationToken cancellationToken = default)
    {
        using var response = await _http.GetAsync("api/v1/dashboards", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            await ThrowForApiErrorAsync(response);
        }
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var envelope = await JsonSerializer.DeserializeAsync<DashboardListEnvelope>(stream, JsonOptions, cancellationToken);
        return envelope?.Dashboards ?? [];
    }

    public async Task<DashboardRecord?> GetDashboardAsync(string dashboardId, CancellationToken cancellationToken = default)
    {
        using var response = await _http.GetAsync($"api/v1/dashboards/{Uri.EscapeDataString(dashboardId)}", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            await ThrowForApiErrorAsync(response);
        }
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await JsonSerializer.DeserializeAsync<DashboardRecord>(stream, JsonOptions, cancellationToken);
    }

    public async Task<DashboardRecord> CreateDashboardAsync(DashboardRecord dashboard, CancellationToken cancellationToken = default)
    {
        using var content = new StringContent(JsonSerializer.Serialize(dashboard, JsonOptions), Encoding.UTF8, "application/json");
        using var response = await _http.PostAsync("api/v1/dashboards", content, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            await ThrowForApiErrorAsync(response);
        }
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await JsonSerializer.DeserializeAsync<DashboardRecord>(stream, JsonOptions, cancellationToken)
            ?? throw new InvalidOperationException("The reporting API returned an invalid dashboard.");
    }

    private async Task ThrowForApiErrorAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        _logger.LogWarning("Flow Insights API returned {StatusCode}: {Body}", (int)response.StatusCode, body);
        throw new HttpRequestException($"Flow Insights API returned {(int)response.StatusCode}.", null, response.StatusCode);
    }
}

public sealed class DashboardListEnvelope
{
    public List<DashboardRecord> Dashboards { get; set; } = [];
}

public sealed class DashboardRecord
{
    public string DashboardId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string OwnerType { get; set; } = "user";
    public string OwnerId { get; set; } = "";
    public Dictionary<string, object?>? Layout { get; set; }
    public bool IsDeleted { get; set; }
    public List<DashboardWidgetRecord>? Widgets { get; set; }
}

public sealed class DashboardWidgetRecord
{
    public string WidgetId { get; set; } = "";
    public string DashboardId { get; set; } = "";
    public string Name { get; set; } = "";
    public string WidgetType { get; set; } = "";
    public string SourceId { get; set; } = "";
}
