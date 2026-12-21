using System.Net;
using System.Text;
using System.Text.Json;
using FlowUI.Services;
using FlowUI.Services.Auth;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace FlowUI.Tests;

public sealed class UnifiedBearerAuthTests
{
    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public List<HttpRequestMessage> Requests { get; } = [];

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(_responder(request));
        }
    }

    [Fact]
    public async Task SharedSessionStore_AttachesSameBearerToken_ToApiAndInsightsClients()
    {
        var store = new AuthSessionStore();
        store.SetBearerToken("shared-jwt-token", DateTimeOffset.UtcNow.AddHours(1));

        var apiStub = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"status":"healthy"}""", Encoding.UTF8, "application/json")
        });
        var insightsStub = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"dashboards":[]}""", Encoding.UTF8, "application/json")
        });

        var apiHandler = new FlowAuthHeaderHandler(store, () => new HttpClient(apiStub)) { InnerHandler = apiStub };
        var insightsHandler = new FlowAuthHeaderHandler(store, () => new HttpClient(apiStub)) { InnerHandler = insightsStub };

        using var apiHttp = new HttpClient(apiHandler) { BaseAddress = new Uri("http://localhost:8080/") };
        using var insightsHttp = new HttpClient(insightsHandler) { BaseAddress = new Uri("http://localhost:8081/") };

        var insightsClient = new FlowInsightsClient(insightsHttp, NullLogger<FlowInsightsClient>.Instance, store);
        var dashboards = await insightsClient.ListDashboardsAsync();

        Assert.Empty(dashboards);
        Assert.Single(insightsStub.Requests);
        Assert.Equal("Bearer", insightsStub.Requests[0].Headers.Authorization?.Scheme);
        Assert.Equal("shared-jwt-token", insightsStub.Requests[0].Headers.Authorization?.Parameter);

        using var apiResp = await apiHttp.GetAsync("api/v1/health");
        Assert.Equal(HttpStatusCode.OK, apiResp.StatusCode);
        Assert.Single(apiStub.Requests);
        Assert.Equal("Bearer", apiStub.Requests[0].Headers.Authorization?.Scheme);
        Assert.Equal("shared-jwt-token", apiStub.Requests[0].Headers.Authorization?.Parameter);
    }

    [Fact]
    public async Task FlowAuthHeaderHandler_ProactivelyRefreshesExpiringToken_BeforeInsightsCall()
    {
        var store = new AuthSessionStore();
        store.SetBearerToken("expiring-jwt", DateTimeOffset.UtcNow.AddMinutes(1));

        var refreshStub = new StubHttpMessageHandler(req =>
        {
            Assert.Equal("/api/v1/auth/refresh", req.RequestUri?.AbsolutePath);
            Assert.Equal("expiring-jwt", req.Headers.Authorization?.Parameter);
            var payload = JsonSerializer.Serialize(new
            {
                status = "ok",
                token = "refreshed-jwt",
                token_type = "Bearer",
                expires_at = DateTime.UtcNow.AddHours(1),
                authenticated_as = "alice",
                permission = "all"
            });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
        });

        var insightsStub = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"dashboards":[]}""", Encoding.UTF8, "application/json")
        });

        var handler = new FlowAuthHeaderHandler(
            store,
            () => new HttpClient(refreshStub) { BaseAddress = new Uri("http://localhost:8080/") })
        {
            InnerHandler = insightsStub
        };

        using var insightsHttp = new HttpClient(handler) { BaseAddress = new Uri("http://localhost:8081/") };
        var client = new FlowInsightsClient(insightsHttp, NullLogger<FlowInsightsClient>.Instance, store);
        await client.ListDashboardsAsync();

        Assert.Single(refreshStub.Requests);
        Assert.Single(insightsStub.Requests);
        Assert.Equal("refreshed-jwt", insightsStub.Requests[0].Headers.Authorization?.Parameter);
        Assert.Equal("refreshed-jwt", store.Token);
    }

    [Fact]
    public async Task FlowAuthHeaderHandler_RetriesOnceOn401_AfterRefresh()
    {
        var store = new AuthSessionStore();
        store.SetBearerToken("stale-jwt", DateTimeOffset.UtcNow.AddHours(1));

        var refreshStub = new StubHttpMessageHandler(_ =>
        {
            var payload = JsonSerializer.Serialize(new
            {
                status = "ok",
                token = "fresh-jwt",
                token_type = "Bearer",
                expires_at = DateTime.UtcNow.AddHours(1),
                authenticated_as = "alice",
                permission = "all"
            });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
        });

        var attempts = 0;
        var insightsStub = new StubHttpMessageHandler(req =>
        {
            attempts++;
            if (req.Headers.Authorization?.Parameter == "stale-jwt")
            {
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"dashboards":[]}""", Encoding.UTF8, "application/json")
            };
        });

        var handler = new FlowAuthHeaderHandler(
            store,
            () => new HttpClient(refreshStub) { BaseAddress = new Uri("http://localhost:8080/") })
        {
            InnerHandler = insightsStub
        };

        using var insightsHttp = new HttpClient(handler) { BaseAddress = new Uri("http://localhost:8081/") };
        var client = new FlowInsightsClient(insightsHttp, NullLogger<FlowInsightsClient>.Instance, store);
        var dashboards = await client.ListDashboardsAsync();

        Assert.Empty(dashboards);
        Assert.Equal(2, attempts);
        Assert.Equal("fresh-jwt", store.Token);
    }
}
