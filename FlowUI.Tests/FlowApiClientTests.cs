using System.Net;
using System.Text;
using FlowUI.Config;
using FlowUI.Models;
using FlowUI.Services;
using Microsoft.Extensions.Logging.Abstractions;

namespace FlowUI.Tests;

internal sealed class FakeHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _responder;

    public List<HttpRequestMessage> Requests { get; } = new();

    public FakeHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder)
    {
        _responder = responder;
    }

    public FakeHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> syncResponder)
    {
        _responder = (req, _) => Task.FromResult(syncResponder(req));
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        return _responder(request, cancellationToken);
    }

    public static HttpResponseMessage JsonResponse(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
}

public class FlowApiClientTests
{
    private static FlowApiClient CreateClient(FakeHttpMessageHandler handler, out HttpClient httpClient)
    {
        httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("http://localhost:8080")
        };
        return new FlowApiClient(httpClient, NullLogger<FlowApiClient>.Instance);
    }

    [Theory]
    [InlineData("all", true, true, true, true)]
    [InlineData("admin", true, true, true, true)]
    [InlineData("*", true, true, true, true)]
    [InlineData("write", false, true, true, true)]
    [InlineData("upload", false, true, false, false)]
    [InlineData("write-only", false, true, true, true)]
    [InlineData("upload-only", false, true, false, false)]
    [InlineData("read-write", false, true, true, true)]
    [InlineData("editor", false, true, true, true)]
    [InlineData("execution-only", false, false, false, true)]
    [InlineData("execute", false, false, false, true)]
    [InlineData("exec", false, false, false, true)]
    [InlineData("run", false, false, false, true)]
    [InlineData("read-only", false, false, false, false)]
    [InlineData(null, false, false, false, false)]
    public void MapApiPermissionToUser_MapsPermissionsCorrectly(
        string? apiPerm, bool expectedAdmin, bool expectedWrite, bool expectedDelete, bool expectedExec)
    {
        var user = FlowApiClient.MapApiPermissionToUser("alice", apiPerm, "ApiBasic", "Custom Desc", true);
        Assert.Equal("alice", user.Username);
        Assert.True(user.CanRead);
        Assert.Equal(expectedAdmin, user.IsAdmin);
        Assert.Equal(expectedWrite, user.CanCreate);
        Assert.Equal(expectedWrite, user.CanUpdate);
        Assert.Equal(expectedDelete, user.CanDelete);
        Assert.Equal(expectedExec, user.CanExecute);
        Assert.Equal("Custom Desc", user.Description);

        var defaultDescUser = FlowApiClient.MapApiPermissionToUser("alice", apiPerm, "ApiBasic");
        Assert.Contains("FlowAPI user", defaultDescUser.Description);
    }

    [Theory]
    [InlineData("\twrite,template-viewer", true, true, false)]
    [InlineData("read-only,template-viewer", false, true, false)]
    [InlineData("scoped,template-admin", true, true, true)]
    [InlineData("all", true, true, true)]
    [InlineData("write", true, false, false)]
    public void MapApiPermissionToUser_MapsTemplatePermissionsCorrectly(
        string apiPerm, bool expectedWriteTemplates, bool expectedViewAll, bool expectedManageAll)
    {
        var user = FlowApiClient.MapApiPermissionToUser(@"EXAMPLE\FUSER1", apiPerm, "Windows");
        Assert.Equal(expectedWriteTemplates, user.CanWriteTemplates);
        Assert.Equal(expectedViewAll, user.CanViewAllTemplates);
        Assert.Equal(expectedManageAll, user.CanManageAllTemplates);
    }

    [Fact]
    public void Constructor_And_AuthHeaders_WorkCorrectly()
    {
        var handler = new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}"));
        var httpNoBase = new HttpClient(handler);
        var clientAuto = new FlowApiClient(httpNoBase, NullLogger<FlowApiClient>.Instance);
        Assert.Equal(httpNoBase.BaseAddress?.ToString().TrimEnd('/') ?? AppConfig.ApiBaseUrl, clientAuto.BaseUrl);

        var client = CreateClient(handler, out var http);
        Assert.Equal("http://localhost:8080", client.BaseUrl);

        client.SetBasicAuthCredentials("bob", "secret");
        Assert.NotNull(http.DefaultRequestHeaders.Authorization);
        Assert.Equal("Basic", http.DefaultRequestHeaders.Authorization.Scheme);
        Assert.Equal(Convert.ToBase64String(Encoding.UTF8.GetBytes("bob:secret")),
            http.DefaultRequestHeaders.Authorization.Parameter);

        client.SetBasicAuthCredentials("   ", "secret");
        Assert.Null(http.DefaultRequestHeaders.Authorization);

        client.SetBasicAuthToken(null);
        Assert.Null(http.DefaultRequestHeaders.Authorization);

        client.SetBearerToken("jwt-token-xyz");
        Assert.NotNull(http.DefaultRequestHeaders.Authorization);
        Assert.Equal("Bearer", http.DefaultRequestHeaders.Authorization.Scheme);
        Assert.Equal("jwt-token-xyz", http.DefaultRequestHeaders.Authorization.Parameter);

        client.SetBearerToken("   ");
        Assert.Null(http.DefaultRequestHeaders.Authorization);

        client.SetSecureKeyHeader("my-key-123");
        Assert.True(http.DefaultRequestHeaders.Contains("X-Flow-Secure-Key"));
        client.SetSecureKeyHeader(null);
        Assert.False(http.DefaultRequestHeaders.Contains("X-Flow-Secure-Key"));

        client.ResetToDefaultAuth();
        if (string.IsNullOrWhiteSpace(AppConfig.ApiBasicAuthToken))
        {
            Assert.Null(http.DefaultRequestHeaders.Authorization);
        }
        else
        {
            Assert.Equal("Basic", http.DefaultRequestHeaders.Authorization?.Scheme);
            Assert.Equal(AppConfig.ApiBasicAuthToken, http.DefaultRequestHeaders.Authorization?.Parameter);
        }

        client.ClearAuth();
        Assert.Null(http.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public async Task CheckHealth_And_LenientJsonConverters_HandleAllTokenTypes()
    {
        int call = 0;
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.PathAndQuery;
            if (path == "/api/v1/health")
            {
                call++;
                if (call == 1)
                {
                    return FakeHttpMessageHandler.JsonResponse("""
                        {"status":"healthy","dialect":"sqlserver","db_user":"sa","authenticated_as":"admin","permission":"all"}
                        """);
                }
                if (call == 2)
                {
                    return FakeHttpMessageHandler.JsonResponse("""{"error":"unauthorized"}""", HttpStatusCode.Unauthorized);
                }
                throw new HttpRequestException("Network down");
            }
            if (path.StartsWith("/api/v1/artifacts/pipeline"))
            {
                // Exercise LenientStringConverter (null, string, int, double, true, false, object, array)
                // and LenientInt32Converter (null, int, double, valid string, invalid string)
                return FakeHttpMessageHandler.JsonResponse("""
                    [
                      {"id":null,"name":null,"type":123,"description":45.67,"content":true,"created_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-03T04:05:06Z"},
                      {"id":12.8,"name":"pipe_2","content":"<pipeline />"},
                      {"id":"not_an_int","name":"pipe_3","content":"<pipeline />"}
                    ]
                    """);
            }
            if (path.StartsWith("/api/v1/artifacts/config"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"unexpected_key":123}""");
            }
            return FakeHttpMessageHandler.JsonResponse("[]");
        });

        var client = CreateClient(handler, out _);

        var (online1, summary1) = await client.CheckHealthAsync();
        Assert.True(online1);
        Assert.Contains("healthy (sqlserver as sa)", summary1);

        var (online2, summary2) = await client.CheckHealthAsync();
        Assert.False(online2);
        Assert.Contains("HTTP 401", summary2);

        var (online3, summary3) = await client.CheckHealthAsync();
        Assert.False(online3);
        Assert.Contains("Network down", summary3);

        var list = await client.ListArtifactsAsync("pipeline", includeContent: false);
        Assert.Equal(3, list.Count);
        Assert.Equal(0, list[0].Id);
        Assert.True(string.IsNullOrEmpty(list[0].Name));
        Assert.Equal("123", list[0].Type);
        Assert.Equal("45.67", list[0].Description);
        Assert.Equal("true", list[0].Content);
        Assert.Equal(DateTime.Parse("2026-01-02T03:04:05Z").ToUniversalTime(), list[0].CreatedAt.ToUniversalTime());
        Assert.Equal(DateTime.Parse("2026-01-03T04:05:06Z").ToUniversalTime(), list[0].UpdatedAt.ToUniversalTime());
        Assert.Equal(12, list[1].Id);
        Assert.Equal(0, list[2].Id);

        var emptyWrapper = await client.ListArtifactsAsync("config");
        Assert.Empty(emptyWrapper);
    }

    [Fact]
    public async Task ArtifactCrud_GetById_GetByName_Upsert_Update_Delete_WorkAndHandleErrors()
    {
        var handler = new FakeHttpMessageHandler(req =>
        {
            var pathAndQuery = req.RequestUri!.PathAndQuery;

            if (req.Method == HttpMethod.Get && pathAndQuery.Contains("/id/1"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":1,"name":"p1","content":"<pipeline />"}""");
            }
            if (req.Method == HttpMethod.Get && pathAndQuery.Contains("/id/5"))
            {
                if (pathAndQuery.Contains("decrypt=true"))
                    return FakeHttpMessageHandler.JsonResponse("""{"error":"missing key"}""", HttpStatusCode.BadRequest);
                return FakeHttpMessageHandler.JsonResponse("""{"id":5,"name":"enc_pipe","content":"FLOWENC:v1:abc","encrypted":true}""");
            }
            if (req.Method == HttpMethod.Get && pathAndQuery.Contains("/id/999"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"not found"}""", HttpStatusCode.NotFound);
            }
            if (req.Method == HttpMethod.Get && pathAndQuery.Contains("/artifacts/pipeline/by_name"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":2,"name":"by_name","content":"<pipeline />"}""");
            }
            if (req.Method == HttpMethod.Post && pathAndQuery.StartsWith("/api/v1/artifacts/pipeline"))
            {
                if (pathAndQuery.Contains("secure_key=fail"))
                    return FakeHttpMessageHandler.JsonResponse("""{"error_message":"Upsert failed"}""", HttpStatusCode.BadRequest);
                return FakeHttpMessageHandler.JsonResponse("""{"id":10,"name":"saved","content":"<pipeline />"}""");
            }
            if (req.Method == HttpMethod.Put && pathAndQuery.StartsWith("/api/v1/artifacts/pipeline/id/10"))
            {
                return FakeHttpMessageHandler.JsonResponse("null");
            }
            if (req.Method == HttpMethod.Delete && pathAndQuery.Contains("/id/10"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"deleted":true}""");
            }
            if (req.Method == HttpMethod.Delete && pathAndQuery.Contains("/artifacts/pipeline/del_ok"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"deleted":true}""");
            }
            if (req.Method == HttpMethod.Delete)
            {
                var longBody = new string('x', 350);
                return new HttpResponseMessage(HttpStatusCode.InternalServerError)
                {
                    Content = new StringContent(longBody, Encoding.UTF8, "text/plain")
                };
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var client = CreateClient(handler, out _);

        var a1 = await client.GetArtifactByIdAsync("pipeline", 1, "secKey", true);
        Assert.NotNull(a1);
        Assert.Equal(1, a1.Id);

        var a5 = await client.GetArtifactByIdAsync("pipeline", 5);
        Assert.NotNull(a5);
        Assert.True(a5.Encrypted);

        var a999 = await client.GetArtifactByIdAsync("pipeline", 999);
        Assert.Null(a999);

        var byName = await client.GetArtifactByNameAsync("pipeline", "by_name", "secKey", false);
        Assert.NotNull(byName);
        Assert.Equal("by_name", byName.Name);

        var upserted = await client.UpsertArtifactAsync("pipeline", "saved", "desc", "<pipeline />", true, "sec");
        Assert.Equal(10, upserted.Id);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.UpsertArtifactAsync("pipeline", "saved", "desc", "<pipeline />", true, "fail"));

        var updatedFallback = await client.UpdateArtifactByIdAsync("pipeline", 10, "new desc", "<pipeline />", true, "sec");
        Assert.Equal(10, updatedFallback.Id);
        Assert.Equal("new desc", updatedFallback.Description);

        Assert.True(await client.DeleteArtifactByIdAsync("pipeline", 10));
        Assert.True(await client.DeleteArtifactByNameAsync("pipeline", "del_ok"));

        var delEx = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.DeleteArtifactByNameAsync("pipeline", "del_fail"));
        Assert.Equal(300, delEx.Message.Length);
    }

    [Fact]
    public async Task ExecutePipelineStreamAsync_HandlesSuccess_ImplicitDone_AndHttpError()
    {
        const string sseStream = """
            event: node
            data: {"node_id":"step_1","kind":"sql","status":"running","sequence":1}

            {"node_id":"step_1","kind":"sql","status":"succeeded","sequence":2,"rows_read":10}

            event: done
            data: {"type":"done","status":"COMPLETED","formatted_output":"All steps done"}
            """;

        int mode = 0;
        var handler = new FakeHttpMessageHandler(_ =>
        {
            mode++;
            if (mode == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(sseStream, Encoding.UTF8, "text/event-stream")
                };
            }
            if (mode == 2)
            {
                // Stream that ends without an explicit done frame + invalid JSON frame
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("data: {bad json}\n\ndata: {\"node_id\":\"s1\",\"status\":\"running\"}\n", Encoding.UTF8, "text/event-stream")
                };
            }
            return FakeHttpMessageHandler.JsonResponse("""{"error":"Stream failed"}""", HttpStatusCode.BadRequest);
        });

        var client = CreateClient(handler, out _);
        var nodeEvents = new List<ExecutionStreamNodeEvent>();
        ExecutionStreamNodeEvent? doneEvt = null;

        await client.ExecutePipelineStreamAsync(
            new ExecutePipelineRequest { PipelineName = "test_pipe" },
            evt => { nodeEvents.Add(evt); return Task.CompletedTask; },
            evt => { doneEvt = evt; return Task.CompletedTask; });

        Assert.Equal(2, nodeEvents.Count);
        Assert.NotNull(doneEvt);
        Assert.Equal("COMPLETED", doneEvt.Status);

        // Mode 2: implicit done when stream ends without done event
        doneEvt = null;
        await client.ExecutePipelineStreamAsync(
            new ExecutePipelineRequest { PipelineName = "test_pipe" },
            evt => { nodeEvents.Add(evt); return Task.CompletedTask; },
            evt => { doneEvt = evt; return Task.CompletedTask; });
        Assert.NotNull(doneEvt);
        Assert.Equal("COMPLETED", doneEvt.Status);

        // Mode 3: HTTP error
        doneEvt = null;
        await client.ExecutePipelineStreamAsync(
            new ExecutePipelineRequest { PipelineName = "test_pipe" },
            _ => Task.CompletedTask,
            evt => { doneEvt = evt; return Task.CompletedTask; });
        Assert.NotNull(doneEvt);
        Assert.Equal("FAILED", doneEvt.Status);
        Assert.Equal("Stream failed", doneEvt.ErrorMessage);
    }

    [Fact]
    public async Task Validate_ExecuteSync_Telemetry_DbTest_And_UserManagement_CoverAllBranches()
    {
        bool failMode = false;
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (failMode)
            {
                return path switch
                {
                    "/api/v1/validate" => FakeHttpMessageHandler.JsonResponse("", HttpStatusCode.BadRequest),
                    "/api/v1/execute" => new HttpResponseMessage(HttpStatusCode.InternalServerError)
                    {
                        Content = new StringContent("not-json-error", Encoding.UTF8, "text/plain")
                    },
                    "/api/v1/db/test" => FakeHttpMessageHandler.JsonResponse("""{"error":"Login failed"}""", HttpStatusCode.BadRequest),
                    "/api/v1/users" => FakeHttpMessageHandler.JsonResponse("""{"error":"Duplicate user"}""", HttpStatusCode.BadRequest),
                    _ when path.StartsWith("/api/v1/users/") => FakeHttpMessageHandler.JsonResponse("""{"error":"Cannot delete admin"}""", HttpStatusCode.Forbidden),
                    _ => FakeHttpMessageHandler.JsonResponse("{}", HttpStatusCode.BadRequest)
                };
            }

            return path switch
            {
                "/api/v1/validate" => FakeHttpMessageHandler.JsonResponse("""{"status":"","formatted_output":""}"""),
                "/api/v1/execute" => FakeHttpMessageHandler.JsonResponse("""{"run_id":"run-1","status":"SUCCESS","duration_ms":45.5}"""),
                "/api/v1/runs" => FakeHttpMessageHandler.JsonResponse("""{"runs":[{"run_id":"run-1","status":"SUCCESS","duration_ms":null},{"run_id":"run-2","duration_ms":"bad_long"}]}"""),
                "/api/v1/events" => FakeHttpMessageHandler.JsonResponse("""{"events":[{"id":"1","run_id":"run-1","node_id":"s1","rows_read":"100"}]}"""),
                "/api/v1/audit" => FakeHttpMessageHandler.JsonResponse("""{"api_events":[{"event_id":"9","http_method":"POST"}]}"""),
                "/api/v1/db/test" => FakeHttpMessageHandler.JsonResponse("""{"connected":true,"dialect":"sqlserver","spid":55}"""),
                "/api/v1/users" => req.Method == HttpMethod.Get
                    ? FakeHttpMessageHandler.JsonResponse("""{"users":[{"username":"admin","permission":"all","is_active":true}]}""")
                    : FakeHttpMessageHandler.JsonResponse("""{"username":"new_user","permission":"write","is_active":true}"""),
                _ when path.StartsWith("/api/v1/users/") => FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                _ => FakeHttpMessageHandler.JsonResponse("{}", HttpStatusCode.OK)
            };
        });

        var client = CreateClient(handler, out _);

        var (valid, msg) = await client.ValidatePipelineXmlAsync("<pipeline />");
        Assert.True(valid);
        Assert.Contains("valid", msg);

        var execRes = await client.ExecutePipelineSyncAsync(new ExecutePipelineRequest { PipelineXml = "<pipeline />" });
        Assert.Equal("run-1", execRes.RunId);
        Assert.Equal(45L, execRes.DurationMs);

        var runs = await client.GetPipelineRunsAsync("SUCCESS");
        Assert.Equal(2, runs.Count);

        var events = await client.GetPipelineEventsAsync("run-1");
        Assert.Single(events);
        Assert.Equal(100L, events[0].RowsRead);

        var audits = await client.GetApiAuditLogsAsync(100, "200");
        Assert.Single(audits);

        var ping = await client.TestDatabaseViaApiAsync("Server=localhost;");
        Assert.True(ping.Connected);

        var users = await client.GetApiUsersAsync();
        Assert.Single(users);

        var upserted = await client.UpsertApiUserAsync("new_user", "pw", "write", "desc");
        Assert.NotNull(upserted);

        await client.DeleteApiUserAsync("new_user");

        // Now test failure branches
        failMode = true;
        var (validFail, msgFail) = await client.ValidatePipelineXmlAsync("<pipeline />");
        Assert.False(validFail);
        Assert.Contains("Validation failed", msgFail);

        var execFail = await client.ExecutePipelineSyncAsync(new ExecutePipelineRequest { PipelineXml = "<pipeline />" });
        Assert.Equal("FAILED", execFail.Status);
        Assert.Equal("not-json-error", execFail.ErrorMessage);

        var pingFail = await client.TestDatabaseViaApiAsync("Server=bad;");
        Assert.False(pingFail.Connected);
        Assert.Equal("Login failed", pingFail.Error);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.UpsertApiUserAsync("dup", "pw", "write", "desc"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.DeleteApiUserAsync("admin"));

        // Test exception in TestDatabaseViaApiAsync
        var throwClient = CreateClient(new FakeHttpMessageHandler(_ => throw new HttpRequestException("Socket closed")), out _);
        var pingEx = await throwClient.TestDatabaseViaApiAsync();
        Assert.False(pingEx.Connected);
        Assert.Contains("Socket closed", pingEx.Error);
    }

    [Fact]
    public async Task CryptoApiEndpoints_Keygen_Sign_Verify_Encrypt_Decrypt_CoverAllBranches()
    {
        int verifyMode = 0;
        bool failCrypto = false;

        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (failCrypto)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"Crypto API error"}""", HttpStatusCode.BadRequest);
            }

            return path switch
            {
                "/api/v1/crypto/keygen" => FakeHttpMessageHandler.JsonResponse("""{"algorithm":"ECDSA-P256","public_key_pem":"PUB","private_key_pem":"PRIV"}"""),
                "/api/v1/crypto/sign" => FakeHttpMessageHandler.JsonResponse("""{"signed_envelope":"FLOWSIGNED:v1:env","signature_base64":"SIG"}"""),
                "/api/v1/crypto/verify" => (++verifyMode) switch
                {
                    1 => FakeHttpMessageHandler.JsonResponse("""{"verified":true,"key_fingerprint":"SHA256:abc"}"""),
                    2 => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("", Encoding.UTF8, "text/plain") },
                    _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("", Encoding.UTF8, "text/plain") }
                },
                "/api/v1/crypto/encrypt" => FakeHttpMessageHandler.JsonResponse("""{"encrypted_payload":"FLOWENC:v1:xyz"}"""),
                "/api/v1/crypto/decrypt" => FakeHttpMessageHandler.JsonResponse("""{"decrypted_payload":"<pipeline />"}"""),
                _ => FakeHttpMessageHandler.JsonResponse("{}")
            };
        });

        var client = CreateClient(handler, out _);

        var keygen = await client.CryptoKeygenAsync(new CryptoKeygenRequest());
        Assert.NotNull(keygen);
        Assert.Equal("PUB", keygen.PublicKeyPem);

        var signed = await client.CryptoSignAsync(new CryptoSignRequest { Payload = "<pipeline />" });
        Assert.NotNull(signed);
        Assert.Equal("FLOWSIGNED:v1:env", signed.SignedEnvelope);

        var v1 = await client.CryptoVerifyAsync(new CryptoVerifyRequest { Payload = "FLOWSIGNED:v1:env" });
        Assert.NotNull(v1);
        Assert.True(v1.Verified);

        var v2 = await client.CryptoVerifyAsync(new CryptoVerifyRequest { Payload = "bad" });
        Assert.NotNull(v2);
        Assert.False(v2.Verified);

        var v3 = await client.CryptoVerifyAsync(new CryptoVerifyRequest { Payload = "empty_200" });
        Assert.NotNull(v3);
        Assert.True(v3.Verified);

        var enc = await client.CryptoEncryptViaApiAsync("<pipeline />", "sec");
        Assert.Equal("FLOWENC:v1:xyz", enc);

        var dec = await client.CryptoDecryptViaApiAsync("FLOWENC:v1:xyz", "sec");
        Assert.Equal("<pipeline />", dec);

        failCrypto = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.CryptoKeygenAsync(new CryptoKeygenRequest()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.CryptoSignAsync(new CryptoSignRequest()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.CryptoEncryptViaApiAsync("a"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.CryptoDecryptViaApiAsync("b"));
    }

    [Fact]
    public async Task LoginWithCredentials_ExchangeSsoAssertion_And_LogoutFromApi_ManageBearerToken()
    {
        bool logoutCalled = false;
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/api/v1/auth/login")
            {
                return FakeHttpMessageHandler.JsonResponse("""
                    {"status":"ok","token":"jwt-ad-123","token_type":"Bearer","authenticated_as":"CORP\\alice","permission":"write","groups":["CORP\\ETL_Devs"],"auth_source":"ad"}
                    """);
            }
            if (path == "/api/v1/auth/sso-exchange")
            {
                return FakeHttpMessageHandler.JsonResponse("""
                    {"status":"ok","token":"jwt-sso-456","token_type":"Bearer","authenticated_as":"CORP\\dana","permission":"all","groups":["CORP\\ETL_Admins"],"auth_source":"ad"}
                    """);
            }
            if (path == "/api/v1/auth/logout")
            {
                logoutCalled = req.Headers.Authorization?.Scheme == "Bearer";
                return FakeHttpMessageHandler.JsonResponse("""{"status":"logged_out"}""");
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var client = CreateClient(handler, out var http);

        var (loginOk, loginDto, _, loginErr) = await client.LoginWithCredentialsAsync("CORP\\alice", "secretPw", "ad");
        Assert.True(loginOk);
        Assert.Null(loginErr);
        Assert.Equal("CORP\\alice", loginDto?.AuthenticatedAs);
        Assert.Equal("Bearer", http.DefaultRequestHeaders.Authorization?.Scheme);
        Assert.Equal("jwt-ad-123", http.DefaultRequestHeaders.Authorization?.Parameter);
        Assert.False(http.DefaultRequestHeaders.Contains("X-Flow-Windows-User"));
        Assert.False(http.DefaultRequestHeaders.Contains("X-Flow-Windows-Groups"));

        var (ssoOk, ssoDto, ssoErr) = await client.ExchangeSsoAssertionAsync("signed.es256.assertion");
        Assert.True(ssoOk);
        Assert.Null(ssoErr);
        Assert.Equal("CORP\\dana", ssoDto?.AuthenticatedAs);
        Assert.Equal("jwt-sso-456", http.DefaultRequestHeaders.Authorization?.Parameter);

        await client.LogoutFromApiAsync();
        Assert.True(logoutCalled);
        Assert.Null(http.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public void SetBasicAuthToken_ReplacesBearerAuthorization()
    {
        var client = CreateClient(new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}")), out var http);

        client.SetBearerToken("jwt-xyz");
        Assert.Equal("Bearer", http.DefaultRequestHeaders.Authorization?.Scheme);

        client.SetBasicAuthToken("abc123");
        Assert.Equal("Basic", http.DefaultRequestHeaders.Authorization?.Scheme);
        Assert.Equal("abc123", http.DefaultRequestHeaders.Authorization?.Parameter);
    }

    [Fact]
    public async Task GetAuthenticatedIdentityAsync_InvalidJson_ReturnsOfflineTuple()
    {
        var handler = new FakeHttpMessageHandler(req =>
            req.RequestUri!.AbsolutePath == "/api/v1/health"
                ? FakeHttpMessageHandler.JsonResponse("{not-json")
                : FakeHttpMessageHandler.JsonResponse("{}"));

        var client = CreateClient(handler, out _);
        var (online, authAs, perm, summary) = await client.GetAuthenticatedIdentityAsync();

        Assert.False(online);
        Assert.Equal("", authAs);
        Assert.Equal("read-only", perm);
        Assert.False(string.IsNullOrWhiteSpace(summary));
    }

    [Fact]
    public async Task ListArtifactsAsync_ReadsItemsWrapperPayload()
    {
        var handler = new FakeHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/v1/artifacts/pipeline")
            {
                return FakeHttpMessageHandler.JsonResponse("""
                    {"items":[{"id":7,"name":"wrapped_pipe","type":"pipeline","content":"<pipeline />"}]}
                    """);
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var client = CreateClient(handler, out _);
        var items = await client.ListArtifactsAsync("pipeline", includeContent: true);

        Assert.Single(items);
        Assert.Equal(7, items[0].Id);
        Assert.Equal("wrapped_pipe", items[0].Name);
    }

    [Fact]
    public async Task GetArtifactByNameAsync_DecryptFallback_ReturnsRawArtifact()
    {
        var handler = new FakeHttpMessageHandler(req =>
        {
            var pathAndQuery = req.RequestUri!.PathAndQuery;
            if (pathAndQuery.StartsWith("/api/v1/artifacts/pipeline/my_pipe?decrypt=true"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"missing key"}""", HttpStatusCode.BadRequest);
            }
            if (pathAndQuery.StartsWith("/api/v1/artifacts/pipeline/my_pipe?decrypt=false"))
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":88,"name":"my_pipe","content":"FLOWENC:v1:abc","encrypted":true}""");
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var client = CreateClient(handler, out _);
        var artifact = await client.GetArtifactByNameAsync("pipeline", "my_pipe", "secure", true);

        Assert.NotNull(artifact);
        Assert.Equal(88, artifact!.Id);
        Assert.True(artifact.Encrypted);
        Assert.StartsWith("FLOWENC:v1:", artifact.Content);
    }

    [Fact]
    public void SetSecureKeyHeader_TrimsAndReplacesHeaderValue()
    {
        var client = CreateClient(new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}")), out var http);

        client.SetSecureKeyHeader("  key-one  ");
        Assert.True(http.DefaultRequestHeaders.TryGetValues("X-Flow-Secure-Key", out var values1));
        Assert.Single(values1);
        Assert.Equal("key-one", values1.First());

        client.SetSecureKeyHeader("key-two");
        Assert.True(http.DefaultRequestHeaders.TryGetValues("X-Flow-Secure-Key", out var values2));
        Assert.Single(values2);
        Assert.Equal("key-two", values2.First());
    }

    [Fact]
    public void ClearAuth_DoesNotRemoveSecureKeyHeader()
    {
        var client = CreateClient(new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}")), out var http);

        client.SetBearerToken("jwt-abc");
        client.SetSecureKeyHeader("persist-me");

        client.ClearAuth();

        Assert.Null(http.DefaultRequestHeaders.Authorization);
        Assert.True(http.DefaultRequestHeaders.TryGetValues("X-Flow-Secure-Key", out var values));
        Assert.Equal("persist-me", values.First());
    }

    [Fact]
    public async Task ListArtifactsAsync_IncludeContentFalse_SendsQueryFlag()
    {
        var handler = new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("[]"));
        var client = CreateClient(handler, out _);

        _ = await client.ListArtifactsAsync("pipeline", includeContent: false);

        Assert.NotEmpty(handler.Requests);
        Assert.Contains("include_content=false", handler.Requests[0].RequestUri!.Query);
    }

    [Fact]
    public async Task GetAuthenticatedIdentityAsync_MissingFields_UsesDefaults()
    {
        var handler = new FakeHttpMessageHandler(req =>
            req.RequestUri!.AbsolutePath == "/api/v1/health"
                ? FakeHttpMessageHandler.JsonResponse("""{}""")
                : FakeHttpMessageHandler.JsonResponse("{}"));

        var client = CreateClient(handler, out _);
        var (online, authAs, perm, summary) = await client.GetAuthenticatedIdentityAsync();

        Assert.True(online);
        Assert.Equal("", authAs);
        Assert.Equal("", perm);
        Assert.Equal("ok (sqlserver)", summary);
    }

    [Fact]
    public void ScopedPermission_And_ApplyEffectivePermissions_HydratesCapabilitiesAndGroups()
    {
        var scopedUser = FlowApiClient.MapApiPermissionToUser(
            "analyst_1",
            "scoped",
            "ApiBasic",
            "Scoped analyst",
            isActive: true,
            groups: [" finance_analysts ", "FINANCE_ANALYSTS", "ops_viewers"]);

        Assert.Equal("scoped", scopedUser.ApiPermission);
        Assert.False(scopedUser.IsAdmin);
        Assert.False(scopedUser.CanCreate);
        Assert.True(scopedUser.CanRead);
        Assert.False(scopedUser.CanUpdate);
        Assert.False(scopedUser.CanDelete);
        Assert.False(scopedUser.CanExecute);
        Assert.Equal(2, scopedUser.Groups.Count);

        var comboUser = FlowApiClient.MapApiPermissionToUser("combo", "read-only, execution-only", "ApiBasic");
        Assert.True(comboUser.CanRead);
        Assert.True(comboUser.CanExecute);
        Assert.False(comboUser.CanUpdate);

        var eff = new EffectivePermissionsResponseDto
        {
            Username = "analyst_1",
            GlobalPermission = "scoped",
            StrictAcl = true,
            Groups = ["finance_analysts", "etl_runners"],
            CanCreateUngrouped = false,
            CreatableGroups = ["finance_etl"],
            CanExecuteInlineXml = false,
            Pipelines =
            [
                new EffectivePipelinePermissionsDto
                {
                    Pipeline = "fin_daily",
                    Groups = ["finance_etl"],
                    Actions = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["create"] = false,
                        ["read"] = true,
                        ["update"] = false,
                        ["delete"] = false,
                        ["execute"] = true
                    }
                }
            ]
        };

        FlowApiClient.ApplyEffectivePermissions(scopedUser, eff);
        Assert.True(scopedUser.CanCreate);
        Assert.True(scopedUser.CanRead);
        Assert.False(scopedUser.CanUpdate);
        Assert.False(scopedUser.CanDelete);
        Assert.True(scopedUser.CanExecute);
        Assert.Contains("etl_runners", scopedUser.Groups);

        // Strict ACL user with zero grants loses baseline read
        var emptyScoped = FlowApiClient.MapApiPermissionToUser("locked_out", "scoped", "ApiBasic");
        FlowApiClient.ApplyEffectivePermissions(emptyScoped, new EffectivePermissionsResponseDto
        {
            Username = "locked_out",
            GlobalPermission = "scoped",
            StrictAcl = true
        });
        Assert.False(emptyScoped.CanRead);
        Assert.False(emptyScoped.CanCreate);
        Assert.False(emptyScoped.CanExecute);
    }

    [Fact]
    public async Task AccessControlEndpoints_UserGroups_PipelineGroups_Acls_And_EffectivePermissions_CoverAllBranches()
    {
        bool failMode = false;
        var handler = new FakeHttpMessageHandler(req =>
        {
            if (failMode)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"ACL backend failure"}""", HttpStatusCode.Forbidden);
            }

            var path = req.RequestUri!.AbsolutePath;
            return path switch
            {
                "/api/v1/artifacts/pipeline" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":21,"name":"fin_p1","type":"pipeline","groups":["finance_etl"]}"""),
                "/api/v1/artifacts/pipeline/id/21" when req.Method == HttpMethod.Put =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":21,"name":"fin_p1","type":"pipeline","groups":["finance_etl","audit_etl"]}"""),
                "/api/v1/users" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"username":"alice","permission":"scoped","is_active":true,"groups":["finance_analysts"]}"""),
                "/api/v1/groups" when req.Method == HttpMethod.Get =>
                    FakeHttpMessageHandler.JsonResponse("""{"groups":[{"id":1,"name":"finance_analysts","description":"Finance","members":["alice"]}]}"""),
                "/api/v1/groups" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":1,"name":"finance_analysts","description":"Finance","members":["alice","bob"]}"""),
                "/api/v1/groups/finance_analysts/members" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":1,"name":"finance_analysts","members":["alice","bob","carol"]}"""),
                "/api/v1/groups/finance_analysts/members/carol" when req.Method == HttpMethod.Delete =>
                    FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                "/api/v1/groups/finance_analysts" when req.Method == HttpMethod.Delete =>
                    FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                "/api/v1/pipeline-groups" when req.Method == HttpMethod.Get =>
                    FakeHttpMessageHandler.JsonResponse("""{"pipeline_groups":[{"id":2,"name":"finance_etl","name_pattern":"fin_*","pipelines":["fin_p1"]}]}"""),
                "/api/v1/pipeline-groups" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":2,"name":"finance_etl","name_pattern":"fin_*","pipelines":["fin_p1","fin_p2"]}"""),
                "/api/v1/pipeline-groups/finance_etl/pipelines" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":2,"name":"finance_etl","pipelines":["fin_p1","fin_p2","fin_p3"]}"""),
                "/api/v1/pipeline-groups/finance_etl/pipelines/fin_p3" when req.Method == HttpMethod.Delete =>
                    FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                "/api/v1/pipeline-groups/finance_etl" when req.Method == HttpMethod.Delete =>
                    FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                "/api/v1/acls" when req.Method == HttpMethod.Get =>
                    FakeHttpMessageHandler.JsonResponse("""{"acls":[{"id":5,"principal_type":"group","principal_name":"finance_analysts","target_type":"pipeline_group","target_name":"finance_etl","permissions":"read,execute","effect":"allow"}]}"""),
                "/api/v1/acls" when req.Method == HttpMethod.Post =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":6,"principal_type":"user","principal_name":"alice","target_type":"*","target_name":"*","permissions":"read","effect":"deny"}"""),
                "/api/v1/acls/6" when req.Method == HttpMethod.Put =>
                    FakeHttpMessageHandler.JsonResponse("""{"id":6,"principal_type":"user","principal_name":"alice","target_type":"pipeline","target_name":"fin_p1","permissions":"delete","effect":"deny"}"""),
                "/api/v1/acls/6" when req.Method == HttpMethod.Delete =>
                    FakeHttpMessageHandler.JsonResponse("""{"deleted":true}"""),
                "/api/v1/permissions/effective" =>
                    FakeHttpMessageHandler.JsonResponse("""{"username":"alice","global_permission":"scoped","strict_acl":true,"groups":["finance_analysts"],"can_create_ungrouped":false,"creatable_groups":["finance_etl"],"can_execute_inline_xml":false,"pipelines":[{"pipeline":"fin_p1","groups":["finance_etl"],"actions":{"create":false,"read":true,"update":false,"delete":false,"execute":true}}]}"""),
                _ => FakeHttpMessageHandler.JsonResponse("{}")
            };
        });

        var client = CreateClient(handler, out _);

        var art = await client.UpsertArtifactAsync("pipeline", "fin_p1", "desc", "<pipeline />", groups: ["finance_etl"]);
        Assert.Contains("finance_etl", art.Groups);

        var updatedArt = await client.UpdateArtifactByIdAsync("pipeline", 21, "desc2", "<pipeline />", groups: ["finance_etl", "audit_etl"]);
        Assert.Equal(2, updatedArt.Groups.Count);

        var savedUser = await client.UpsertApiUserAsync("alice", "pw", "scoped", "Scoped analyst", isActive: true, groups: ["finance_analysts"]);
        Assert.NotNull(savedUser);
        Assert.Equal("scoped", savedUser.Permission);
        Assert.Contains("finance_analysts", savedUser.Groups);

        var groups = await client.GetApiGroupsAsync();
        Assert.Single(groups);

        var upsertedGrp = await client.UpsertApiGroupAsync("finance_analysts", "Finance", ["alice", "bob"]);
        Assert.NotNull(upsertedGrp);
        Assert.Equal(2, upsertedGrp.Members.Count);

        var addedMembers = await client.AddApiGroupMembersAsync("finance_analysts", ["carol"]);
        Assert.NotNull(addedMembers);
        Assert.Equal(3, addedMembers.Members.Count);

        await client.RemoveApiGroupMemberAsync("finance_analysts", "carol");
        await client.DeleteApiGroupAsync("finance_analysts");

        var pGroups = await client.GetPipelineGroupsAsync();
        Assert.Single(pGroups);
        Assert.Equal("fin_*", pGroups[0].NamePattern);

        var upsertedPg = await client.UpsertPipelineGroupAsync("finance_etl", "Finance ETL", "fin_*", ["fin_p1", "fin_p2"]);
        Assert.NotNull(upsertedPg);
        Assert.Equal(2, upsertedPg.Pipelines.Count);

        var addedPipes = await client.AddPipelinesToGroupAsync("finance_etl", ["fin_p3"]);
        Assert.NotNull(addedPipes);
        Assert.Equal(3, addedPipes.Pipelines.Count);

        await client.RemovePipelineFromGroupAsync("finance_etl", "fin_p3");
        await client.DeletePipelineGroupAsync("finance_etl");

        var acls = await client.GetPipelineAclsAsync("group", "finance_analysts", "pipeline_group", "finance_etl");
        Assert.Single(acls);

        var createdAcl = await client.UpsertPipelineAclAsync(new PipelineAclRecord
        {
            PrincipalType = "user",
            PrincipalName = "alice",
            TargetType = "*",
            TargetName = "ignored",
            Permissions = "read",
            Effect = "deny"
        });
        Assert.NotNull(createdAcl);
        Assert.Equal("*", createdAcl.TargetName);

        var updatedAcl = await client.UpdatePipelineAclAsync(6, new PipelineAclRecord
        {
            PrincipalType = "user",
            PrincipalName = "alice",
            TargetType = "pipeline",
            TargetName = "fin_p1",
            Permissions = "delete",
            Effect = "deny"
        });
        Assert.NotNull(updatedAcl);
        Assert.Equal("fin_p1", updatedAcl.TargetName);

        await client.DeletePipelineAclAsync(6);

        var eff = await client.GetEffectivePermissionsAsync("alice", "finance_analysts,extra_grp");
        Assert.NotNull(eff);
        Assert.True(eff.StrictAcl);
        Assert.Single(eff.Pipelines);
        Assert.True(eff.Pipelines[0].Actions["execute"]);

        // Failure branches
        failMode = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.UpdatePipelineAclAsync(6, new PipelineAclRecord()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetEffectivePermissionsAsync("alice"));
    }

    [Fact]
    public async Task GetEffectivePermissionsAsync_WithNullArraysAndPipelineNameFormat_NeverProducesNullCollections()
    {
        int callNum = 0;
        var handler = new FakeHttpMessageHandler(_ =>
        {
            callNum++;
            if (callNum == 1)
            {
                return FakeHttpMessageHandler.JsonResponse("""
                {
                  "username": "no_groups_user",
                  "global_permission": "write",
                  "groups": null,
                  "strict_acl": true,
                  "creatable_groups": null,
                  "pipelines": null
                }
                """);
            }

            return FakeHttpMessageHandler.JsonResponse("""
            {
              "username": "go_schema_user",
              "global_permission": "scoped",
              "groups": null,
              "strict_acl": true,
              "pipelines": [
                {
                  "pipeline_name": "ledger_daily",
                  "groups": null,
                  "allowed_actions": ["read", "execute"],
                  "denied_actions": ["delete"]
                }
              ]
            }
            """);
        });

        var client = CreateClient(handler, out _);

        var effNulls = await client.GetEffectivePermissionsAsync("no_groups_user");
        Assert.NotNull(effNulls);
        Assert.NotNull(effNulls.Groups);
        Assert.Empty(effNulls.Groups);
        Assert.NotNull(effNulls.CreatableGroups);
        Assert.Empty(effNulls.CreatableGroups);
        Assert.NotNull(effNulls.Pipelines);
        Assert.Empty(effNulls.Pipelines);

        // Non-admin 'write' user with strict_acl:true and 0 ACLs ends up with NO pipeline permissions
        var nonAdminUser = FlowApiClient.MapApiPermissionToUser("no_groups_user", "write", "ApiBasic");
        FlowApiClient.ApplyEffectivePermissions(nonAdminUser, effNulls);
        Assert.False(nonAdminUser.CanCreate);
        Assert.False(nonAdminUser.CanRead);
        Assert.False(nonAdminUser.CanUpdate);
        Assert.False(nonAdminUser.CanDelete);
        Assert.False(nonAdminUser.CanExecute);

        var effGoSchema = await client.GetEffectivePermissionsAsync("go_schema_user");
        Assert.NotNull(effGoSchema);
        Assert.NotNull(effGoSchema.Groups);
        Assert.Single(effGoSchema.Pipelines);
        Assert.Equal("ledger_daily", effGoSchema.Pipelines[0].Pipeline);
        Assert.NotNull(effGoSchema.Pipelines[0].Groups);
        Assert.True(effGoSchema.Pipelines[0].Actions["read"]);
        Assert.True(effGoSchema.Pipelines[0].Actions["execute"]);
        Assert.False(effGoSchema.Pipelines[0].Actions["delete"]);
    }

    [Fact]
    public async Task TemplatesApi_ListGetCreateUpdateInstantiateDelete_CoversSuccessAndErrorPaths()
    {
        bool fail = false;
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (fail)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"template error"}""", HttpStatusCode.Forbidden);
            }
            if (path == "/api/v1/templates" && req.Method == HttpMethod.Get)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"count":1,"templates":[{"id":1,"type":"pipeline","name":"etl_tmpl","description":"Desc","created_by":"alice","updated_by":"alice"}]}""");
            }
            if (path == "/api/v1/templates" && req.Method == HttpMethod.Post)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":2,"type":"config","name":"cfg_tmpl","description":"Cfg","content":"<pipeline/>","created_by":"alice","updated_by":"alice"}""", HttpStatusCode.Created);
            }
            if (path == "/api/v1/templates/1" && req.Method == HttpMethod.Get)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":1,"type":"pipeline","name":"etl_tmpl","description":"Desc","content":"<pipeline name=\"etl_tmpl\"><flow/></pipeline>","created_by":"alice","updated_by":"alice"}""");
            }
            if (path == "/api/v1/templates/1" && req.Method == HttpMethod.Put)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":1,"type":"pipeline","name":"etl_tmpl_v2","description":"Updated","content":"<pipeline name=\"etl_tmpl_v2\"><flow/></pipeline>","created_by":"alice","updated_by":"tadmin"}""");
            }
            if (path == "/api/v1/templates/1/instantiate" && req.Method == HttpMethod.Post)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"id":50,"type":"pipeline","name":"live_etl","description":"Live","groups":["finance"]}""", HttpStatusCode.Created);
            }
            if (path == "/api/v1/templates/1" && req.Method == HttpMethod.Delete)
            {
                return FakeHttpMessageHandler.JsonResponse("""{"deleted":true,"id":1}""");
            }
            return FakeHttpMessageHandler.JsonResponse("{}", HttpStatusCode.OK);
        });

        var client = CreateClient(handler, out _);

        var list = await client.ListTemplatesAsync(typeFilter: "pipeline", includeContent: true);
        Assert.Single(list);
        Assert.Equal("etl_tmpl", list[0].Name);

        var loaded = await client.GetTemplateByIdAsync(1);
        Assert.NotNull(loaded);
        Assert.Equal("alice", loaded.CreatedBy);

        var created = await client.CreateTemplateAsync("config", "cfg_tmpl", "Cfg", "<pipeline/>", overwrite: true);
        Assert.NotNull(created);
        Assert.Equal(2, created.Id);

        var updated = await client.UpdateTemplateAsync(1, "pipeline", "etl_tmpl_v2", "Updated", "<pipeline/>");
        Assert.NotNull(updated);
        Assert.Equal("tadmin", updated.UpdatedBy);

        var instantiated = await client.InstantiateTemplateAsync(1, "live_etl", "Live", "<pipeline/>", ["finance", ""], overwrite: true);
        Assert.NotNull(instantiated);
        Assert.Equal("live_etl", instantiated.Name);

        await client.DeleteTemplateAsync(1);

        fail = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetTemplateByIdAsync(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.UpdateTemplateAsync(1, "pipeline", "x", "", "<pipeline/>"));
    }

    [Fact]
    public void Constructor_SetsBaseAddress_AndAppliesWindowsTokenInWindowsMode()
    {
        var handler = new FakeHttpMessageHandler(_ => FakeHttpMessageHandler.JsonResponse("{}"));
        var http = new HttpClient(handler);

        var client = new FlowApiClient(
            http,
            NullLogger<FlowApiClient>.Instance,
            apiBaseUrl: "http://localhost:5180",
            authMode: "Windows",
            apiBasicAuthToken: "dXNlcjpwYXNz");

        Assert.Equal("http://localhost:5180", client.BaseUrl);
        Assert.NotNull(http.DefaultRequestHeaders.Authorization);
        Assert.Equal("Basic", http.DefaultRequestHeaders.Authorization.Scheme);
        Assert.Equal("dXNlcjpwYXNz", http.DefaultRequestHeaders.Authorization.Parameter);
        Assert.False(http.DefaultRequestHeaders.TryGetValues("X-Flow-Proxy-Secret", out _));
    }

    [Fact]
    public async Task ForbiddenResponses_And_NonSuccessExecuteSync_ExtractErrorsCorrectly()
    {
        var handler = new FakeHttpMessageHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/api/v1/artifacts/pipeline")
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"forbidden list"}""", HttpStatusCode.Forbidden);
            }
            if (path == "/api/v1/artifacts/pipeline/secret_pipe")
            {
                return FakeHttpMessageHandler.JsonResponse("""{"error":"forbidden artifact"}""", HttpStatusCode.Forbidden);
            }
            if (path == "/api/v1/execute")
            {
                return FakeHttpMessageHandler.JsonResponse("""{"status":"FAILED","detail":"unhandled"}""", HttpStatusCode.BadRequest);
            }
            return FakeHttpMessageHandler.JsonResponse("{}");
        });

        var client = CreateClient(handler, out _);

        var listEx = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => client.ListArtifactsAsync("pipeline"));
        Assert.Equal("forbidden list", listEx.Message);

        var getEx = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => client.GetArtifactByNameAsync("pipeline", "secret_pipe"));
        Assert.Equal("forbidden artifact", getEx.Message);

        var execResp = await client.ExecutePipelineSyncAsync(new ExecutePipelineRequest { PipelineXml = "<pipeline/>" });
        Assert.Equal("FAILED", execResp.Status);
        Assert.Contains("unhandled", execResp.ErrorMessage);
    }

    private sealed class LenientProbeDto
    {
        public string S1 { get; set; } = "";
        public string S2 { get; set; } = "";
        public string S3 { get; set; } = "";
        public string S4 { get; set; } = "";
        public int I1
        {
            get; set;
        }
        public int I2
        {
            get; set;
        }
        public long L1
        {
            get; set;
        }
        public long L2
        {
            get; set;
        }
    }

    [Fact]
    public void LenientJsonConverters_HandleNullsBooleansDoublesObjectsArraysAndSerialization()
    {
        var jsonOptsField = typeof(FlowApiClient).GetField("JsonOpts",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        var opts = (System.Text.Json.JsonSerializerOptions)jsonOptsField.GetValue(null)!;

        const string json = """
        {
          "s1": null,
          "s2": false,
          "s3": {"nested": 1},
          "s4": ["a", "b"],
          "i1": 12.7,
          "i2": true,
          "l1": 99.5,
          "l2": false
        }
        """;

        var dto = System.Text.Json.JsonSerializer.Deserialize<LenientProbeDto>(json, opts)!;
        Assert.Null(dto.S1);
        Assert.Equal("false", dto.S2);
        Assert.Contains("nested", dto.S3);
        Assert.Contains("\"a\"", dto.S4);
        Assert.Equal(12, dto.I1);
        Assert.Equal(0, dto.I2);
        Assert.Equal(99L, dto.L1);
        Assert.Equal(0L, dto.L2);

        var roundTrip = System.Text.Json.JsonSerializer.Serialize(dto, opts);
        Assert.Contains("\"false\"", roundTrip);
        Assert.Contains("99", roundTrip);
    }
}
