using System.Net.Http.Headers;
using System.Text;

namespace FlowUI.Services.Auth;

/// <summary>
/// Circuit-scoped authentication token store shared by FlowApiClient, FlowInsightsClient,
/// and FlowAuthHeaderHandler so all backend API clients use the exact same Bearer/Basic session.
/// </summary>
public sealed class AuthSessionStore
{
    private readonly object _sync = new();
    private string? _scheme;
    private string? _parameter;
    private DateTimeOffset? _expiresAt;

    public event Action? OnAuthChanged;

    public string? Scheme
    {
        get { lock (_sync) return _scheme; }
    }

    public string? Token
    {
        get { lock (_sync) return _parameter; }
    }

    public DateTimeOffset? ExpiresAt
    {
        get { lock (_sync) return _expiresAt; }
    }

    public bool HasBearerToken
    {
        get
        {
            lock (_sync)
            {
                return string.Equals(_scheme, "Bearer", StringComparison.OrdinalIgnoreCase) &&
                       !string.IsNullOrWhiteSpace(_parameter);
            }
        }
    }

    public void SetBearerToken(string? token, DateTimeOffset? expiresAt = null)
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                _scheme = null;
                _parameter = null;
                _expiresAt = null;
            }
            else
            {
                _scheme = "Bearer";
                _parameter = token.Trim();
                _expiresAt = expiresAt;
            }
        }
        OnAuthChanged?.Invoke();
    }

    public void SetBasicAuthToken(string? base64Token)
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(base64Token))
            {
                _scheme = null;
                _parameter = null;
                _expiresAt = null;
            }
            else
            {
                _scheme = "Basic";
                _parameter = base64Token.Trim();
                _expiresAt = null;
            }
        }
        OnAuthChanged?.Invoke();
    }

    public void SetBasicAuthCredentials(string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            Clear();
            return;
        }
        var raw = $"{username.Trim()}:{password}";
        SetBasicAuthToken(Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)));
    }

    public void Clear()
    {
        lock (_sync)
        {
            _scheme = null;
            _parameter = null;
            _expiresAt = null;
        }
        OnAuthChanged?.Invoke();
    }

    public AuthenticationHeaderValue? GetAuthorizationHeader()
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(_scheme) || string.IsNullOrWhiteSpace(_parameter))
            {
                return null;
            }
            return new AuthenticationHeaderValue(_scheme, _parameter);
        }
    }

    public bool NeedsRefresh(TimeSpan threshold)
    {
        lock (_sync)
        {
            if (!string.Equals(_scheme, "Bearer", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(_parameter) ||
                !_expiresAt.HasValue)
            {
                return false;
            }
            return _expiresAt.Value <= DateTimeOffset.UtcNow.Add(threshold);
        }
    }
}
