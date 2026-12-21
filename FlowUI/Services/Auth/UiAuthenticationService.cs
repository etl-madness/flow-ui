using System.Security.Claims;
using FlowUI.Config;
using FlowUI.Models;
using Microsoft.AspNetCore.Components.Authorization;

namespace FlowUI.Services.Auth;

/// <summary>
/// Default implementation of IAuthenticationService and Blazor AuthenticationStateProvider.
/// Allows seamless switching between FlowAPI Basic Auth and Windows Integrated providers.
/// </summary>
public sealed class UiAuthenticationService : AuthenticationStateProvider, IAuthenticationService
{
    private readonly List<IUiAuthProvider> _providers;
    private readonly FlowApiClient _apiClient;
    private readonly FlowInsightsClient? _insightsClient;
    private IUiAuthProvider _activeProvider;
    private AppUser? _currentUser;

    public UiAuthenticationService(
        IEnumerable<IUiAuthProvider> providers,
        FlowApiClient apiClient,
        FlowInsightsClient? insightsClient = null)
    {
        _providers = providers.ToList();
        _apiClient = apiClient;
        _insightsClient = insightsClient;

        if (_providers.Count == 0)
        {
            throw new InvalidOperationException("At least one authentication provider must be registered.");
        }

        _activeProvider = FindProviderByName(AppConfig.AuthMode) ?? _providers[0];
    }

    public AppUser? CurrentUser => _currentUser;
    public bool IsAuthenticated => _currentUser is not null && _currentUser.IsActive;
    public CrudPermissions Permissions => _currentUser?.GetPermissions() ?? new CrudPermissions { CanRead = false };
    public CrudPermissions CurrentPermissions => Permissions;
    public string ActiveProviderName => _activeProvider.ProviderName;
    public IUiAuthProvider ActiveProvider => _activeProvider;
    public IReadOnlyList<IUiAuthProvider> AvailableProviders => _providers;
    public IReadOnlyList<IUiAuthProvider> GetAvailableProviders() => _providers;

    public bool CanCreate => IsAuthenticated && Permissions.CanCreate;
    public bool CanRead => IsAuthenticated && Permissions.CanRead;
    public bool CanUpdate => IsAuthenticated && Permissions.CanUpdate;
    public bool CanDelete => IsAuthenticated && Permissions.CanDelete;
    public bool CanExecute => IsAuthenticated && Permissions.CanExecute;
    public bool IsAdmin => IsAuthenticated && Permissions.IsAdmin;
    public bool IsInsightsViewer => IsAuthenticated && Permissions.IsInsightsViewer;
    public bool IsInsightsAdmin => IsAuthenticated && Permissions.IsInsightsAdmin;

    public event Action? OnAuthStateChanged;

    public void SetActiveProvider(string providerName)
    {
        var match = FindProviderByName(providerName);
        if (match is not null)
        {
            _activeProvider = match;
            NotifyStateChanged();
        }
    }

    public async Task<AuthResult> TryAutoLoginAsync(CancellationToken ct = default)
    {
        if (IsAuthenticated && _currentUser is not null)
        {
            return AuthResult.Success(_currentUser, _activeProvider.ProviderName);
        }

        if (_activeProvider.SupportsAutoLogin)
        {
            return await LoginInternalAsync(new AuthRequest(), _activeProvider, ct);
        }

        return AuthResult.Fail("Interactive login required.", _activeProvider.ProviderName);
    }

    public async Task<AuthResult> LoginAsync(
        string username,
        string password,
        string? providerOverride = null,
        CancellationToken ct = default)
    {
        var provider = _activeProvider;
        if (!string.IsNullOrWhiteSpace(providerOverride))
        {
            var found = FindProviderByName(providerOverride);
            if (found is not null)
            {
                provider = found;
                _activeProvider = found;
            }
        }

        var req = new AuthRequest
        {
            Username = username?.Trim() ?? string.Empty,
            Password = password ?? string.Empty
        };

        return await LoginInternalAsync(req, provider, ct);
    }

    private async Task<AuthResult> LoginInternalAsync(
        AuthRequest req,
        IUiAuthProvider provider,
        CancellationToken ct)
    {
        var result = await provider.AuthenticateAsync(req, ct);

        if (result.Succeeded && result.User is not null)
        {
            _currentUser = result.User;
            NotifyStateChanged();
        }

        return result;
    }

    public async Task LogoutAsync(CancellationToken ct = default)
    {
        _currentUser = null;
        // Drop the Insights Bearer/Basic credentials first so they are cleared even if the API logout call throws.
        _insightsClient?.SetBearerToken(null);
        await _apiClient.LogoutFromApiAsync(ct);
        NotifyStateChanged();
    }

    public async Task RefreshCurrentUserPermissionsAsync(CancellationToken ct = default)
    {
        if (_currentUser is null) return;
        bool changed = false;
        var priorGroups = _currentUser.Groups.ToList();

        try
        {
            var apiUsers = await _apiClient.GetApiUsersAsync(ct);
            var matched = apiUsers.FirstOrDefault(u => MatchesPrincipalName(u.Username, _currentUser.Username));
            if (matched is not null)
            {
                if (!matched.IsActive)
                {
                    await LogoutAsync(ct);
                    return;
                }

                var combinedGroups = priorGroups
                    .Concat(matched.Groups ?? Enumerable.Empty<string>())
                    .Where(g => !string.IsNullOrWhiteSpace(g))
                    .Distinct(StringComparer.OrdinalIgnoreCase);

                _currentUser = FlowApiClient.MapApiPermissionToUser(
                    _currentUser.Username,
                    matched.Permission,
                    _currentUser.AuthProvider,
                    matched.Description,
                    matched.IsActive,
                    combinedGroups);
                changed = true;
            }
        }
        catch
        {
            // Ignore if current user is not an API admin
        }

        try
        {
            var eff = await _apiClient.GetEffectivePermissionsAsync(ct: ct);
            if (eff is not null && !string.IsNullOrWhiteSpace(eff.Username))
            {
                if (!string.IsNullOrWhiteSpace(eff.GlobalPermission) && !_currentUser.IsAdmin)
                {
                    var combinedGroups = _currentUser.Groups
                        .Concat(eff.Groups ?? Enumerable.Empty<string>())
                        .Where(g => !string.IsNullOrWhiteSpace(g))
                        .Distinct(StringComparer.OrdinalIgnoreCase);

                    _currentUser = FlowApiClient.MapApiPermissionToUser(
                        _currentUser.Username,
                        eff.GlobalPermission,
                        _currentUser.AuthProvider,
                        _currentUser.Description,
                        _currentUser.IsActive,
                        combinedGroups);
                }
                FlowApiClient.ApplyEffectivePermissions(_currentUser, eff);
                changed = true;
            }
        }
        catch
        {
            // Ignore if /api/v1/permissions/effective is unavailable
        }

        if (changed)
        {
            NotifyStateChanged();
        }
    }

    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        if (_currentUser is null || !_currentUser.IsActive)
        {
            return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity())));
        }

        var perms = _currentUser.GetPermissions();
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, _currentUser.Username),
            new("auth_provider", _currentUser.AuthProvider),
            new("can_create", perms.CanCreate.ToString()),
            new("can_read", perms.CanRead.ToString()),
            new("can_update", perms.CanUpdate.ToString()),
            new("can_delete", perms.CanDelete.ToString()),
            new("can_execute", perms.CanExecute.ToString()),
            new("is_admin", perms.IsAdmin.ToString()),
            new("insights_role", perms.InsightsRole)
        };

        if (perms.IsAdmin)
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        var identity = new ClaimsIdentity(claims, _currentUser.AuthProvider);
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }

    private static (string Domain, string ShortName, string Full) SplitPrincipal(string? principal)
    {
        var full = (principal ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(full))
        {
            return (string.Empty, string.Empty, string.Empty);
        }
        var slashIdx = full.LastIndexOf('\\');
        if (slashIdx >= 0 && slashIdx + 1 < full.Length)
        {
            return (full[..slashIdx].Trim(), full[(slashIdx + 1)..].Trim(), full);
        }
        var atIdx = full.IndexOf('@');
        if (atIdx > 0 && atIdx + 1 < full.Length)
        {
            return (full[(atIdx + 1)..].Trim(), full[..atIdx].Trim(), full);
        }
        return (string.Empty, full, full);
    }

    private static bool MatchesPrincipalName(string? candidateRowName, string? currentUsername)
    {
        var (rowDomain, rowShort, rowFull) = SplitPrincipal(candidateRowName);
        var (_, curShort, curFull) = SplitPrincipal(currentUsername);

        if (string.IsNullOrEmpty(rowFull) || string.IsNullOrEmpty(curFull))
        {
            return false;
        }
        if (string.Equals(rowFull, curFull, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        // Match an unqualified row ("alice") against "CORP\alice" or "alice@corp.com",
        // while preventing "OTHERDOM\alice" from matching "CORP\alice".
        return string.IsNullOrEmpty(rowDomain) &&
               !string.IsNullOrEmpty(rowShort) &&
               string.Equals(rowShort, curShort, StringComparison.OrdinalIgnoreCase);
    }

    private IUiAuthProvider? FindProviderByName(string? providerName)
    {
        if (string.IsNullOrWhiteSpace(providerName))
        {
            return null;
        }

        for (var i = 0; i < _providers.Count; i++)
        {
            var provider = _providers[i];
            if (string.Equals(provider.ProviderName, providerName, StringComparison.OrdinalIgnoreCase))
            {
                return provider;
            }
        }

        return null;
    }

    private void NotifyStateChanged()
    {
        NotifyAuthenticationStateChanged(GetAuthenticationStateAsync());
        OnAuthStateChanged?.Invoke();
    }
}