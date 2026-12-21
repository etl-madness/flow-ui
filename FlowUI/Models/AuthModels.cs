namespace FlowUI.Models;

/// <summary>
/// Base permission flags shared by CrudPermissions and AppUser.
/// </summary>
public abstract class PermissionFlagsBase
{
    public bool CanCreate
    {
        get; set;
    }
    public bool CanRead { get; set; } = true;
    public bool CanUpdate
    {
        get; set;
    }
    public bool CanDelete
    {
        get; set;
    }
    public bool CanExecute
    {
        get; set;
    }
    public bool IsAdmin
    {
        get; set;
    }
    public bool CanWriteTemplates
    {
        get; set;
    }
    public bool CanViewAllTemplates
    {
        get; set;
    }
    public bool CanManageAllTemplates
    {
        get; set;
    }

    /// <summary>
    /// Flow Insights reporting role "insights_viewer": may view dashboards.
    /// Reporting access is tracked separately from FlowAPI pipeline CRUD permissions.
    /// </summary>
    public bool IsInsightsViewer
    {
        get; set;
    }

    /// <summary>
    /// Flow Insights reporting role "insights_admin": may create/update/delete dashboards.
    /// Granted only when the authenticated FlowAPI permission is "all" (admin).
    /// </summary>
    public bool IsInsightsAdmin
    {
        get; set;
    }

    public string InsightsRole =>
        IsInsightsAdmin ? "insights_admin" : IsInsightsViewer ? "insights_viewer" : "none";
}

/// <summary>
/// Granular CRUD + Execute + Admin permissions for UI access.
/// </summary>
public sealed class CrudPermissions : PermissionFlagsBase
{
    public static CrudPermissions FullAdmin() => new()
    {
        CanCreate = true,
        CanRead = true,
        CanUpdate = true,
        CanDelete = true,
        CanExecute = true,
        IsAdmin = true,
        CanWriteTemplates = true,
        CanViewAllTemplates = true,
        CanManageAllTemplates = true,
        IsInsightsViewer = true,
        IsInsightsAdmin = true
    };

    public static CrudPermissions ReadOnly() => new()
    {
        CanCreate = false,
        CanRead = true,
        CanUpdate = false,
        CanDelete = false,
        CanExecute = false,
        IsAdmin = false,
        IsInsightsViewer = true
    };

    public string ToSummaryBadge()
    {
        if (IsAdmin) return "ADMIN (FULL CRUD+EXEC)";
        var parts = new List<string>();
        if (CanCreate) parts.Add("C");
        if (CanRead) parts.Add("R");
        if (CanUpdate) parts.Add("U");
        if (CanDelete) parts.Add("D");
        if (CanExecute) parts.Add("EXEC");
        return parts.Count > 0 ? string.Join("·", parts) : "NONE";
    }
}

/// <summary>
/// Represents an authenticated or configured UI user stored in dbo.flow_ui_users.
/// </summary>
public sealed class AppUser : PermissionFlagsBase
{
    private List<string> _groups = new();

    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string ApiPermission { get; set; } = string.Empty;
    public List<string> Groups
    {
        get => _groups;
        set => _groups = value ?? new();
    }
    public bool IsActive { get; set; } = true;
    public string Description { get; set; } = string.Empty;
    public string AuthProvider { get; set; } = "Database";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    public CrudPermissions GetPermissions() => new()
    {
        CanCreate = IsAdmin || CanCreate,
        CanRead = IsAdmin || CanRead,
        CanUpdate = IsAdmin || CanUpdate,
        CanDelete = IsAdmin || CanDelete,
        CanExecute = IsAdmin || CanExecute,
        IsAdmin = IsAdmin,
        CanWriteTemplates = IsAdmin || CanWriteTemplates || CanCreate || CanUpdate,
        CanViewAllTemplates = IsAdmin || CanViewAllTemplates || CanManageAllTemplates,
        CanManageAllTemplates = IsAdmin || CanManageAllTemplates,
        IsInsightsAdmin = IsInsightsAdmin,
        IsInsightsViewer = IsInsightsAdmin || IsInsightsViewer
    };
}

/// <summary>
/// Authentication request passed to an IUiAuthProvider.
/// </summary>
public sealed class AuthRequest
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string? DomainOrTenant
    {
        get; set;
    }
    public Dictionary<string, string> Metadata { get; set; } = new();
}

/// <summary>
/// Result returned by an IUiAuthProvider.
/// </summary>
public sealed class AuthResult
{
    public bool Succeeded
    {
        get; set;
    }
    public AppUser? User
    {
        get; set;
    }
    public string? ErrorMessage
    {
        get; set;
    }
    public string ProviderName { get; set; } = string.Empty;

    public static AuthResult Success(AppUser user, string providerName) => new()
    {
        Succeeded = true,
        User = user,
        ProviderName = providerName
    };

    public static AuthResult Fail(string errorMessage, string providerName) => new()
    {
        Succeeded = false,
        ErrorMessage = errorMessage,
        ProviderName = providerName
    };
}

/// <summary>
/// Response payload returned by FlowAPI POST /api/v1/auth/login and POST /api/v1/auth/sso-exchange.
/// </summary>
public sealed class ApiAuthTokenResponseDto
{
    public string Status { get; set; } = string.Empty;
    public string Token { get; set; } = string.Empty;
    [System.Text.Json.Serialization.JsonPropertyName("token_type")]
    public string TokenType { get; set; } = "Bearer";
    [System.Text.Json.Serialization.JsonPropertyName("expires_at")]
    public DateTime? ExpiresAt
    {
        get; set;
    }
    [System.Text.Json.Serialization.JsonPropertyName("authenticated_as")]
    public string AuthenticatedAs { get; set; } = string.Empty;
    public string Permission { get; set; } = string.Empty;
    public List<string>? Groups
    {
        get; set;
    }
    [System.Text.Json.Serialization.JsonPropertyName("auth_source")]
    public string AuthSource { get; set; } = string.Empty;
}