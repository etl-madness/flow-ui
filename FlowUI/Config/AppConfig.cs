using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace FlowUI.Config;

/// <summary>
/// Application configuration constants and environment-derived settings.
/// FlowUI communicates exclusively with FlowAPI (no direct database connection).
/// </summary>
public static class AppConfig
{
    // Compile-time default constants
    public const string DefaultApiSchemeAndHost = "";
    public const string DefaultApiPort = "";
    public const string DefaultApiBaseUrl = "";
    public const string DefaultApiBasicAuth = "";
    public const string DefaultUiPort = "";
    public const string DefaultUiScheme = "https";

    public const string DefaultAuthMode = "ApiBasic"; // Options: ApiBasic, Windows, WindowsCredentials
    public const string DefaultAdminUser = "";
    public const string DefaultAdminPassword = "";

    // Environment variable names
    public const string EnvApiUrl = "FLOW_API_URL";
    public const string EnvInsightsUrl = "FLOW_INSIGHTS_API_URL";
    public const string EnvApiHost = "FLOW_API_HOST";
    public const string EnvApiPort = "FLOW_API_PORT";
    public const string EnvApiBasicAuth = "FLOW_API_BASIC_AUTH";
    public const string EnvUiPort = "FLOW_UI_PORT";
    public const string EnvUiScheme = "FLOW_UI_SCHEME";
    public const string EnvUiHost = "FLOW_UI_HOST";
    public const string EnvUiCertPath = "FLOW_UI_CERT_PATH";
    public const string EnvUiKeyPath = "FLOW_UI_KEY_PATH";
    public const string EnvUiCertPassword = "FLOW_UI_CERT_PASSWORD";
    public const string EnvUiAuthMode = "FLOW_UI_AUTH_MODE";
    public const string EnvUiNegotiateSso = "FLOW_UI_NEGOTIATE_SSO";
    public const string EnvUiAdminUser = "FLOW_UI_ADMIN_USER";
    public const string EnvUiAdminPassword = "FLOW_UI_ADMIN_PASSWORD";

    // TLS / mTLS & Asymmetric SSO Assertion Configuration
    public const string EnvApiCaCertPath = "FLOW_API_CA_CERT_PATH";
    public const string EnvApiClientCertPath = "FLOW_API_CLIENT_CERT_PATH";
    public const string EnvApiClientKeyPath = "FLOW_API_CLIENT_KEY_PATH";
    public const string EnvApiClientCertPassword = "FLOW_API_CLIENT_CERT_PASSWORD";
    public const string EnvInsightsCaCertPath = "FLOW_INSIGHTS_CA_CERT_PATH";
    public const string EnvInsightsClientCertPath = "FLOW_INSIGHTS_CLIENT_CERT_PATH";
    public const string EnvInsightsClientKeyPath = "FLOW_INSIGHTS_CLIENT_KEY_PATH";
    public const string EnvInsightsClientCertPassword = "FLOW_INSIGHTS_CLIENT_CERT_PASSWORD";
    public const string EnvUiSsoPrivateKey = "FLOW_UI_SSO_PRIVATE_KEY";
    public const string EnvUiSsoPrivateKeyFile = "FLOW_UI_SSO_PRIVATE_KEY_FILE";
    public const string EnvUiSsoKeyId = "FLOW_UI_SSO_KEY_ID";

    // Environment-derived readonly values
    public static readonly string ApiPort = ResolveEnv(EnvApiPort, DefaultApiPort);

    public static readonly string UiPort = ResolveEnv(EnvUiPort, DefaultUiPort);

    public static readonly string UiScheme = ResolveUiScheme();

    public static readonly string ApiHost = ResolveEnv(EnvApiHost, DefaultApiSchemeAndHost).TrimEnd('/');

    public static readonly string ApiBaseUrl = ResolveApiBaseUrl();

    public static readonly string InsightsBaseUrl = ResolveEnv(EnvInsightsUrl, "http://localhost:8081");

    public static readonly string ApiBasicAuthToken = ResolveEnv(EnvApiBasicAuth, DefaultApiBasicAuth);

    public static readonly string AuthMode = ResolveEnv(EnvUiAuthMode, DefaultAuthMode);

    public static readonly string AdminUser = ResolveEnv(EnvUiAdminUser, DefaultAdminUser);

    public static readonly string AdminPassword = ResolveEnv(EnvUiAdminPassword, DefaultAdminPassword);

    /// <summary>
    /// Returns true when Browser HTTP Negotiate (Kerberos/SPNEGO/NTLM) SSO is enabled.
    /// Enabled explicitly via FLOW_UI_NEGOTIATE_SSO=true or by default unless explicitly set to false/0/no.
    /// </summary>
    public static bool NegotiateSsoEnabled
    {
        get
        {
            var explicitVal = Environment.GetEnvironmentVariable(EnvUiNegotiateSso)?.Trim();
            if (!string.IsNullOrEmpty(explicitVal))
            {
                if (string.Equals(explicitVal, "false", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(explicitVal, "0", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(explicitVal, "no", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(explicitVal, "off", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                return ResolveBoolEnv(EnvUiNegotiateSso);
            }
            return true;
        }
    }

    public static string? ResolveSsoPrivateKeyRaw()
    {
        var rawKey = Environment.GetEnvironmentVariable(EnvUiSsoPrivateKey)?.Trim();
        if (!string.IsNullOrEmpty(rawKey))
        {
            return rawKey;
        }

        var keyFile = Environment.GetEnvironmentVariable(EnvUiSsoPrivateKeyFile)?.Trim();
        if (!string.IsNullOrEmpty(keyFile) && File.Exists(keyFile))
        {
            return File.ReadAllText(keyFile).Trim();
        }

        return null;
    }

    public static string? ResolveSsoKeyId()
    {
        var kid = Environment.GetEnvironmentVariable(EnvUiSsoKeyId)?.Trim();
        return string.IsNullOrEmpty(kid) ? null : kid;
    }

    /// <summary>
    /// Creates an HttpMessageHandler configured with TLS 1.2+, optional custom Root/Intermediate CA validation
    /// (FLOW_API_CA_CERT_PATH), and optional mTLS client certificate authentication (FLOW_API_CLIENT_CERT_PATH).
    /// </summary>
    public static SocketsHttpHandler CreateApiHttpMessageHandler() =>
        CreateHttpMessageHandler(
            EnvApiCaCertPath,
            EnvApiClientCertPath,
            EnvApiClientKeyPath,
            EnvApiClientCertPassword);

    /// <summary>
    /// Creates an HttpMessageHandler for the FlowInsights HttpClient using only the Insights-specific settings:
    /// FLOW_INSIGHTS_CA_CERT_PATH (trusted CA bundle) and FLOW_INSIGHTS_CLIENT_CERT_PATH / _KEY_PATH / _PASSWORD
    /// (mTLS client certificate). Deliberately does NOT fall back to the FLOW_API_* certificates.
    /// </summary>
    public static SocketsHttpHandler CreateInsightsHttpMessageHandler() =>
        CreateHttpMessageHandler(
            EnvInsightsCaCertPath,
            EnvInsightsClientCertPath,
            EnvInsightsClientKeyPath,
            EnvInsightsClientCertPassword);

    private static SocketsHttpHandler CreateHttpMessageHandler(
        string envCaCertPath,
        string envClientCertPath,
        string envClientKeyPath,
        string envClientCertPassword)
    {
        var handler = new SocketsHttpHandler();
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

        var clientCertPath = Environment.GetEnvironmentVariable(envClientCertPath)?.Trim();
        if (!string.IsNullOrEmpty(clientCertPath))
        {
            var clientKeyPath = Environment.GetEnvironmentVariable(envClientKeyPath)?.Trim();
            var clientCertPw = Environment.GetEnvironmentVariable(envClientCertPassword);
            var clientCert = LoadCertificate(clientCertPath, clientKeyPath, clientCertPw);

            handler.SslOptions.ClientCertificates = new X509CertificateCollection { clientCert };
        }

        var caCertPath = Environment.GetEnvironmentVariable(envCaCertPath)?.Trim();
        if (!string.IsNullOrEmpty(caCertPath))
        {
            var trustStore = new X509Certificate2Collection();
            trustStore.ImportFromPemFile(caCertPath);
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, sslPolicyErrors) =>
            {
                if (sslPolicyErrors == SslPolicyErrors.None)
                {
                    return true;
                }
                if (certificate is null || (sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                {
                    return false;
                }
                using var cert2 = new X509Certificate2(certificate);
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(trustStore);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert2);
            };
        }

        return handler;
    }

    /// <summary>
    /// Loads the HTTPS server certificate for Kestrel from FLOW_UI_CERT_PATH / FLOW_UI_KEY_PATH
    /// (.pfx/.p12 or PEM). Falls back to the FLOW_API_CLIENT_CERT_* pair when unset.
    /// Returns null when no certificate is configured.
    /// </summary>
    public static X509Certificate2? LoadUiServerCertificate()
    {
        var certPath = Environment.GetEnvironmentVariable(EnvUiCertPath)?.Trim();
        if (!string.IsNullOrEmpty(certPath))
        {
            return LoadCertificate(
                certPath,
                Environment.GetEnvironmentVariable(EnvUiKeyPath)?.Trim(),
                Environment.GetEnvironmentVariable(EnvUiCertPassword));
        }

        var fallbackPath = Environment.GetEnvironmentVariable(EnvApiClientCertPath)?.Trim();
        if (string.IsNullOrEmpty(fallbackPath))
        {
            return null;
        }

        return LoadCertificate(
            fallbackPath,
            Environment.GetEnvironmentVariable(EnvApiClientKeyPath)?.Trim(),
            Environment.GetEnvironmentVariable(EnvApiClientCertPassword));
    }

    private static X509Certificate2 LoadCertificate(string certPath, string? keyPath, string? password)
    {
        if (certPath.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) ||
            certPath.EndsWith(".p12", StringComparison.OrdinalIgnoreCase))
        {
            return X509CertificateLoader.LoadPkcs12FromFile(certPath, password);
        }

        using var pemCert = string.IsNullOrEmpty(keyPath)
            ? X509Certificate2.CreateFromPemFile(certPath)
            : string.IsNullOrEmpty(password)
                ? X509Certificate2.CreateFromPemFile(certPath, keyPath)
                : X509Certificate2.CreateFromEncryptedPemFile(certPath, password, keyPath);
        // Re-import via PKCS#12 so Windows SChannel can access the private key during TLS handshakes
        return X509CertificateLoader.LoadPkcs12(pemCert.Export(X509ContentType.Pfx), null);
    }

    private static string ResolveEnv(string envName, string fallback)
    {
        var val = Environment.GetEnvironmentVariable(envName);
        return string.IsNullOrWhiteSpace(val) ? fallback : val.Trim();
    }

    private static bool ResolveBoolEnv(string envName)
    {
        var val = Environment.GetEnvironmentVariable(envName)?.Trim();
        return string.Equals(val, "true", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(val, "1", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
    }

    private static string ResolveApiBaseUrl()
    {
        var explicitUrl = Environment.GetEnvironmentVariable(EnvApiUrl);
        if (!string.IsNullOrWhiteSpace(explicitUrl))
        {
            return explicitUrl.Trim().TrimEnd('/');
        }

        var host = ResolveEnv(EnvApiHost, DefaultApiSchemeAndHost).TrimEnd('/');
        if (string.IsNullOrWhiteSpace(host))
        {
            return DefaultApiBaseUrl;
        }

        if (!host.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !host.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            host = "http://" + host;
        }

        var port = ResolveEnv(EnvApiPort, DefaultApiPort);
        return string.IsNullOrWhiteSpace(port) ? host : $"{host}:{port}";
    }

    private static string ResolveUiScheme()
    {
        var value = ResolveEnv(EnvUiScheme, DefaultUiScheme);
        return string.Equals(value, "http", StringComparison.OrdinalIgnoreCase)
            ? "http"
            : "https";
    }
}