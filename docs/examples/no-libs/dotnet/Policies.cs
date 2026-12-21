using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;

namespace NoLibs;

/// <summary>El token debe traer el permiso en el claim `permissions` (orders:* cubre orders:read).</summary>
public sealed class PermissionRequirement(string permission) : AuthorizationHandler<PermissionRequirement>, IAuthorizationRequirement
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.FindAll("permissions").Any(c => Covers(c.Value, permission))) context.Succeed(requirement);
        return Task.CompletedTask;
    }

    public static bool Covers(string granted, string required) =>
        granted == required || (granted.EndsWith(":*", StringComparison.Ordinal) && required.StartsWith(granted[..^1], StringComparison.Ordinal));
}

/// <summary>El `acr` debe alcanzar el nivel pedido y, si hay maxAge, la autenticación debe ser reciente.</summary>
public sealed class AcrRequirement(string acr, TimeSpan? maxAge) : IAuthorizationRequirement
{
    public string Acr { get; } = acr;
    public TimeSpan? MaxAge { get; } = maxAge;
}

public sealed class AcrHandler : AuthorizationHandler<AcrRequirement>
{
    private static readonly string[] Levels = ["urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3"];

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, AcrRequirement requirement)
    {
        int need = Array.IndexOf(Levels, requirement.Acr);
        int have = Array.IndexOf(Levels, context.User.FindFirst("acr")?.Value ?? "");
        bool stale = false;
        if (requirement.MaxAge is { } maxAge)
        {
            string? raw = context.User.FindFirst("auth_time")?.Value;
            stale = !long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out long authTime)
                || DateTimeOffset.UtcNow.ToUnixTimeSeconds() - authTime > maxAge.TotalSeconds;
        }
        if (need >= 0 && have >= need && !stale) context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

/// <summary>Si solo falla el acr, responde 401 con el desafío RFC 9470 (en vez del 403 por defecto).</summary>
public sealed class StepUpResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
    {
        var failed = result.AuthorizationFailure?.FailedRequirements.ToList();
        if (result.Forbidden && failed is { Count: > 0 } && failed.All(r => r is AcrRequirement))
        {
            var need = (AcrRequirement)failed[0];
            string challenge = $"Bearer error=\"insufficient_user_authentication\", acr_values=\"{need.Acr}\""
                + (need.MaxAge is { } m ? $", max_age=\"{(long)m.TotalSeconds}\"" : "");
            context.Response.Headers.WWWAuthenticate = challenge;
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        }
        return _default.HandleAsync(next, context, policy, result);
    }
}
