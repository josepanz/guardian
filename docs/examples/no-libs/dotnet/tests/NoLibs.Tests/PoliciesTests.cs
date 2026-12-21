using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace NoLibs.Tests;

public class PermissionRequirementTests
{
    [Theory]
    [InlineData("orders:read", "orders:read", true)]
    [InlineData("orders:*", "orders:read", true)]
    [InlineData("orders:*", "ordersx:read", false)]
    [InlineData("orders:read", "orders:refund", false)]
    [InlineData("billing:*", "orders:read", false)]
    public void Covers(string granted, string required, bool expected) =>
        Assert.Equal(expected, PermissionRequirement.Covers(granted, required));

    private static async Task<bool> Succeeds(string required, params string[] permissions)
    {
        var requirement = new PermissionRequirement(required);
        var user = new ClaimsPrincipal(new ClaimsIdentity(permissions.Select(p => new Claim("permissions", p)), "test"));
        var context = new AuthorizationHandlerContext([requirement], user, null);
        await requirement.HandleAsync(context);
        return context.HasSucceeded;
    }

    [Fact]
    public async Task ConcedeConElPermisoOElComodinDelRecurso()
    {
        Assert.True(await Succeeds("orders:read", "billing:read", "orders:*"));
        Assert.True(await Succeeds("orders:read", "orders:read"));
    }

    [Fact]
    public async Task NoConcedeSinElPermisoNiSinClaims()
    {
        Assert.False(await Succeeds("orders:read", "billing:read"));
        Assert.False(await Succeeds("orders:read"));
    }
}

public class AcrHandlerTests
{
    private static async Task<bool> Succeeds(AcrRequirement requirement, params Claim[] claims)
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
        var context = new AuthorizationHandlerContext([requirement], user, null);
        await new AcrHandler().HandleAsync(context);
        return context.HasSucceeded;
    }

    private static Claim AuthTime(long secondsAgo) =>
        new("auth_time", (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - secondsAgo).ToString(CultureInfo.InvariantCulture));

    [Fact]
    public async Task AlcanzaConElAcrPedidoOUnoMayor()
    {
        var need = new AcrRequirement("urn:guardian:acr:2", null);
        Assert.True(await Succeeds(need, new Claim("acr", "urn:guardian:acr:2")));
        Assert.True(await Succeeds(need, new Claim("acr", "urn:guardian:acr:3")));
    }

    [Fact]
    public async Task FallaConAcrInferiorAusenteODesconocido()
    {
        var need = new AcrRequirement("urn:guardian:acr:2", null);
        Assert.False(await Succeeds(need, new Claim("acr", "urn:guardian:acr:1")));
        Assert.False(await Succeeds(need));
        Assert.False(await Succeeds(need, new Claim("acr", "otro")));
        Assert.False(await Succeeds(new AcrRequirement("desconocido", null), new Claim("acr", "urn:guardian:acr:3")));
    }

    [Fact]
    public async Task ConMaxAgeExigeUnaAutenticacionReciente()
    {
        var need = new AcrRequirement("urn:guardian:acr:2", TimeSpan.FromMinutes(5));
        var acr = new Claim("acr", "urn:guardian:acr:2");
        Assert.True(await Succeeds(need, acr, AuthTime(10)));
        Assert.False(await Succeeds(need, acr, AuthTime(900)));
        Assert.False(await Succeeds(need, acr)); // sin auth_time
        Assert.False(await Succeeds(need, acr, new Claim("auth_time", "-1")));
    }
}

public class StepUpResultHandlerTests
{
    private static readonly AuthorizationPolicy Policy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();

    [Fact]
    public async Task UnFalloSoloDeAcrResponde401ConElDesafioRfc9470()
    {
        var context = new DefaultHttpContext();
        var failure = AuthorizationFailure.Failed([new AcrRequirement("urn:guardian:acr:2", TimeSpan.FromMinutes(5))]);
        bool nextCalled = false;
        await new StepUpResultHandler().HandleAsync(
            _ => { nextCalled = true; return Task.CompletedTask; }, context, Policy, PolicyAuthorizationResult.Forbid(failure));
        Assert.False(nextCalled);
        Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
        Assert.Equal(
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:guardian:acr:2\", max_age=\"300\"",
            context.Response.Headers.WWWAuthenticate.ToString());
    }

    [Fact]
    public async Task SinMaxAgeElDesafioNoLoIncluye()
    {
        var context = new DefaultHttpContext();
        var failure = AuthorizationFailure.Failed([new AcrRequirement("urn:guardian:acr:3", null)]);
        await new StepUpResultHandler().HandleAsync(_ => Task.CompletedTask, context, Policy, PolicyAuthorizationResult.Forbid(failure));
        Assert.Equal(
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:guardian:acr:3\"",
            context.Response.Headers.WWWAuthenticate.ToString());
    }

    [Fact]
    public async Task UnResultadoExitosoSigueConLaCadena()
    {
        var context = new DefaultHttpContext();
        bool nextCalled = false;
        await new StepUpResultHandler().HandleAsync(
            _ => { nextCalled = true; return Task.CompletedTask; }, context, Policy, PolicyAuthorizationResult.Success());
        Assert.True(nextCalled);
        Assert.NotEqual(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
    }
}
