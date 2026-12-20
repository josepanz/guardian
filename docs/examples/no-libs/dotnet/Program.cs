// Validación de access tokens de guardian con el middleware estándar JwtBearer (sin librerías de guardian).
// alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia de 30 s, JWKS por
// discovery con refresco ante un kid desconocido (limitado), cnf rechazado, permisos y acr como políticas.
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.IdentityModel.Tokens;
using NoLibs;

const string Issuer = "https://auth.example.com";
const string Audience = "https://api.example.com";

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.Authority = Issuer; // baja /.well-known/openid-configuration y de ahí el jwks_uri
        o.RequireHttpsMetadata = true;
        o.MapInboundClaims = false; // "permissions", "acr" y "sub" con su nombre real
        o.RefreshOnIssuerKeyNotFound = true; // kid desconocido: vuelve a pedir la JWKS...
        o.RefreshInterval = TimeSpan.FromSeconds(30); // ...como mucho una vez cada 30 s
        o.AutomaticRefreshInterval = TimeSpan.FromMinutes(10);
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer, // iss exacto
            ValidateAudience = true,
            ValidAudience = Audience, // aud = identificador del recurso
            ValidAlgorithms = new[] { "ES256", "RS256" }, // lista cerrada: nunca "none" ni HS*
            ValidTypes = new[] { "at+jwt" },
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30), // <= 60 s
            NameClaimType = "sub",
        };
        o.Events = new JwtBearerEvents
        {
            // Token atado a una clave (cnf: DPoP/mTLS): sin validar la prueba de posesión, se rechaza.
            OnTokenValidated = ctx =>
            {
                if (ctx.Principal?.HasClaim(c => c.Type == "cnf") == true) ctx.Fail("cnf");
                return Task.CompletedTask;
            },
        };
    });

builder.Services.AddSingleton<IAuthorizationHandler, AcrHandler>();
builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, StepUpResultHandler>();
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("orders:read", p => p.RequireAuthenticatedUser().AddRequirements(new PermissionRequirement("orders:read")))
    .AddPolicy("orders:refund", p => p
        .RequireAuthenticatedUser()
        .AddRequirements(new PermissionRequirement("orders:refund"))
        .AddRequirements(new AcrRequirement("urn:guardian:acr:2", TimeSpan.FromMinutes(5)))); // acción crítica

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/orders", (ClaimsPrincipal user) => Results.Ok(new { subject = user.FindFirstValue("sub") }))
    .RequireAuthorization("orders:read");
app.MapPost("/orders/refund", () => Results.NoContent()).RequireAuthorization("orders:refund");

app.Run();
