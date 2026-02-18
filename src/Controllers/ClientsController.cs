using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

public class ClientsController : Controller
{
    private readonly IOpenIddictApplicationManager applicationManager;

    public ClientsController(IOpenIddictApplicationManager applicationManager)
    {
        this.applicationManager = applicationManager;
    }

    [HttpGet("~/clients")]
    public async Task<IActionResult> GetClients()
    {
        await Task.CompletedTask;
        var applications = new List<object>();
        await foreach (var application in applicationManager.ListAsync())
        {
            applications.Add(application);
        }
        return Ok(applications);
    }

    [HttpGet("~/clients/create")]
    public async Task<IActionResult> CreateUser()
    {
        // Spa Web Application Client
        var spaWebClientDesc = new OpenIddictApplicationDescriptor
        {
            ClientId = "spa-web-application",
            ClientType = ClientTypes.Public,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "SPA Web Application",
            RedirectUris =
            {
                new Uri("https://localhost:44338/callback/login/local"),
                new Uri("https://oauth.pstmn.io/v1/callback"),
                new Uri("http://localhost:3000/callback"),
                new Uri("https://sample-spa-dev.xxx.com/callback")
            },
            PostLogoutRedirectUris =
            {
                new Uri("https://localhost:44338/callback/logout/local"),
                new Uri("http://localhost:3000/"),
                new Uri("https://sample-spa-dev.xxx.com/"),
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.EndSession,
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Scopes.Roles,
                Permissions.Scopes.Email,
                Permissions.Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.OpenId,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + AppScopes.BackendApi_All
            },
            Requirements =
            {
                Requirements.Features.ProofKeyForCodeExchange
            }
        };
        

        var spaWebClient = await applicationManager.FindByClientIdAsync(spaWebClientDesc.ClientId);

        if (spaWebClient is null)
        {
            await applicationManager.CreateAsync(spaWebClientDesc);
        }
        else
        {
            await applicationManager.UpdateAsync(spaWebClient, spaWebClientDesc);
        }

        return Ok("Client applications created or updated successfully.");
    }
}