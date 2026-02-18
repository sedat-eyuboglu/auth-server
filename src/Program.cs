using Azure.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Quartz;
using static OpenIddict.Abstractions.OpenIddictConstants;
using System.Security.Cryptography.X509Certificates;
using Azure.Security.KeyVault.Secrets;
using Microsoft.AspNetCore.HttpOverrides;


var builder = WebApplication.CreateBuilder(args);

builder.ConfigureAppDefaults(args);

builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages();

builder.Services.AddDbContext<AuthDbContext>(options =>
{
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection"));
    options.UseOpenIddict<Guid>();
});

builder.Services.AddIdentity<ApplicationUser, IdentityRole<Guid>>(options =>
{
    options.SignIn.RequireConfirmedAccount = false;
    options.SignIn.RequireConfirmedEmail = false;
    options.SignIn.RequireConfirmedPhoneNumber = false;

    options.Password.RequireDigit = false;
    options.Password.RequiredLength = 6;
    options.Password.RequireLowercase = false;
    options.Password.RequireNonAlphanumeric = false;
    options.Password.RequireUppercase = false;

    options.User.RequireUniqueEmail = false;
    options.User.AllowedUserNameCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+";

    options.Lockout.MaxFailedAccessAttempts = 1000;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(5);
    options.Lockout.AllowedForNewUsers = true;
})
    .AddEntityFrameworkStores<AuthDbContext>()
    .AddDefaultTokenProviders()
    .AddDefaultUI();

builder.Services.AddQuartz(options =>
{
    options.UseSimpleTypeLoader();
    options.UseInMemoryStore();
});

builder.Services.AddQuartzHostedService(options => options.WaitForJobsToComplete = true);
builder.Services.AddAuthorization();

builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore()
            .UseDbContext<AuthDbContext>()
            .ReplaceDefaultEntities<Guid>();
        options.UseQuartz();
    })
    .AddServer(options =>
    {
        options
            .SetAuthorizationEndpointUris("/connect/authorize")
            .SetEndSessionEndpointUris("connect/logout")
            .SetTokenEndpointUris("/connect/token")
            .SetUserInfoEndpointUris("connect/userinfo")
            .AllowAuthorizationCodeFlow()
            .RequireProofKeyForCodeExchange()
            .AllowRefreshTokenFlow()
            .AllowPasswordFlow()
            .AllowClientCredentialsFlow()
            .AcceptAnonymousClients()
            .SetAccessTokenLifetime(TimeSpan.FromMinutes(90))
            .SetRefreshTokenLifetime(TimeSpan.FromDays(30))
            .RegisterScopes(Scopes.Email, Scopes.Profile, Scopes.Roles, Scopes.OpenId, Scopes.OfflineAccess, Scopes.Phone, Scopes.Address, AppScopes.BackendApi_All);

        var signingCertificate = LoadOpenIddictCertificateFromKeyVault();

        options.AddSigningCertificate(signingCertificate);
        options.AddEncryptionCertificate(signingCertificate);

        //options.AddDevelopmentSigningCertificate();
        //options.AddDevelopmentEncryptionCertificate();

        options.SetConfigurationEndpointUris("/.well-known/openid-configuration");

        options.DisableAccessTokenEncryption();

        options.UseAspNetCore()
            .EnableTokenEndpointPassthrough()
            .EnableAuthorizationEndpointPassthrough()
            .EnableEndSessionEndpointPassthrough()
            .EnableUserInfoEndpointPassthrough()
            .EnableStatusCodePagesIntegration()
            //.DisableTransportSecurityRequirement()
            ;
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
    });

builder.Services.AddCors(options =>
{
    options.AddPolicy("DynamicCors", policy =>
    {
        policy
            .SetIsOriginAllowed(origin =>
            {
                // Buraya whitelist logic'i koyabilirsin
                return origin == "http://localhost:3000"
                    || origin == "https://app.xxxx.com"
                    || origin == "https://sample-spa-dev.xxxx.com";
            })
            .AllowAnyHeader()
            .AllowAnyMethod();
    });
});


var app = builder.Build();
app.UseForwardedHeaders();


var hostToUse = builder.Configuration["AuthServerHost"];
if (!string.IsNullOrWhiteSpace(hostToUse))
{
    app.Use(async (context, next) =>
    {
        context.Request.Host = new HostString(hostToUse);
        await next();
    });
}

app.UseStaticFiles();
app.UseRouting();
app.UseCors("DynamicCors");
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapRazorPages();
app.MapDefaultControllerRoute();

app.Run();


X509Certificate2 LoadOpenIddictCertificateFromKeyVault()
{
    var keyVaultUri = new Uri($"https://{builder.Configuration["KeyVault:Name"]}.vault.azure.net/");
    var certName = builder.Configuration["KeyVault:AuthServerCertificateName"];

    var secretClient = new SecretClient(keyVaultUri, new EnvironmentCredential());
    var secret = secretClient.GetSecretAsync(certName).GetAwaiter().GetResult();
    var pfxBytes = Convert.FromBase64String(secret.Value.Value);
    
    var certificate = X509CertificateLoader.LoadPkcs12(pfxBytes, password: null);
    return certificate;
}