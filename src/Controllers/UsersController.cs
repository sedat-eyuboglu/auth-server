using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

public class UsersController : Controller
{
    private readonly UserManager<ApplicationUser> userManager;
    private readonly RoleManager<IdentityRole<Guid>> roleManager;

    public UsersController(UserManager<ApplicationUser> userManager, RoleManager<IdentityRole<Guid>> roleManager)
    {
        this.userManager = userManager;
        this.roleManager = roleManager;
    }
    

    [HttpGet("~/users")]
    public async Task<IActionResult> GetUsers()
    {
        await Task.CompletedTask;
        var users = new List<object>();
        foreach (var user in userManager.Users)
        {
            users.Add(user);
        }
        return Ok(users);
    }

    [HttpGet("~/users/create")]
    public async Task<IActionResult> CreateUser()
    {
        var user1 = new ApplicationUser
        {
            UserName = $"sample-user",
            DisplayName ="Sample User",
            Email = $"user1@example.com",
            EmailConfirmed = true,
        };

        var user = await userManager.FindByNameAsync(user1.UserName);

        if (user is null)
        {
            var password = "123456";
            var userResult = await userManager.CreateAsync(user1, password);
            user = await userManager.FindByNameAsync(user1.UserName);
        }

        var role1 = new IdentityRole<Guid>
        {
            Name = "AppManager"
        };

        var role = await roleManager.FindByNameAsync(role1.Name);

        if (role is null)
        {
            var roleResult = await roleManager.CreateAsync(role1);
        }

        if (!await userManager.IsInRoleAsync(user!, role1.Name))
        {
            await userManager.AddToRoleAsync(user!, role1.Name);
        }

        return Ok("Users created or updated successfully.");
    }
}