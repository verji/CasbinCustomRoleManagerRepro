using Casbin;
using Casbin.Model;
using NFluent;
using Serilog;
using Xunit.Abstractions;

namespace CustomRoleManagerIssues;

public class CasbinCustomRoleManagerIssues
{

    public CasbinCustomRoleManagerIssues(ITestOutputHelper output)
    {

        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .Enrich.FromLogContext()
            .WriteTo.Console(
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{Level:u3}] {Message}{NewLine}{Exception}")
            .WriteTo.TestOutput(output)
            .CreateLogger();
    }


    [Fact]
    public async Task CanUseVerjiRoleManager()
    {
        var modelPath = "casbin-rbac-model.conf";
        var fullModelPath = Path.Combine(AppContext.BaseDirectory, modelPath);

        var tenant1 = "tenant_1";
        var policyPath = Path.Combine(AppContext.BaseDirectory, "roles.json");

        // Create model and enforcer
        var modelG = DefaultModel.CreateFromFile(fullModelPath);
        var enforcerG = new Enforcer(modelG);

        // Create and add a role manager
        var verjiTenantRoleManager = new VerjiRoleManager(policyPath);
        verjiTenantRoleManager.Clear();
        enforcerG.EnableAutoBuildRoleLinks(false);
        enforcerG.SetRoleManager("g", verjiTenantRoleManager);

        // Add grouping policies for user groups 
        await enforcerG.AddNamedGroupingPolicyAsync("g", "user1", "group1");
        await enforcerG.AddNamedGroupingPolicyAsync("g", "user2", "group1");
        await enforcerG.AddNamedGroupingPolicyAsync("g", "user3", "group2");

        // Check that we get the expected three grouping policies from the enforcer
        Check.That(enforcerG.GetNamedGroupingPolicy("g")).HasSize(3);

        // Extract the role manager
        VerjiRoleManager roleManagerG = (VerjiRoleManager)enforcerG.GetRoleManager("g");

        // Verify that the role manager has the expected roles for the users 
        Check.That(roleManagerG.GetRoles("user1")).HasSize(1);
        Check.That(roleManagerG.GetRoles("user2")).HasSize(1);
        Check.That(roleManagerG.GetRoles("user3")).HasSize(1);
        roleManagerG.SaveRoles();           // Persist json file 

        // Create a new enforcer 
        var modelOrg = DefaultModel.CreateFromFile(fullModelPath);
        var enforcerOrg = new Enforcer(modelOrg);
        enforcerOrg.EnableAutoBuildRoleLinks(false);

        // Create new role manager using the persisted roles and use it in the new enforcer
        var roleManagerOrg = new VerjiRoleManager(policyPath);

        // Verify that the role manager has the expected roles for the users (before setting the role manager on the enforcer)
        Check.That(roleManagerOrg.GetRoles("user1")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user2")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user3")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user4")).IsEmpty();

        // Set the newly created role manager on the new enforcer
        enforcerOrg.SetRoleManager("g", roleManagerOrg);

        // Verify that the role manager has the expected roles for the users (after setting the role manager on the enforcer)
        Check.That(roleManagerOrg.GetRoles("user1")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user2")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user3")).HasSize(1);
        Check.That(roleManagerOrg.GetRoles("user4")).IsEmpty();

        // Check that we get the expected three grouping policies from the enforcer
        // This 👇 test fails with: "The checked enumerable has 0 element instead of 3."

        // Comment the line below to verify that grouping policies added from the enforcer seems to be added correctly
        Check.That(enforcerOrg.GetNamedGroupingPolicy("g")).HasSize(3);

        await enforcerOrg.AddNamedGroupingPolicyAsync("g", "user4", "group4");
        var policies = enforcerOrg.GetNamedGroupingPolicy("g");

        // This will print out 1 corresponding to the grouping policy added via the enforcer
        Log.Debug("Got {Count} group policies", policies.Count());

        // Check that the new group policy added from enforcer has made to the role manager
        Check.That(roleManagerOrg.GetRoles("user4")).HasSize(1);

        // Save the roles to json so we can manually inspect the json file for roles
        roleManagerOrg.SaveRoles();
    }
}