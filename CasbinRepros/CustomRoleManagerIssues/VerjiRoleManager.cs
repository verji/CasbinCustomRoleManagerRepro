using System.Text.Json;
using Casbin.Rbac;
using Serilog;

namespace CustomRoleManagerIssues;

/// <summary>
/// Crude custom role manager created solely for exploring Casbin with custom role managers (not for production use) 
/// </summary>
public class VerjiRoleManager : IRoleManager
{
    // Dictionary to store user-role and role-role links
    private readonly Dictionary<string, HashSet<string>> _userRoles = new();
    private readonly string _filePath;

    public Func<string, string, bool> MatchingFunc { get; set; }
    public Func<string, string, bool> DomainMatchingFunc { get; set; }
    public bool HasPattern { get; }
    public bool HasDomainPattern { get; }

    public VerjiRoleManager(string filePath)
    {
        _filePath = filePath;
        LoadRoles();
    }

    // Clears all links
    public IEnumerable<string> GetRoles(string name, string domain = null)
    {
        var roles = new List<string>();
        if (_userRoles.ContainsKey(name))
        {
            roles.AddRange(_userRoles[name]);
        }
        return roles;
    }

    public IEnumerable<string> GetUsers(string name, string domain = null)
    {
        throw new NotImplementedException();
    }

    public IEnumerable<string> GetDomains(string name)
    {
        throw new NotImplementedException();
    }

    public bool HasLink(string name1, string name2, string domain = null)
    {
        if (_userRoles.ContainsKey(name1) && _userRoles[name1].Contains(name2))
        {
            return true;
        }

        // Check for role hierarchy (e.g., if user has role 'A' and 'A' is in role 'B')
        if (_userRoles.ContainsKey(name1))
        {
            foreach (var role in _userRoles[name1])
            {
                if (HasLink(role, name2, domain))
                {
                    return true;
                }
            }
        }
        return false;
    }

    public void AddLink(string name1, string name2, string domain = null)
    {
        if (!_userRoles.ContainsKey(name1))
        {
            _userRoles[name1] = new HashSet<string>();
        }
        _userRoles[name1].Add(name2);
        SaveRoles();
    }

    public void DeleteLink(string name1, string name2, string domain = null)
    {
        if (_userRoles.ContainsKey(name1))
        {
            _userRoles[name1].Remove(name2);
            if (_userRoles[name1].Count == 0)
            {
                _userRoles.Remove(name1);
            }
            SaveRoles();
        }
    }

    public void Clear()
    {
        Log.Debug("Clear() called !!!!!");
        _userRoles.Clear();
        SaveRoles();
    }

    // Persists roles to a file
    public void SaveRoles()
    {
        var json = JsonSerializer.Serialize(_userRoles);
        File.WriteAllText(_filePath, json);
    }

    // Loads roles from a file
    public void LoadRoles()
    {
        if (File.Exists(_filePath))
        {
            var json = File.ReadAllText(_filePath);
            var data = JsonSerializer.Deserialize<Dictionary<string, HashSet<string>>>(json);
            if (data != null)
            {
                foreach (var kvp in data)
                {
                    _userRoles[kvp.Key] = kvp.Value;
                }
            }
        }
    }
}