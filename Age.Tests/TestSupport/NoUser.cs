using AgeSharp;

namespace Age.Tests;

/// <summary>Allows plugins where there is nobody to talk to: what a plugin asks for, it does not get.</summary>
internal sealed class NoUser : IPluginCallbacks
{
    public void DisplayMessage(string plugin, string message) { }
    public char[]? RequestSecret(string plugin, string prompt) => null;
    public string? RequestValue(string plugin, string prompt) => null;
    public bool Confirm(string plugin, string message, string yes, string? no) => false;
}
