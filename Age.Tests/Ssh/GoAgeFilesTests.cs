using AgeSharp;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// Files go-age wrote, kept in the repository, so that the SSH recipient types are checked
/// against another implementation on every run, with or without the <c>age</c> CLI on PATH.
/// The C2SP vectors have no SSH cases, and the interop tests skip without the binary.
/// </summary>
/// <remarks>
/// Made with age v1.4.0, to the unprotected keys beside the protected ones in
/// TestData/EncryptedSsh:
/// <code>
/// printf 'encrypted by go-age 1.4.0 to an ssh-ed25519 key\n' | age -R EncryptedSsh/ed25519_plain.pub -o GoAge/ssh_ed25519.age
/// printf 'encrypted by go-age 1.4.0 to an ssh-rsa key\n' | age -R EncryptedSsh/rsa_plain.pub -o GoAge/ssh_rsa.age
/// </code>
/// A wrong ssh-ed25519 tweak or a wrong RSA-OAEP label would still pass every test that
/// encrypts and decrypts with AgeSharp alone; these files would not decrypt.
/// </remarks>
public class GoAgeFilesTests
{
    [Theory]
    [InlineData("ssh_ed25519.age", "ed25519_plain", "encrypted by go-age 1.4.0 to an ssh-ed25519 key\n")]
    [InlineData("ssh_rsa.age", "rsa_plain", "encrypted by go-age 1.4.0 to an ssh-rsa key\n")]
    public void AFileGoAgeEncryptedToAnSshKey_Decrypts(string file, string key, string plaintext)
    {
        using var identity = SshIdentity.Parse(File.ReadAllText(TestData("EncryptedSsh", key)));

        var decrypted = new Identities(identity).Decrypt(File.ReadAllBytes(TestData("GoAge", file)));

        Assert.Equal(plaintext, System.Text.Encoding.ASCII.GetString(decrypted));
    }

    private static string TestData(string folder, string name) =>
        Path.Combine(AppContext.BaseDirectory, "TestData", folder, name);
}
