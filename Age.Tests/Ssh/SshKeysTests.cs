using System.Diagnostics;
using AgeSharp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Age.Tests.Ssh;

/// <summary>
/// The test helpers' OpenSSH RSA keys are OpenSSH's: the RSA tests read real openssh-key-v1 keys,
/// where they used to read PKCS#1 DER under the OpenSSH label, which is what BouncyCastle writes
/// and neither OpenSSH nor go-age reads (review of 2026-11-30).
/// </summary>
public class SshKeysTests
{
    [SkippableFact]
    public void Interop_SshKeygenReadsTheHelpersOpenSshRsaKey_AsTheSameKey()
    {
        var sshKeygen = ReferenceCli.Find("ssh-keygen");
        Skip.If(sshKeygen is null, "ssh-keygen not found on PATH");

        var key = SshKeys.NewRsaKey();
        var file = Path.Combine(Path.GetTempPath(), "agesharp-key-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(file, SshKeys.RsaOpenSshPem(key));

        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        try
        {
            var start = new ProcessStartInfo(sshKeygen!, ["-y", "-f", file]) { RedirectStandardOutput = true, RedirectStandardError = true };
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEnd();
            var error = process.StandardError.ReadToEnd();
            process.WaitForExit();

            Assert.True(process.ExitCode == 0, $"ssh-keygen -y: {error}");
            Assert.Equal(SshKeys.RsaAuthorizedKey(key).Split(' ')[..2], output.Trim().Split(' ')[..2]);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void TheHelpersOpenSshRsaKey_IsReadAsAnRsaIdentity_ThatDecryptsForItsRecipient()
    {
        var key = SshKeys.NewRsaKey();
        using var identity = Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(SshKeys.RsaOpenSshPem(key)));

        var ciphertext = new Recipients(Recipients.ParseOne(SshKeys.RsaAuthorizedKey(key))).Encrypt("x"u8.ToArray());

        Assert.Equal("x"u8.ToArray(), new Identities(identity).Decrypt(ciphertext));
    }

    // The legacy encrypted PEM carries PKCS#1, which Go reads with x509 once it has decrypted
    // it: wrong CRT values are refused there too, if only once the passphrase has opened it.
    // Where the platform's RSA checks the CRT values on import (OpenSSL on Linux), SSH.NET
    // refuses the key before AgeSharp sees it, and that is reported as a wrong passphrase: a
    // damaged key and a wrong passphrase cannot be told apart in this format.
    [Fact]
    public void ALegacyEncryptedPemWithAWrongCrtValue_IsRefusedOnceOpened()
    {
        var key = SshKeys.NewRsaKey();
        var wrong = new RsaPrivateCrtKeyParameters(key.Modulus, key.PublicExponent, key.Exponent, key.P, key.Q,
            key.DP.Subtract(BigInteger.Two), key.DQ, key.QInv);
        var pem = new StringWriter();
        var writer = new PemWriter(pem);
        writer.WriteObject(new MiscPemGenerator(wrong, "AES-128-CBC", "hunter2".ToCharArray(), new SecureRandom()));
        writer.Writer.Flush();

        var recipient = Recipients.ParseOne(SshKeys.RsaAuthorizedKey(key));
        using var identity = Assert.IsType<EncryptedSshIdentity>(SshIdentity.Parse(pem.ToString(), SshKeys.RsaAuthorizedKey(key), () => "hunter2".ToCharArray()));
        var ciphertext = new Recipients(recipient).Encrypt("x"u8.ToArray());

        var ex = Assert.ThrowsAny<AgeException>(() => new Identities(identity).Decrypt(ciphertext));

        Assert.True(ex.ToString().Contains("CRT values do not belong", StringComparison.Ordinal)
                    || ex is AgeAuthenticationException, ex.ToString());
    }
}
