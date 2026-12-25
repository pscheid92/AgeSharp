using AgeSharp;
using AgeSharp.Ssh.Keys;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// The key in a key file is its first whole PEM block, as Go's <c>pem.Decode</c> finds it for
/// go-age, whatever stands before and after it. Blocks that are not whole are in
/// <see cref="SshKeysGoAgeRefusesTests"/>.
/// </summary>
public class PemBlockTests
{
    private static readonly string Ed25519 = SshKeys.Ed25519Pem();
    private static readonly string Rsa = SshKeys.RsaPem();

    // By name, as one of the keys is new in each run.
    private static readonly Dictionary<string, (string File, string Key)> Files = new()
    {
        ["text before and after it"] = ($"my-key -- mine\n{Ed25519}more text\n", Ed25519),
        ["another key after it"] = (Ed25519 + Rsa, Ed25519),
        ["an indented key before it"] = ($" {Rsa.Replace("\n", "\n ")}\n{Ed25519}", Ed25519),
        ["a block before it that is not base64"] = ($"-----BEGIN PRIVATE KEY-----\n****\n-----END PRIVATE KEY-----\n{Ed25519}", Ed25519),
        ["a block before it that has only headers"] = ($"-----BEGIN PRIVATE KEY-----\nComment: x\n-----END PRIVATE KEY-----\n{Ed25519}", Ed25519),
        ["a BEGIN line before it that has no END line"] = ($"-----BEGIN PRIVATE KEY-----\nAAAA\n{Ed25519}", Ed25519),
        ["another format named before it"] = ($"BEGIN OPENSSH PRIVATE KEY\n{Rsa}", Rsa),
        ["headers that do not say it is encrypted"] = (Rsa.Replace("KEY-----\nM", "KEY-----\nProc-Type: 4,MIC-CLEAR\nComment: ENCRYPTED\n\nM"), Rsa),
        ["spaces, tabs and a CR at the end of each line"] = (Ed25519.Replace("\n", " \t\r\n"), Ed25519),
        ["no line end after it"] = (Ed25519.TrimEnd('\n'), Ed25519),
    };

    public static TheoryData<string> FilesWithOneKeyToFind => [.. Files.Keys];

    [Theory]
    [MemberData(nameof(FilesWithOneKeyToFind))]
    public void TheFirstWholeBlock_IsTheKey(string what)
    {
        var (file, key) = Files[what];

        Assert.Equal(PublicKeyOf(key), PublicKeyOf(file));
    }

    // go-age's command reads a file as PEM only if it starts with a BEGIN line; its library, which
    // GoAgeParsingTests asks, passes over text before that.
    public static TheoryData<string> FilesForGoAgesCommand =>
        [.. Files.Where(file => file.Value.File.TrimStart().StartsWith("-----BEGIN")).Select(file => file.Key)];

    [SkippableTheory]
    [MemberData(nameof(FilesForGoAgesCommand))]
    public void Interop_GoAge_FindsTheSameKey(string what)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var (file, key) = Files[what];

        var ciphertext = AgeCli.Encrypt("x"u8.ToArray(), armored: false, PublicKeyOf(key));

        Assert.Equal("x"u8.ToArray(), AgeCli.Decrypt(file, ciphertext));
    }

    [Fact]
    public void Dispose_ClearsTheKey()
    {
        var block = PemBlock.Read(Ed25519);
        var key = block.Content;
        Assert.Contains(key, b => b != 0);

        block.Dispose();

        Assert.DoesNotContain(key, b => b != 0);
    }

    private static string PublicKeyOf(string file) => SshIdentity.Parse(file).Recipient.ToString()!;
}
