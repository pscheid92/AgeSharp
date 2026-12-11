using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Format.Headers;
using Xunit;

namespace Age.Tests.Format.Headers;

/// <summary>
/// The header's MAC is compared whole. A comparison that stopped short would pass every test
/// that damages the MAC's first byte, or the header it covers.
/// </summary>
public class HeaderMacTests
{
    public static TheoryData<int> EveryByteOfTheMac => [.. Enumerable.Range(0, 32)];

    [Theory]
    [MemberData(nameof(EveryByteOfTheMac))]
    public void AFileWithOneByteOfItsMacChanged_FailsAuthentication(int index)
    {
        using var identity = X25519Identity.Generate();
        var file = new Recipients(identity.Recipient).Encrypt("the payload"u8);

        var changed = WithMacByteChanged(file, index);

        // Still a well-formed header, so the refusal is the MAC's and not the parser's.
        Assert.Single(AgeHeader.Read(new MemoryStream(changed)).Stanzas);

        var ex = Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).Decrypt(changed));
        Assert.Equal("header MAC verification failed", ex.Message);
    }

    [Fact]
    public void TheFileAsWritten_Decrypts()
    {
        using var identity = X25519Identity.Generate();
        var file = new Recipients(identity.Recipient).Encrypt("the payload"u8);

        Assert.Equal("the payload"u8.ToArray(), new Identities(identity).Decrypt(file));
    }

    // The first identity to open a stanza decides the file key, and a MAC that fails under it
    // fails the file. Trying the remaining identities in search of a key the MAC accepts would
    // let whoever wrote the header pick which key decrypts. go-age stops there too (age.go,
    // decryptHdr: "bad header MAC").
    [Fact]
    public void AMacThatFailsUnderTheFirstKeyFound_FailsTheFile_WithoutTryingTheNextIdentity()
    {
        using var first = X25519Identity.Generate();
        using var second = X25519Identity.Generate();
        var file = AStanzaForEachMacdForTheSecond(first, second);

        // The file is sound for the second identity alone...
        Assert.Equal("for the second"u8.ToArray(), new Identities(second).Decrypt(file));

        // ...but the first, tried first, opens its stanza and the MAC fails under that key.
        var ex = Assert.Throws<AgeAuthenticationException>(() => new Identities(first, second).Decrypt(file));
        Assert.Equal("header MAC verification failed", ex.Message);
    }

    [SkippableFact]
    public void Interop_AMacThatFailsUnderTheFirstKeyFound_FailsTheFileInGoAgeToo()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var first = X25519Identity.Generate();
        using var second = X25519Identity.Generate();
        var file = AStanzaForEachMacdForTheSecond(first, second);

        Assert.Equal("for the second"u8.ToArray(), AgeCli.Decrypt(second.ToSecretString(), file));
        var ex = Assert.Throws<InvalidOperationException>(() =>
            AgeCli.Decrypt($"{first.ToSecretString()}\n{second.ToSecretString()}\n", file));
        Assert.Contains("bad header MAC", ex.Message, StringComparison.Ordinal);
    }

    // A header with a stanza for each identity, each wrapping a different file key, with the MAC
    // and the payload made under the second's.
    private static byte[] AStanzaForEachMacdForTheSecond(X25519Identity first, X25519Identity second)
    {
        var forFirst = new Recipients(first.Recipient).Encrypt("for the first"u8);
        var forSecond = new Recipients(second.Recipient).Encrypt("for the second"u8);

        var header = AgeHeader.Read(new MemoryStream(forSecond));
        using var secondKey = new Identities(second).UnwrapFileKey(header);

        byte[] macCovers = [.. "age-encryption.org/v1\n"u8, .. StanzaLines(forFirst), .. StanzaLines(forSecond), .. "---"u8];
        var mac = Header.ComputeMac(secondKey.Bytes, macCovers);

        return [.. macCovers, .. Encoding.ASCII.GetBytes($" {Base64Unpadded.Encode(mac)}\n"), .. forSecond[(int)header.PayloadOffset!.Value..]];
    }

    // The lines between the version line and the MAC line.
    private static byte[] StanzaLines(byte[] file)
    {
        var start = file.AsSpan().IndexOf((byte)'\n') + 1;
        var end = file.AsSpan().IndexOf("\n--- "u8) + 1;
        return file[start..end];
    }

    // The MAC line is "--- " and 43 characters of unpadded base64, the header's last line.
    private static byte[] WithMacByteChanged(byte[] file, int index)
    {
        const int encodedLength = 43;

        var start = file.AsSpan().IndexOf("\n--- "u8) + 5;
        var mac = Base64Unpadded.Decode(Encoding.ASCII.GetString(file, start, encodedLength));
        Assert.Equal(32, mac.Length);
        Assert.Equal((byte)'\n', file[start + encodedLength]);

        mac[index] ^= 0x01;

        byte[] changed = [.. file];
        Encoding.ASCII.GetBytes(Base64Unpadded.Encode(mac)).CopyTo(changed, start);
        return changed;
    }
}
