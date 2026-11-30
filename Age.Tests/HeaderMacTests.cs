using System.Text;
using AgeSharp;
using AgeSharp.Crypto;
using Xunit;

namespace Age.Tests;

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
