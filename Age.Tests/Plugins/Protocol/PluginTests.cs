using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Protocol;

public class PluginTests
{
    // Helper to create a valid Bech32 plugin recipient string
    private static string MakePluginRecipient(string name)
        => Bech32.Encode($"age1{name}", new byte[] { 0x01, 0x02, 0x03 });

    // Helper to create a valid Bech32 plugin identity string (encode lowercase, then uppercase the whole thing)
    private static string MakePluginIdentity(string name)
        => Bech32.Encode($"age-plugin-{name.ToLowerInvariant()}-", new byte[] { 0x01, 0x02, 0x03 }).ToUpperInvariant();

    private sealed class TestCallbacks : IPluginCallbacks
    {
        public List<string> Messages { get; } = new();
        public List<(string Prompt, bool Secret)> SecretRequests { get; } = new();
        public string? SecretResponse { get; set; }
        public List<(string Message, string Yes, string? No)> Confirmations { get; } = new();
        public bool ConfirmResponse { get; set; } = true;

        public void DisplayMessage(string plugin, string message) => Messages.Add(message);

        public string? RequestValue(string plugin, string prompt)
        {
            SecretRequests.Add((prompt, false));
            return SecretResponse ?? "";
        }

        public char[]? RequestSecret(string plugin, string prompt)
        {
            SecretRequests.Add((prompt, true));
            return (SecretResponse ?? "").ToCharArray();
        }

        public bool Confirm(string plugin, string message, string yes, string? no)
        {
            Confirmations.Add((message, yes, no));
            return ConfirmResponse;
        }
    }

    // --- Plugin name extraction ---

    [Fact]
    public void PluginRecipient_ExtractPluginName_Valid()
    {
        var recipient = MakePluginRecipient("yubikey");
        Assert.Equal("yubikey", PluginRecipient.ExtractPluginName(recipient));
    }

    [Fact]
    public void PluginRecipient_ExtractPluginName_DifferentNames()
    {
        Assert.Equal("tpm", PluginRecipient.ExtractPluginName(MakePluginRecipient("tpm")));
        Assert.Equal("fido2hmac", PluginRecipient.ExtractPluginName(MakePluginRecipient("fido2hmac")));
    }

    [Fact]
    public void PluginIdentity_ExtractPluginName_Valid()
    {
        var identity = MakePluginIdentity("yubikey");
        Assert.Equal("yubikey", PluginIdentity.ExtractPluginName(identity));
    }

    [Fact]
    public void PluginIdentity_ExtractPluginName_DifferentNames()
    {
        Assert.Equal("tpm", PluginIdentity.ExtractPluginName(MakePluginIdentity("tpm")));
        Assert.Equal("fido2hmac", PluginIdentity.ExtractPluginName(MakePluginIdentity("fido2hmac")));
    }

    [Fact]
    public void PluginRecipient_Constructor_StoresPluginName()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("yubikey"));
        Assert.Equal("yubikey", recipient.PluginName);
    }

    [Fact]
    public void PluginIdentity_Constructor_StoresPluginName()
    {
        var identity = PluginIdentity.Parse(MakePluginIdentity("yubikey"));
        Assert.Equal("yubikey", identity.PluginName);
    }

    [Fact]
    public void PluginRecipient_PassesLabelsOn()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("yubikey"));
        Assert.IsAssignableFrom<IRecipientWithLabels>(recipient);
    }

    [Fact]
    public void PluginRecipient_ToString_ReturnsOriginalString()
    {
        var str = MakePluginRecipient("yubikey");
        var recipient = PluginRecipient.Parse(str);
        Assert.Equal(str, recipient.ToString());
    }

    [Fact]
    public void PluginIdentity_ToSecretString_ReturnsOriginalString()
    {
        var str = MakePluginIdentity("yubikey");
        var identity = PluginIdentity.Parse(str);
        Assert.Equal(str, identity.ToSecretString());
    }

    [Fact]
    public void PluginIdentity_ToString_IsRedacted()
    {
        var str = MakePluginIdentity("yubikey");
        var identity = PluginIdentity.Parse(str);
        Assert.Equal("PluginIdentity(yubikey)", identity.ToString());
    }

    // --- Plugin name validation (security: prevents arbitrary executable paths) ---

    [Theory]
    [InlineData("pwn/pwn")]   // forward slash -> relative path to Process.Start
    [InlineData("pwn\\pwn")]  // backslash (Windows separator)
    public void PluginRecipient_ExtractPluginName_InvalidChars_Throws(string name)
    {
        // Valid bech32 (valid checksum), but the name carries a disallowed character.
        var malicious = MakePluginRecipient(name);
        var ex = Assert.Throws<FormatException>(() => PluginRecipient.ExtractPluginName(malicious));
        Assert.Contains("invalid plugin name", ex.Message);
    }

    // A space is not printable ASCII, which Bech32 itself refuses (BIP-173), before any name is read.
    [Fact]
    public void PluginRecipient_ExtractPluginName_Space_Throws() =>
        Assert.Throws<FormatException>(() => PluginRecipient.ExtractPluginName(MakePluginRecipient("a b")));

    [Theory]
    [InlineData("pwn/pwn")]
    [InlineData("pwn\\pwn")]
    public void PluginIdentity_ExtractPluginName_InvalidChars_Throws(string name)
    {
        var malicious = MakePluginIdentity(name);
        var ex = Assert.Throws<FormatException>(() => PluginIdentity.ExtractPluginName(malicious));
        Assert.Contains("invalid plugin name", ex.Message);
    }

    [Fact]
    public void PluginRecipient_Constructor_PathSeparatorName_Throws()
    {
        // The separator must be rejected at construction, before any Process.Start can run.
        Assert.Throws<FormatException>(() => PluginRecipient.Parse(MakePluginRecipient("pwn/pwn")));
    }

    [Theory]
    [InlineData("yubikey")]
    [InlineData("fido2hmac")]
    [InlineData("se-cure_plugin.v2")]  // hyphen, underscore, dot, digit are all allowed
    public void ExtractPluginName_ValidNames_Accepted(string name)
    {
        Assert.Equal(name, PluginRecipient.ExtractPluginName(MakePluginRecipient(name)));
    }

    [Fact]
    public void PluginConnection_InvalidName_RefusesToLaunch()
    {
        // Defense in depth at the process sink itself.
        var ex = Assert.Throws<AgePluginException>(() => new PluginConnection("pwn/pwn", "recipient-v1"));
        Assert.Contains("invalid name", ex.Message);
    }

    [Theory]
    [InlineData("")]          // empty
    [InlineData("pwn/pwn")]   // forward slash
    [InlineData("pwn\\pwn")]  // backslash
    [InlineData("a b")]       // space
    [InlineData("a\tb")]      // tab
    public void PluginNameValidator_RejectsInvalid(string name)
    {
        Assert.False(PluginNameValidator.IsValid(name));
    }

    [Theory]
    [InlineData("yubikey")]
    [InlineData("fido2hmac")]
    [InlineData("se-cure_plugin.v2")]
    public void PluginNameValidator_AcceptsValid(string name)
    {
        Assert.True(PluginNameValidator.IsValid(name));
    }

    [Fact]
    public void PluginRecipient_ExtractPluginName_DegenerateHrp_ThrowsFormatException()
    {
        // HRP decodes to just "age" (no name) — must be a clean FormatException,
        // not the ArgumentOutOfRangeException that hrp[4..] would have thrown.
        var s = Bech32.Encode("age", new byte[] { 0x01, 0x02, 0x03 });
        Assert.Throws<FormatException>(() => PluginRecipient.ExtractPluginName(s));
    }

    [Fact]
    public void PluginIdentity_ExtractPluginName_DegenerateHrp_ThrowsFormatException()
    {
        // HRP decodes to exactly "age-plugin-" (no name) — must be a clean FormatException,
        // not the ArgumentOutOfRangeException that hrp[11..^1] would have thrown.
        var s = Bech32.Encode("age-plugin-", new byte[] { 0x01, 0x02, 0x03 });
        Assert.Throws<FormatException>(() => PluginIdentity.ExtractPluginName(s));
    }

    // --- PluginConnection stanza I/O roundtrip ---

    [Fact]
    public void PluginConnection_WriteAndRead_EmptyBody()
    {
        var buffer = new StringWriter();
        var conn = new PluginConnection(new StringReader(""), buffer);
        conn.WriteStanza("test-type", ["arg1", "arg2"], []);

        var output = buffer.ToString();
        Assert.Contains("-> test-type arg1 arg2\n", output);
        // Empty body should have empty line
        Assert.EndsWith("\n\n", output);

        // Now read it back
        var reader = new StringReader(output);
        var readConn = new PluginConnection(reader, new StringWriter());
        var result = readConn.ReadStanza();
        Assert.NotNull(result);
        Assert.Equal("test-type", result.Value.Type);
        Assert.Equal(["arg1", "arg2"], result.Value.Args);
        Assert.Empty(result.Value.Body);
    }

    [Fact]
    public void PluginConnection_WriteAndRead_WithBody()
    {
        var body = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 };
        var buffer = new StringWriter();
        var conn = new PluginConnection(new StringReader(""), buffer);
        conn.WriteStanza("data", [], body);

        var output = buffer.ToString();
        var reader = new StringReader(output);
        var readConn = new PluginConnection(reader, new StringWriter());
        var result = readConn.ReadStanza();
        Assert.NotNull(result);
        Assert.Equal("data", result.Value.Type);
        Assert.Empty(result.Value.Args);
        Assert.Equal(body, result.Value.Body);
    }

    [Fact]
    public void PluginConnection_WriteAndRead_LargeBody()
    {
        // Body that encodes to more than 64 chars (>= 49 bytes)
        var body = new byte[64];
        for (int i = 0; i < body.Length; i++) body[i] = (byte)(i & 0xFF);

        var buffer = new StringWriter();
        var conn = new PluginConnection(new StringReader(""), buffer);
        conn.WriteStanza("big", ["x"], body);

        var output = buffer.ToString();
        var reader = new StringReader(output);
        var readConn = new PluginConnection(reader, new StringWriter());
        var result = readConn.ReadStanza();
        Assert.NotNull(result);
        Assert.Equal(body, result.Value.Body);
    }

    [Fact]
    public void PluginConnection_ReadStanza_ReturnsNullAtEof()
    {
        var conn = new PluginConnection(new StringReader(""), new StringWriter());
        Assert.Null(conn.ReadStanza());
    }

    [Fact]
    public void PluginConnection_ReadStanza_ThrowsOnBadPrefix()
    {
        var conn = new PluginConnection(new StringReader("bad line\n"), new StringWriter());
        Assert.Throws<AgePluginException>(() => conn.ReadStanza());
    }

    // --- PluginRecipient.Wrap protocol simulation ---

    [Fact]
    public void PluginRecipient_Wrap_BasicProtocol()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);
        var fileKey = new byte[16];
        for (int i = 0; i < 16; i++) fileKey[i] = (byte)i;

        // Prepare plugin responses: recipient-stanza, then done
        var wrappedBody = new byte[] { 0xAA, 0xBB, 0xCC };
        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        // Write what the plugin would send back
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519", "ephemeral-key-b64"], wrappedBody);
        mockConn.WriteStanza("done", [], []);

        var pluginResponse = pluginOutput.ToString();

        // Now create connection that reads plugin response and captures our writes
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);

        var result = Assert.Single(recipient.WrapWithConnection(conn, fileKey).Stanzas);

        Assert.Equal("X25519", result.Type);
        Assert.Equal(["ephemeral-key-b64"], result.Args);
        Assert.Equal(wrappedBody, result.Body);

        // Verify Phase 1 output contains expected stanzas
        var sent = capturedOutput.ToString();
        Assert.Contains("-> add-recipient", sent);
        Assert.Contains("-> wrap-file-key", sent);
        Assert.Contains("-> done", sent);

        // Advertised, because the labels the plugin replies with are passed on and enforced
        // across every recipient of the file (once, S6, they were dropped silently instead).
        Assert.Contains("-> extension-labels", sent);
    }

    [Fact]
    public void PluginRecipient_Wrap_PassesTheLabelsThePluginDeclares()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("lbl"));

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("labels", ["postquantum", "acme"], []);
        mockConn.WriteStanza("recipient-stanza", ["0", "lbl", "arg"], [0x01]);
        mockConn.WriteStanza("done", [], []);

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginOutput.ToString()), capturedOutput);
        var (stanzas, labels) = recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Single(stanzas);
        Assert.Equal(["postquantum", "acme"], labels);

        // Both the labels and the stanza acknowledged, nothing refused as unsupported.
        var sent = capturedOutput.ToString();
        Assert.Contains("-> extension-labels", sent);
        Assert.DoesNotContain("-> unsupported", sent);
    }

    // As age-plugin.md says: no labels reply means the empty set.
    [Fact]
    public void PluginRecipient_Wrap_WithoutALabelsReply_HasNoLabels()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("lbl"));

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("recipient-stanza", ["0", "lbl", "arg"], [0x01]);
        mockConn.WriteStanza("done", [], []);

        var conn = new PluginConnection(new StringReader(pluginOutput.ToString()), new StringWriter());

        Assert.Empty(recipient.WrapWithConnection(conn, new byte[16]).Labels);
    }

    [Fact]
    public void PluginRecipient_Wrap_LabelsDeclaredTwice_IsAProtocolError()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("lbl"));

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("labels", ["a"], []);
        mockConn.WriteStanza("labels", ["b"], []);

        var conn = new PluginConnection(new StringReader(pluginOutput.ToString()), new StringWriter());

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("labels twice", ex.Message);
    }

    [Fact]
    public void PluginRecipient_Wrap_ErrorStanza_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("error", [], System.Text.Encoding.UTF8.GetBytes("something went wrong"));
        var pluginResponse = pluginOutput.ToString();

        var clientOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), clientOutput);
        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("something went wrong", ex.Message);

        // Acknowledged before failing, as the spec requires and go-age does.
        Assert.EndsWith("-> ok\n\n", clientOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_UnknownStanza_RespondsUnsupported()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);

        var wrappedBody = new byte[] { 0x01 };
        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("grease", ["abc"], new byte[] { 0xFF });
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], wrappedBody);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = Assert.Single(recipient.WrapWithConnection(conn, new byte[16]).Stanzas);

        Assert.Equal("X25519", result.Type);
        // Should have sent "unsupported" for the grease stanza
        Assert.Contains("-> unsupported", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_MsgStanza_CallsDisplayMessage()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks();
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("msg", [], System.Text.Encoding.UTF8.GetBytes("Touch your YubiKey"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Single(callbacks.Messages);
        Assert.Equal("Touch your YubiKey", callbacks.Messages[0]);
    }

    [Fact]
    public void PluginRecipient_Wrap_RequestSecret_CallsCallback()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { SecretResponse = "my-pin-1234" };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-secret", [], System.Text.Encoding.UTF8.GetBytes("Enter PIN:"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Single(callbacks.SecretRequests);
        Assert.Equal("Enter PIN:", callbacks.SecretRequests[0].Prompt);
        Assert.True(callbacks.SecretRequests[0].Secret);
        // Verify ok stanza was sent with the secret value
        Assert.Contains("-> ok", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_RequestSecret_NoCallbacks_SendsFail()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-secret", [], System.Text.Encoding.UTF8.GetBytes("Enter PIN:"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_RequestPublic_CallsCallback()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { SecretResponse = "user@example.com" };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-public", [], System.Text.Encoding.UTF8.GetBytes("Enter your name:"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Single(callbacks.SecretRequests);
        Assert.Equal("Enter your name:", callbacks.SecretRequests[0].Prompt);
        Assert.False(callbacks.SecretRequests[0].Secret);   // public value is not masked
        Assert.Contains("-> ok", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_RequestPublic_NoCallbacks_SendsFail()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-public", [], System.Text.Encoding.UTF8.GetBytes("Enter your name:"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_DoneWithoutStanza_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("without producing a recipient stanza", ex.Message);
    }

    // --- PluginIdentity.Unwrap protocol simulation ---

    [Fact]
    public void PluginIdentity_Unwrap_BasicProtocol()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);
        var fileKey = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                   0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10 };

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza>
        {
            new("X25519", ["some-arg"], new byte[] { 0xAA, 0xBB })
        };

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        Assert.Equal(fileKey, result);

        // Verify Phase 1 output
        var sent = capturedOutput.ToString();
        Assert.Contains("-> add-identity", sent);
        Assert.Contains("-> recipient-stanza 0 X25519 some-arg", sent);
        Assert.Contains("-> done", sent);
    }

    [Fact]
    public void PluginIdentity_Unwrap_MultipleStanzas()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        // Index 0: the client sends one file, so a conforming plugin answers for file 0.
        // This fixture used "1", which is now rejected (I4).
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza>
        {
            new("X25519", ["a1"], new byte[] { 0x01 }),
            new("scrypt", ["a2", "18"], new byte[] { 0x02 }),
        };

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        var sent = capturedOutput.ToString();
        // Both stanzas come from ONE header, so both carry FILE_INDEX 0. This previously
        // asserted 0 and 1, pinning a defect: numbering per stanza told the plugin it was
        // looking at two separate files.
        Assert.Contains("-> recipient-stanza 0 X25519 a1", sent);
        Assert.Contains("-> recipient-stanza 0 scrypt a2 18", sent);
    }

    [Fact]
    public void PluginIdentity_Unwrap_NoMatch_ReturnsNull()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.Null(result);
    }

    [Fact]
    public void PluginIdentity_Unwrap_InternalError_Throws()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("error", ["internal"], System.Text.Encoding.UTF8.GetBytes("plugin crashed"));
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, stanzas));
        Assert.Contains("plugin crashed", ex.Message);
    }

    // Every error is fatal, as in go-age (plugin/client.go): acknowledged with ok as the spec
    // requires, then reported with the plugin's own message. An identity error is how a plugin
    // says "wrong PIN" or "no token inserted", and a stanza error means the header is invalid;
    // swallowing them turned both into a bare "no identity matched".
    [Theory]
    [InlineData("identity", "0")]
    [InlineData("stanza", "0 0")]
    [InlineData("internal", "")]
    public void PluginIdentity_Unwrap_AnyError_AcknowledgesThenFailsWithTheMessage(string kind, string indices)
    {
        var identity = PluginIdentity.Parse(MakePluginIdentity("test"));

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        string[] args = [kind, .. indices.Split(' ', StringSplitOptions.RemoveEmptyEntries)];
        mockConn.WriteStanza("error", args, System.Text.Encoding.UTF8.GetBytes("wrong PIN"));
        mockConn.WriteStanza("done", [], []);

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var clientOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginOutput.ToString()), clientOutput);

        var ex = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, stanzas));
        Assert.Contains("wrong PIN", ex.Message);
        Assert.EndsWith("-> ok\n\n", clientOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_UnknownStanza_RespondsUnsupported()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("grease", [], new byte[] { 0xFF });
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        identity.UnwrapWithConnection(conn, stanzas);

        Assert.Contains("-> unsupported", capturedOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_RequestSecret_CallsCallback()
    {
        var identityStr = MakePluginIdentity("test");
        var callbacks = new TestCallbacks { SecretResponse = "my-pin" };
        var identity = PluginIdentity.Parse(identityStr, callbacks);
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-secret", [], System.Text.Encoding.UTF8.GetBytes("Enter PIN:"));
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        identity.UnwrapWithConnection(conn, stanzas);

        Assert.Single(callbacks.SecretRequests);
        Assert.Equal("Enter PIN:", callbacks.SecretRequests[0].Prompt);
    }

    [Fact]
    public void PluginIdentity_Unwrap_RequestPublic_CallsCallback()
    {
        var identityStr = MakePluginIdentity("test");
        var callbacks = new TestCallbacks { SecretResponse = "user@example.com" };
        var identity = PluginIdentity.Parse(identityStr, callbacks);
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-public", [], System.Text.Encoding.UTF8.GetBytes("Enter your name:"));
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        identity.UnwrapWithConnection(conn, stanzas);

        Assert.Single(callbacks.SecretRequests);
        Assert.Equal("Enter your name:", callbacks.SecretRequests[0].Prompt);
        Assert.False(callbacks.SecretRequests[0].Secret);   // public value is not masked
    }

    [Fact]
    public void PluginIdentity_Unwrap_MsgStanza_CallsDisplayMessage()
    {
        var identityStr = MakePluginIdentity("test");
        var callbacks = new TestCallbacks();
        var identity = PluginIdentity.Parse(identityStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("msg", [], System.Text.Encoding.UTF8.GetBytes("Touch your YubiKey"));
        mockConn.WriteStanza("file-key", ["0"], new byte[16]);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        identity.UnwrapWithConnection(conn, stanzas);

        Assert.Single(callbacks.Messages);
        Assert.Equal("Touch your YubiKey", callbacks.Messages[0]);
    }

    [Fact]
    public void PluginIdentity_Unwrap_ConfirmLabelNotBase64_Throws()
    {
        var identityStr = MakePluginIdentity("test");
        var callbacks = new TestCallbacks { ConfirmResponse = true };
        var identity = PluginIdentity.Parse(identityStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", ["yes-btn"], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, stanzas));
        Assert.Contains("not valid unpadded base64", ex.Message);
    }

    // --- Parsing tests ---

    [Fact]
    public void ParseRecipientsFile_PluginRecipient()
    {
        var pluginRecip = MakePluginRecipient("yubikey");
        var text = $"# plugin key\n{pluginRecip}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
        Assert.IsType<PluginRecipient>(parsed[0]);
        Assert.Equal(pluginRecip, parsed[0].ToString());
    }

    [Fact]
    public void ParseRecipientsFile_MlKem_NotTreatedAsPlugin()
    {
        // ML-KEM recipients start with age1pq and should NOT be treated as plugins
        using var pq = MlKem768X25519Identity.Generate();
        var text = $"{pq.Recipient}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
        Assert.IsType<MlKem768X25519Recipient>(parsed[0]);
    }

    [Fact]
    public void ParseRecipientsFile_X25519_NotTreatedAsPlugin()
    {
        // Standard age recipients have only one '1' and should NOT be treated as plugins
        using var x25519 = X25519Identity.Generate();
        var text = $"{x25519.Recipient}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
        Assert.IsType<X25519Recipient>(parsed[0]);
    }

    [Fact]
    public void ParseRecipientsFile_MixedWithPlugin()
    {
        using var x25519 = X25519Identity.Generate();
        var pluginRecip = MakePluginRecipient("yubikey");
        var text = $"{x25519.Recipient}\n{pluginRecip}\n";

        var parsed = Recipients.Parse(text);
        Assert.Equal(2, parsed.Count);
        Assert.IsType<X25519Recipient>(parsed[0]);
        Assert.IsType<PluginRecipient>(parsed[1]);
    }

    [Fact]
    public void ParseIdentityFile_PluginIdentity()
    {
        var pluginId = MakePluginIdentity("yubikey");
        var text = $"# plugin identity\n{pluginId}\n";

        var parsed = Identities.Parse(text);
        Assert.Single(parsed);
        var parsedPlugin = Assert.IsType<PluginIdentity>(parsed[0]);
        Assert.Equal(pluginId, parsedPlugin.ToSecretString());
    }

    [Fact]
    public void ParseIdentityFile_MixedWithPlugin()
    {
        using var x25519 = X25519Identity.Generate();
        var pluginId = MakePluginIdentity("yubikey");
        var text = $"{x25519.ToSecretString()}\n{pluginId}\n";

        var parsed = Identities.Parse(text);
        Assert.Equal(2, parsed.Count);
        Assert.IsType<X25519Identity>(parsed[0]);
        Assert.IsType<PluginIdentity>(parsed[1]);
    }

    [Fact]
    public void ParseRecipientsFile_WithCallbacks_PassedToPluginRecipient()
    {
        var pluginRecip = MakePluginRecipient("yubikey");
        var callbacks = new TestCallbacks();
        var text = $"{pluginRecip}\n";

        var parsed = Recipients.Parse(text, callbacks);
        Assert.Single(parsed);
        Assert.IsType<PluginRecipient>(parsed[0]);
    }

    [Fact]
    public void ParseIdentityFile_WithCallbacks_PassedToPluginIdentity()
    {
        var pluginId = MakePluginIdentity("yubikey");
        var callbacks = new TestCallbacks();
        var text = $"{pluginId}\n";

        var parsed = Identities.Parse(text, callbacks);
        Assert.Single(parsed);
        Assert.IsType<PluginIdentity>(parsed[0]);
    }

    // --- Default batch Unwrap on IIdentity ---

    [Fact]
    public void IIdentity_DefaultBatchUnwrap_IteratesCorrectly()
    {
        // Use a real X25519 identity to verify the default batch method works
        using var identity = X25519Identity.Generate();
        var fileKey = new byte[16];
        for (int i = 0; i < 16; i++) fileKey[i] = (byte)i;

        // Create a stanza that matches this identity
        var stanza = identity.Recipient.WrapSingle(fileKey);

        // Create a non-matching stanza
        using var other = X25519Identity.Generate();
        var otherStanza = other.Recipient.WrapSingle(fileKey);

        // Batch unwrap with the matching stanza second (cast to IIdentity for default method)
        var stanzas = new List<Stanza> { otherStanza, stanza };
        var result = ((IIdentity)identity).UnwrapOrNull(stanzas);
        Assert.NotNull(result);
        Assert.Equal(fileKey, result);
    }

    [Fact]
    public void IIdentity_DefaultBatchUnwrap_NoMatch_ReturnsNull()
    {
        using var identity = X25519Identity.Generate();
        using var other = X25519Identity.Generate();
        var stanza = other.Recipient.WrapSingle(new byte[16]);

        var result = ((IIdentity)identity).UnwrapOrNull(new List<Stanza> { stanza });
        Assert.Null(result);
    }

    // --- AgeEncrypt.Decrypt still works with existing identities ---

    [Fact]
    public void AgeEncrypt_Decrypt_X25519_StillWorks()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "Hello, batch unwrap!"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(encInput, encOutput);

        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        new Identities(identity).Decrypt(encOutput, decOutput);
        Assert.Equal(plaintext, decOutput.ToArray());
    }

    [Fact]
    public void AgeEncrypt_Decrypt_Scrypt_StillWorks()
    {
        var plaintext = "Hello, scrypt!"u8.ToArray();
        var passphrase = "test-passphrase";

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(new Passphrase(passphrase, 10)).Encrypt(encInput, encOutput);

        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        new Identities(new Passphrase(passphrase)).Decrypt(encOutput, decOutput);
        Assert.Equal(plaintext, decOutput.ToArray());
    }

    // --- Confirm callback ---

    [Fact]
    public void PluginRecipient_Wrap_ConfirmStanza_CallsCallback()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { ConfirmResponse = true };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [Base64Unpadded.Encode("yes-btn"u8), Base64Unpadded.Encode("no-btn"u8)], System.Text.Encoding.UTF8.GetBytes("Allow access?"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Single(callbacks.Confirmations);
        Assert.Equal("Allow access?", callbacks.Confirmations[0].Message);
        Assert.Equal("yes-btn", callbacks.Confirmations[0].Yes);
        Assert.Equal("no-btn", callbacks.Confirmations[0].No);
        Assert.Contains("-> ok yes", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_Wrap_ConfirmDenied_SendsOkNo()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { ConfirmResponse = false };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [Base64Unpadded.Encode("yes-btn"u8)], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Contains("-> ok no", capturedOutput.ToString());
        Assert.DoesNotContain("-> fail", capturedOutput.ToString());
    }

    // Previously named ..._UsesDefaults and asserting that a zero-argument confirm was answered
    // with a fabricated "yes" label. That was the defect (I5): the spec's form is
    // (confirm, Base64(YES_STRING) [Base64(NO_STRING)]; MESSAGE), so the yes label is mandatory.
    // Inventing one showed the user a prompt whose affirmative button text the library made up,
    // and answered a malformed command as though it were well formed. go-age rejects it.
    [Fact]
    public void PluginRecipient_Wrap_ConfirmWithoutLabels_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { ConfirmResponse = true };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("malformed confirm stanza", ex.Message);
        Assert.Empty(callbacks.Confirmations);
    }

    [Fact]
    public void PluginRecipient_Wrap_ConfirmLabelNotBase64_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var callbacks = new TestCallbacks { ConfirmResponse = true };
        var recipient = PluginRecipient.Parse(recipientStr, callbacks);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", ["yes-btn"], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        var pluginResponse = pluginOutput.ToString();

        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("not valid unpadded base64", ex.Message);
    }

    [Fact]
    public void PluginRecipient_Wrap_ConfirmNoCallbacks_SendsFail()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        recipient.WrapWithConnection(conn, new byte[16]);

        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    // --- Additional coverage: PluginConnection edge cases ---

    [Fact]
    public void PluginConnection_WriteAndRead_ExactMultipleOf64Body()
    {
        // 48 bytes encodes to exactly 64 base64 chars — tests the extra empty final line branch
        var body = new byte[48];
        for (int i = 0; i < body.Length; i++) body[i] = (byte)i;

        var buffer = new StringWriter();
        var conn = new PluginConnection(new StringReader(""), buffer);
        conn.WriteStanza("exact", [], body);

        var output = buffer.ToString();
        var reader = new StringReader(output);
        var readConn = new PluginConnection(reader, new StringWriter());
        var result = readConn.ReadStanza();
        Assert.NotNull(result);
        Assert.Equal(body, result.Value.Body);
    }

    [Fact]
    public void PluginConnection_ReadStanza_EofDuringBody_Throws()
    {
        // Stanza header with no body lines following
        var conn = new PluginConnection(new StringReader("-> test\n"), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => conn.ReadStanza());
        Assert.Equal("the plugin's output ended partway through a stanza", ex.Message);
    }

    [Fact]
    public void PluginConnection_ReadStanza_BodyLineTooLong_Throws()
    {
        // Stanza header followed by a body line > 64 chars
        var longLine = new string('A', 65);
        var conn = new PluginConnection(new StringReader($"-> test\n{longLine}\n"), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => conn.ReadStanza());
        Assert.Contains("exceeds 64 characters", ex.Message);
    }

    [Fact]
    public void PluginConnection_ReadStanza_EmptyType_Throws()
    {
        var conn = new PluginConnection(new StringReader("-> \n\n"), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => conn.ReadStanza());
        Assert.Contains("at least a type", ex.Message);
    }

    [Fact]
    public void PluginConnection_Dispose_WithoutProcess_NoThrow()
    {
        var conn = new PluginConnection(new StringReader(""), new StringWriter());
        conn.Dispose(); // should not throw
    }

    // --- Additional coverage: PluginRecipient edge cases ---

    [Fact]
    public void PluginRecipient_Wrap_RecipientStanzaMissingArgs_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        // recipient-stanza with only 1 arg (missing type)
        mockConn.WriteStanza("recipient-stanza", ["0"], new byte[] { 0x01 });
        var pluginResponse = pluginOutput.ToString();

        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("missing file index or type", ex.Message);
    }

    [Fact]
    public void PluginRecipient_Wrap_UnexpectedEof_Throws()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr);

        // Empty plugin output — EOF immediately
        var conn = new PluginConnection(new StringReader(""), new StringWriter());
        Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
    }

    [Fact]
    public void PluginRecipient_Wrap_MsgWithoutCallbacks_SendsFailAndContinues()
    {
        var recipientStr = MakePluginRecipient("test");
        var recipient = PluginRecipient.Parse(recipientStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("msg", [], System.Text.Encoding.UTF8.GetBytes("info"));
        mockConn.WriteStanza("recipient-stanza", ["0", "X25519"], new byte[] { 0x01 });
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = Assert.Single(recipient.WrapWithConnection(conn, new byte[16]).Stanzas);

        Assert.Equal("X25519", result.Type);
        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginRecipient_ExtractPluginName_InvalidHrp_Throws()
    {
        // Encode with an HRP that doesn't start with "age"
        var badStr = Bech32.Encode("notage1foo", new byte[] { 0x01 });
        Assert.Throws<FormatException>(() => PluginRecipient.ExtractPluginName(badStr));
    }

    // --- Additional coverage: PluginIdentity edge cases ---

    [Fact]
    public void PluginIdentity_Unwrap_MsgWithoutCallbacks_SendsFailAndContinues()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr); // no callbacks
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("msg", [], System.Text.Encoding.UTF8.GetBytes("info"));
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_RequestSecretNoCallbacks_SendsFail()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("request-secret", [], System.Text.Encoding.UTF8.GetBytes("PIN:"));
        mockConn.WriteStanza("file-key", ["0"], new byte[16]);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_ConfirmNoCallbacks_SendsFail()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr); // no callbacks

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        mockConn.WriteStanza("file-key", ["0"], new byte[16]);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        Assert.Contains("-> fail", capturedOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_ConfirmCallsCallback()
    {
        var identityStr = MakePluginIdentity("test");
        var callbacks = new TestCallbacks { ConfirmResponse = true };
        var identity = PluginIdentity.Parse(identityStr, callbacks);
        var fileKey = new byte[16];

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("confirm", [Base64Unpadded.Encode("yes-btn"u8), Base64Unpadded.Encode("no-btn"u8)], System.Text.Encoding.UTF8.GetBytes("Allow?"));
        mockConn.WriteStanza("file-key", ["0"], fileKey);
        mockConn.WriteStanza("done", [], []);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var capturedOutput = new StringWriter();
        var conn = new PluginConnection(new StringReader(pluginResponse), capturedOutput);
        var result = identity.UnwrapWithConnection(conn, stanzas);

        Assert.NotNull(result);
        Assert.Single(callbacks.Confirmations);
        Assert.Equal("Allow?", callbacks.Confirmations[0].Message);
        Assert.Equal("yes-btn", callbacks.Confirmations[0].Yes);
        Assert.Equal("no-btn", callbacks.Confirmations[0].No);
        Assert.Contains("-> ok yes", capturedOutput.ToString());
    }

    [Fact]
    public void PluginIdentity_Unwrap_FileKeyMissingIndex_Throws()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);

        var pluginOutput = new StringWriter();
        var mockConn = new PluginConnection(new StringReader(""), pluginOutput);
        mockConn.WriteStanza("file-key", [], new byte[16]);
        var pluginResponse = pluginOutput.ToString();

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(pluginResponse), new StringWriter());
        var ex = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, stanzas));
        Assert.Contains("unexpected file index", ex.Message);
    }

    [Fact]
    public void PluginIdentity_Unwrap_UnexpectedEof_Throws()
    {
        var identityStr = MakePluginIdentity("test");
        var identity = PluginIdentity.Parse(identityStr);

        var stanzas = new List<Stanza> { new("X25519", [], new byte[] { 0x01 }) };
        var conn = new PluginConnection(new StringReader(""), new StringWriter());
        Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, stanzas));
    }

    [Fact]
    public void PluginIdentity_ExtractPluginName_InvalidHrp_Throws()
    {
        var badStr = Bech32.Encode("not-a-plugin-", new byte[] { 0x01 });
        Assert.Throws<FormatException>(() => PluginIdentity.ExtractPluginName(badStr));
    }
}
