using System.Buffers.Binary;
using System.Security.Cryptography;
using AgeSharp;
using AgeSharp.Crypto.Aead;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// A file of 1 PiB, read at places where its offsets and the numbers of its chunks go beyond 32 bits.
/// It exists only as a function of the position: a chunk is encrypted when it is read. The test
/// numbers the chunks itself, as the specification says, since the library's numbering is tested.
/// </summary>
public class HugeFileTests
{
    private const long Size = (1L << 50) + 12_345;
    private const int Chunk = 64 * 1024;

    // Around the numbers that no longer fit an int or a uint, as an offset and then as a chunk's number.
    public static TheoryData<long> Places =>
    [
        0, 1L << 31, 1L << 32, Chunk * (1L << 31), Chunk * (1L << 32), Chunk * (1L << 33) + 5, Size - 1,
    ];

    [Theory]
    [MemberData(nameof(Places))]
    public async Task EveryPlace_IsRead(long place)
    {
        using var alice = X25519Identity.Generate();
        var file = new HugeFile(alice);
        await using var reader = await new Identities(alice).DecryptReaderAsync(file);
        Assert.Equal(Size, reader.Length);

        // From within a chunk before it into one after it.
        var from = Math.Max(0, place - 100_000);
        var expected = Enumerable.Range(0, (int)Math.Min(200_000, Size - from)).Select(i => HugeFile.PlaintextAt(from + i)).ToArray();
        var actual = new byte[expected.Length];

        reader.Position = from;
        reader.ReadExactly(actual);
        Assert.Equal(expected, actual);

        reader.Seek(from - Size, SeekOrigin.End);
        await reader.ReadExactlyAsync(actual);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ADamagedChunkBeyondTheFirstFourBillion_IsRefused()
    {
        const long damaged = (1L << 32) + 3;
        using var alice = X25519Identity.Generate();
        using var reader = new Identities(alice).DecryptReader(new HugeFile(alice) { DamagedChunk = damaged });

        reader.Position = (damaged - 1) * Chunk;
        reader.ReadExactly(new byte[Chunk]);

        var ex = Assert.Throws<AgeAuthenticationException>(() => reader.ReadByte());
        Assert.Contains($"payload chunk {damaged} ", ex.Message);
    }

    /// <summary>The file: a real header, and a payload whose chunks are made when they are read.</summary>
    private sealed class HugeFile : Stream
    {
        private const int EncryptedChunk = Chunk + 16;
        private const long Chunks = (Size + Chunk - 1) / Chunk;

        private readonly byte[] _start;
        private readonly byte[] _payloadKey;
        private byte[] _chunk = [];
        private long _chunkNumber = -1;

        public HugeFile(X25519Identity identity)
        {
            var header = AgeHeader.Read(new MemoryStream(new Recipients(identity.Recipient).Encrypt([])));
            using var fileKey = new Identities(identity).UnwrapFileKey(header);
            var nonce = RandomNumberGenerator.GetBytes(16);

            _start = [.. header.ToBytes(), .. nonce];
            _payloadKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey.Bytes.ToArray(), 32, nonce, "payload"u8.ToArray());
        }

        public long DamagedChunk { get; init; } = -1;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _start.Length + Size + Chunks * 16;
        public override long Position { get; set; }

        /// <summary>A byte that differs from chunk to chunk and within one.</summary>
        public static byte PlaintextAt(long position) => (byte)((ulong)position * 0x9E3779B97F4A7C15 >> 56);

        public override int Read(byte[] buffer, int offset, int count)
        {
            var rest = Position < _start.Length ? _start.AsSpan((int)Position) : RestOfChunk(Position - _start.Length);
            var read = Math.Min(count, rest.Length);

            rest[..read].CopyTo(buffer.AsSpan(offset));
            Position += read;
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin) => Position = offset + origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => Position,
            _ => Length,
        };

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private Span<byte> RestOfChunk(long inPayload)
        {
            var number = inPayload / EncryptedChunk;

            if (number >= Chunks)
                return [];

            if (number != _chunkNumber)
                (_chunk, _chunkNumber) = (Encrypt(number), number);

            var at = (int)(inPayload % EncryptedChunk);
            return at < _chunk.Length ? _chunk.AsSpan(at) : [];
        }

        // The specification's STREAM: a nonce of the chunk's number in 11 bytes, big-endian, and a last
        // byte that is 1 for the final chunk.
        private byte[] Encrypt(long number)
        {
            var from = number * Chunk;
            var plaintext = new byte[Math.Min(Chunk, Size - from)];

            for (var i = 0; i < plaintext.Length; i++)
                plaintext[i] = PlaintextAt(from + i);

            var nonce = new byte[12];
            BinaryPrimitives.WriteInt64BigEndian(nonce.AsSpan(3), number);
            nonce[11] = number == Chunks - 1 ? (byte)1 : (byte)0;

            var encrypted = new byte[plaintext.Length + 16];
            using var cipher = AeadCipher.Create(_payloadKey);
            cipher.Encrypt(nonce, plaintext, encrypted.AsSpan(0, plaintext.Length), encrypted.AsSpan(plaintext.Length));

            if (number == DamagedChunk)
                encrypted[0] ^= 1;

            return encrypted;
        }
    }
}
