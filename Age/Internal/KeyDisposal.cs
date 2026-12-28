using System.Security.Cryptography;

namespace AgeSharp.Internal;

/// <summary>
/// Disposing a key that another thread may be using. The use then ends in an
/// <see cref="ObjectDisposedException"/>, not in something made with a key that was cleared under it.
/// </summary>
/// <remarks>
/// What is made with such a key looks right: a file that nobody can open, or the recipient of the
/// all-zero key, whose secret everybody knows. So a key is marked as disposed before it is cleared,
/// and whoever used it looks at the mark once more before handing anything out. The barriers keep
/// that order between the two threads: who read a cleared key finds it marked. A lock would do so
/// too, but let only one thread at a time use the key.
/// </remarks>
internal static class KeyDisposal
{
    /// <summary>Marks the key as disposed, and then clears its secret.</summary>
    public static void Dispose(ref bool disposed, byte[] secret)
    {
        if (disposed)
            return;

        disposed = true;
        Interlocked.MemoryBarrier();
        CryptographicOperations.ZeroMemory(secret);
    }

    /// <summary>To be called when the secret has been read for the last time, before what was made with it is handed out.</summary>
    /// <exception cref="ObjectDisposedException">The key was disposed in the meantime.</exception>
    public static void ThrowIfDisposedMeanwhile(ref readonly bool disposed, object key)
    {
        Interlocked.MemoryBarrier();
        ObjectDisposedException.ThrowIf(disposed, key);
    }
}
