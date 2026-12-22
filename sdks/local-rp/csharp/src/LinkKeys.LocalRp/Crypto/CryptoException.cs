namespace LinkKeys.LocalRp.Crypto;

/// <summary>
/// Thrown for any cryptographic failure in this namespace: signature verification
/// failure, AEAD authentication failure, a non-contributory X25519 part of an X-Wing
/// ciphertext, a malformed key length, or an unexpected BouncyCastle/BCL provider error. Never carries
/// key material, shared secrets, or plaintext in its message (AGENTS.md: "Never log
/// sensitive information").
/// </summary>
public class CryptoException : Exception
{
    public CryptoException(string message) : base(message)
    {
    }

    public CryptoException(string message, Exception cause) : base(message, cause)
    {
    }
}
