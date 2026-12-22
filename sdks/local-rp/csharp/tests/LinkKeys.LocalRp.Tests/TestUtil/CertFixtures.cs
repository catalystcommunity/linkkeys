using System.Diagnostics;

namespace LinkKeys.LocalRp.Tests.TestUtil;

/// <summary>
/// Makes a throwaway self-signed TLS certificate with the system <c>openssl</c> CLI, for
/// the exporter interop test against <c>openssl s_server</c>. Test scope only; never a
/// runtime dependency of the SDK.
/// </summary>
public static class CertFixtures
{
    /// <summary>A new Ed25519 key and self-signed certificate in a fresh temp directory.</summary>
    public static (string CertPemPath, string KeyPemPath) GenerateThrowawayTlsCert()
    {
        var dir = Directory.CreateTempSubdirectory("linkkeys-local-rp-test-");
        var keyPath = Path.Combine(dir.FullName, "key.pem");
        var certPath = Path.Combine(dir.FullName, "cert.pem");
        var psi = new ProcessStartInfo
        {
            FileName = "openssl",
            ArgumentList =
            {
                "req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "1",
                "-subj", "/CN=linkkeys-throwaway",
            },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("failed to start openssl");
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"openssl req failed (exit {proc.ExitCode}): {stdout}{stderr}");
        }

        return (certPath, keyPath);
    }
}
