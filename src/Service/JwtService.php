<?php
namespace App\Service;
/**
 * Minimal HS256 JWT issuer/verifier for access tokens.
 * Access tokens are stateless and short-lived; revocation lives in the
 * refresh token, which is opaque, hashed at rest and rotated on use.
 */
final class JwtService
{
    public function __construct(
        private string $secret,
        private int $accessTtlSeconds = 900,
    ) {}
    public function accessTtl(): int { return $this->accessTtlSeconds; }

    public function issue(int $userId, string $email, ?int $ttlOverride = null): string
    {
        $now = time();
        $header = $this->b64(json_encode(['alg' => 'HS256', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->b64(json_encode([
            'sub' => (string) $userId, 'email' => $email,
            'iat' => $now, 'exp' => $now + ($ttlOverride ?? $this->accessTtlSeconds),
            'jti' => bin2hex(random_bytes(8)),
        ], JSON_THROW_ON_ERROR));
        $sig = $this->b64(hash_hmac('sha256', "$header.$payload", $this->secret, true));
        return "$header.$payload.$sig";
    }

    /** @return array{ok:bool,error?:string,claims?:array} */
    public function verify(string $jwt): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) return ['ok' => false, 'error' => 'invalid_token'];
        [$header, $payload, $sig] = $parts;
        $expected = $this->b64(hash_hmac('sha256', "$header.$payload", $this->secret, true));
        if (!hash_equals($expected, $sig)) return ['ok' => false, 'error' => 'invalid_token'];
        $claims = json_decode($this->b64decode($payload), true);
        if (!is_array($claims) || !isset($claims['sub'], $claims['exp'])) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        if ((int) $claims['exp'] <= time()) return ['ok' => false, 'error' => 'token_expired'];
        return ['ok' => true, 'claims' => $claims];
    }
    private function b64(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
    private function b64decode(string $s): string
    {
        return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4)) ?: '';
    }
}
