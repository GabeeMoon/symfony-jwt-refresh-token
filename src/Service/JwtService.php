<?php
namespace App\Service;
/**
 * Minimal HS256 JWT issuer/verifier for access tokens.
 * Access tokens are stateless and short-lived; revocation lives in the
 * refresh token, which is opaque, hashed at rest and rotated on use.
 */
final class JwtService
{
    /** Tolerated clock difference when checking iat, in seconds. */
    private const CLOCK_SKEW_SECONDS = 60;

    public function __construct(
        private string $secret,
        private int $accessTtlSeconds = 900,
    ) {
        // HS256 is only as strong as its key: refuse a secret short enough
        // to brute-force instead of silently issuing weak tokens.
        if (strlen($secret) < 32) {
            throw new \InvalidArgumentException('JWT secret must be at least 32 bytes.');
        }
        if ($accessTtlSeconds <= 0) {
            throw new \InvalidArgumentException('Access token TTL must be positive.');
        }
    }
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
        if (count($parts) !== 3 || in_array('', $parts, true)) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        [$header, $payload, $sig] = $parts;
        // Pin the algorithm before trusting anything else in the token:
        // the header is attacker-controlled, so alg=none / alg confusion
        // must be rejected even if the signature happens to check out.
        $headerClaims = json_decode($this->b64decode($header), true);
        if (!is_array($headerClaims)
            || ($headerClaims['alg'] ?? null) !== 'HS256'
            || ($headerClaims['typ'] ?? null) !== 'JWT') {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        $expected = $this->b64(hash_hmac('sha256', "$header.$payload", $this->secret, true));
        if (!hash_equals($expected, $sig)) return ['ok' => false, 'error' => 'invalid_token'];
        $claims = json_decode($this->b64decode($payload), true);
        if (!is_array($claims) || !isset($claims['sub'], $claims['exp'], $claims['iat'])) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        // sub is our numeric user id and exp/iat are unix timestamps:
        // anything else was not issued by issue(), signature or not.
        if (!is_string($claims['sub']) || !ctype_digit($claims['sub']) || (int) $claims['sub'] <= 0
            || !is_int($claims['exp']) || !is_int($claims['iat'])) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        $now = time();
        if ($claims['iat'] > $now + self::CLOCK_SKEW_SECONDS) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }
        if ($claims['exp'] <= $now) return ['ok' => false, 'error' => 'token_expired'];
        return ['ok' => true, 'claims' => $claims];
    }
    private function b64(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
    private function b64decode(string $s): string
    {
        return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4)) ?: '';
    }
}
