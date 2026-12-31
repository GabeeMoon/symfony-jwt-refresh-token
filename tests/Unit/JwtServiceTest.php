<?php
namespace App\Tests\Unit;

use App\Service\JwtService;
use PHPUnit\Framework\TestCase;

final class JwtServiceTest extends TestCase
{
    private const SECRET = 'unit-test-secret-with-32-plus-bytes!!';

    private function service(): JwtService
    {
        return new JwtService(self::SECRET);
    }

    /** Sign arbitrary header/payload with the real secret, like issue() does. */
    private function forge(array $header, array $payload): string
    {
        $b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $h = $b64(json_encode($header, JSON_THROW_ON_ERROR));
        $p = $b64(json_encode($payload, JSON_THROW_ON_ERROR));
        return "$h.$p." . $b64(hash_hmac('sha256', "$h.$p", self::SECRET, true));
    }

    private function validPayload(array $override = []): array
    {
        return array_merge([
            'sub' => '7', 'email' => 'demo@example.com',
            'iat' => time(), 'exp' => time() + 900, 'jti' => 'abc123',
        ], $override);
    }

    public function testIssuedTokenVerifies(): void
    {
        $jwt = $this->service();
        $result = $jwt->verify($jwt->issue(7, 'demo@example.com'));
        self::assertTrue($result['ok']);
        self::assertSame('7', $result['claims']['sub']);
    }

    public function testAlgNoneHeaderIsRejectedEvenWithValidSignature(): void
    {
        $token = $this->forge(['alg' => 'none', 'typ' => 'JWT'], $this->validPayload());
        $result = $this->service()->verify($token);
        self::assertFalse($result['ok']);
        self::assertSame('invalid_token', $result['error']);
    }

    public function testDifferentAlgHeaderIsRejectedEvenWithValidSignature(): void
    {
        $token = $this->forge(['alg' => 'HS384', 'typ' => 'JWT'], $this->validPayload());
        self::assertFalse($this->service()->verify($token)['ok']);
    }

    public function testEmptySegmentIsRejected(): void
    {
        $token = $this->service()->issue(7, 'demo@example.com');
        [$h, $p] = explode('.', $token);
        self::assertFalse($this->service()->verify("$h.$p.")['ok']);
        self::assertFalse($this->service()->verify("$h..signature")['ok']);
    }

    public function testNonNumericSubjectIsRejected(): void
    {
        $token = $this->forge(['alg' => 'HS256', 'typ' => 'JWT'], $this->validPayload(['sub' => '7 OR 1=1']));
        self::assertFalse($this->service()->verify($token)['ok']);
    }

    public function testZeroSubjectIsRejected(): void
    {
        $token = $this->forge(['alg' => 'HS256', 'typ' => 'JWT'], $this->validPayload(['sub' => '0']));
        self::assertFalse($this->service()->verify($token)['ok']);
    }

    public function testStringExpiryIsRejected(): void
    {
        $token = $this->forge(['alg' => 'HS256', 'typ' => 'JWT'], $this->validPayload(['exp' => (string) (time() + 900)]));
        self::assertFalse($this->service()->verify($token)['ok']);
    }

    public function testTokenIssuedInTheFutureIsRejected(): void
    {
        $token = $this->forge(['alg' => 'HS256', 'typ' => 'JWT'], $this->validPayload([
            'iat' => time() + 3600, 'exp' => time() + 4500,
        ]));
        self::assertFalse($this->service()->verify($token)['ok']);
    }

    public function testShortSecretIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new JwtService('too-short');
    }

    public function testNonPositiveTtlIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new JwtService(self::SECRET, 0);
    }
}
