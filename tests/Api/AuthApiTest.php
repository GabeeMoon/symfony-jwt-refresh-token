<?php
namespace App\Tests\Api;
use App\Service\AuthService;
use App\Service\JwtService;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class AuthApiTest extends WebTestCase
{
    private $client;
    protected function setUp(): void
    {
        $this->client = static::createClient();
        $em = static::getContainer()->get(EntityManagerInterface::class);
        $tool = new SchemaTool($em);
        $meta = $em->getMetadataFactory()->getAllMetadata();
        $tool->dropSchema($meta); $tool->createSchema($meta);
        static::getContainer()->get(AuthService::class)
            ->createUser('demo@example.com', 'demo-password-123', 'Demo User');
    }
    private function post(string $uri, array $body): array
    {
        $this->client->request('POST', $uri, server: ['CONTENT_TYPE' => 'application/json'],
            content: json_encode($body));
        return [$this->client->getResponse()->getStatusCode(),
                json_decode($this->client->getResponse()->getContent(), true) ?: []];
    }
    private function login(): array
    {
        [$s, $d] = $this->post('/api/login', ['email' => 'demo@example.com', 'password' => 'demo-password-123']);
        self::assertSame(200, $s);
        return $d;
    }

    public function testLoginReturnsShortLivedAccessAndRefreshPair(): void
    {
        $d = $this->login();
        self::assertSame('Bearer', $d['token_type']);
        self::assertSame(900, $d['expires_in']);
        self::assertSame(604800, $d['refresh_expires_in']);
        self::assertSame(3, count(explode('.', $d['access_token'])));
        self::assertNotSame($d['access_token'], $d['refresh_token']);
    }
    public function testWrongPasswordAndUnknownUserGetSameGeneric401(): void
    {
        [$s1, $d1] = $this->post('/api/login', ['email' => 'demo@example.com', 'password' => 'wrong']);
        [$s2, $d2] = $this->post('/api/login', ['email' => 'nobody@example.com', 'password' => 'demo-password-123']);
        self::assertSame(401, $s1); self::assertSame(401, $s2);
        self::assertSame('invalid_credentials', $d1['error']);
        self::assertSame($d1['error'], $d2['error']);
    }
    public function testMissingFieldsAre422(): void
    {
        [$s] = $this->post('/api/login', ['email' => 'demo@example.com']);
        self::assertSame(422, $s);
        [$s2] = $this->post('/api/refresh', []);
        self::assertSame(422, $s2);
    }
    public function testProtectedRouteAcceptsValidAccessToken(): void
    {
        $d = $this->login();
        $this->client->request('GET', '/api/me', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $d['access_token']]);
        self::assertResponseIsSuccessful();
        $me = json_decode($this->client->getResponse()->getContent(), true);
        self::assertSame('demo@example.com', $me['email']);
    }
    public function testProtectedRouteRejectsMissingAndTamperedToken(): void
    {
        $this->client->request('GET', '/api/me');
        self::assertResponseStatusCodeSame(401);
        $d = $this->login();
        $tampered = substr($d['access_token'], 0, -2) . 'xx';
        $this->client->request('GET', '/api/me', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $tampered]);
        self::assertResponseStatusCodeSame(401);
        $body = json_decode($this->client->getResponse()->getContent(), true);
        self::assertSame('invalid_token', $body['error']);
    }
    public function testExpiredAccessTokenIsRejectedAsExpired(): void
    {
        $jwt = static::getContainer()->get(JwtService::class);
        $expired = $jwt->issue(1, 'demo@example.com', ttlOverride: -10);
        $this->client->request('GET', '/api/me', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $expired]);
        self::assertResponseStatusCodeSame(401);
        $body = json_decode($this->client->getResponse()->getContent(), true);
        self::assertSame('token_expired', $body['error']);
    }
    public function testRefreshRotatesAndOldTokenCannotBeUsedAgain(): void
    {
        $d = $this->login();
        [$s, $d2] = $this->post('/api/refresh', ['refresh_token' => $d['refresh_token']]);
        self::assertSame(200, $s);
        self::assertNotSame($d['refresh_token'], $d2['refresh_token']);
        self::assertNotSame($d['access_token'], $d2['access_token']);
    }
    public function testReuseOfRotatedTokenRevokesWholeFamily(): void
    {
        $d = $this->login();
        [, $d2] = $this->post('/api/refresh', ['refresh_token' => $d['refresh_token']]);
        // Attacker replays the stolen, already-rotated token:
        [$s, $err] = $this->post('/api/refresh', ['refresh_token' => $d['refresh_token']]);
        self::assertSame(401, $s);
        self::assertSame('refresh_token_reuse_detected', $err['error']);
        // The newest legitimate token is dead too: family revoked.
        [$s2] = $this->post('/api/refresh', ['refresh_token' => $d2['refresh_token']]);
        self::assertSame(401, $s2);
    }
    public function testLogoutRevokesRefreshToken(): void
    {
        $d = $this->login();
        [$s] = $this->post('/api/logout', ['refresh_token' => $d['refresh_token']]);
        self::assertSame(200, $s);
        [$s2, $err] = $this->post('/api/refresh', ['refresh_token' => $d['refresh_token']]);
        self::assertSame(401, $s2);
        self::assertSame('refresh_token_revoked', $err['error']);
    }
    public function testUnknownRefreshTokenIs401(): void
    {
        [$s, $d] = $this->post('/api/refresh', ['refresh_token' => str_repeat('a', 64)]);
        self::assertSame(401, $s);
        self::assertSame('invalid_refresh_token', $d['error']);
    }
}
