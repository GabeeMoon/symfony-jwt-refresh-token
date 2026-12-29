<?php
namespace App\Service;
use App\Entity\RefreshToken;
use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;

final class AuthService
{
    public function __construct(
        private EntityManagerInterface $em,
        private JwtService $jwt,
        private int $refreshTtlSeconds = 604800, // 7 days
    ) {}

    public function createUser(string $email, string $plainPassword, string $name): User
    {
        $user = new User(strtolower(trim($email)), password_hash($plainPassword, PASSWORD_DEFAULT), $name);
        $this->em->persist($user); $this->em->flush();
        return $user;
    }

    /** @return array|null token pair, or null on bad credentials */
    public function login(string $email, string $password): ?array
    {
        $user = $this->em->getRepository(User::class)->findOneBy(['email' => strtolower(trim($email))]);
        // Same generic failure for unknown user and wrong password.
        if (!$user || !password_verify($password, $user->getPasswordHash())) return null;
        return $this->issuePair($user, $this->newFamilyId());
    }

    /**
     * Rotate a refresh token. Reusing an already-rotated/revoked token is
     * treated as theft: the whole family is revoked, including the newest
     * token the legitimate client is holding.
     * @return array{ok:bool,error?:string,pair?:array}
     */
    public function refresh(string $plain): array
    {
        $row = $this->findByPlain($plain);
        if (!$row) return ['ok' => false, 'error' => 'invalid_refresh_token'];
        $now = new \DateTimeImmutable();
        if ($row->isRevoked()) {
            if ($row->getRevokeReason() === 'logout') {
                return ['ok' => false, 'error' => 'refresh_token_revoked'];
            }
            $this->revokeFamily($row->getFamilyId(), 'reuse_detected', $now);
            return ['ok' => false, 'error' => 'refresh_token_reuse_detected'];
        }
        if ($row->isExpired($now)) return ['ok' => false, 'error' => 'refresh_token_expired'];
        $row->revoke('rotated', $now);
        $pair = $this->issuePair($row->getUser(), $row->getFamilyId(), flush: false);
        $this->em->flush();
        return ['ok' => true, 'pair' => $pair];
    }

    /** Logout = revoke the whole family. Idempotent for unknown tokens. */
    public function logout(string $plain): bool
    {
        $row = $this->findByPlain($plain);
        if (!$row) return false;
        $this->revokeFamily($row->getFamilyId(), 'logout', new \DateTimeImmutable());
        return true;
    }

    private function issuePair(User $user, string $familyId, bool $flush = true): array
    {
        $plain = bin2hex(random_bytes(32)); // opaque, 256 bits
        $expires = new \DateTimeImmutable('+' . $this->refreshTtlSeconds . ' seconds');
        $this->em->persist(new RefreshToken($user, $familyId, hash('sha256', $plain), $expires));
        if ($flush) $this->em->flush();
        return [
            'access_token' => $this->jwt->issue((int) $user->getId(), $user->getEmail()),
            'refresh_token' => $plain,
            'token_type' => 'Bearer',
            'expires_in' => $this->jwt->accessTtl(),
            'refresh_expires_in' => $this->refreshTtlSeconds,
            'user' => ['id' => $user->getId(), 'email' => $user->getEmail(), 'name' => $user->getName()],
        ];
    }

    private function findByPlain(string $plain): ?RefreshToken
    {
        if ($plain === '') return null;
        return $this->em->getRepository(RefreshToken::class)
            ->findOneBy(['tokenHash' => hash('sha256', $plain)]);
    }
    private function revokeFamily(string $familyId, string $reason, \DateTimeImmutable $now): void
    {
        foreach ($this->em->getRepository(RefreshToken::class)->findBy(['familyId' => $familyId]) as $t) {
            $t->revoke($reason, $now);
        }
        $this->em->flush();
    }
    private function newFamilyId(): string
    {
        $b = random_bytes(16); $b[6] = chr((ord($b[6]) & 0x0f) | 0x40); $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }
}
