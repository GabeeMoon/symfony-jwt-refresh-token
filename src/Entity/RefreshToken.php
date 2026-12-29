<?php
namespace App\Entity;
use Doctrine\ORM\Mapping as ORM;
/**
 * One row per issued refresh token. Only the SHA-256 hash is stored:
 * a database leak does not leak usable tokens.
 * Tokens issued from one login share a family id; reuse of an old
 * token revokes the whole family.
 */
#[ORM\Entity]
#[ORM\Table(name: 'refresh_token')]
#[ORM\UniqueConstraint(name: 'uniq_refresh_hash', columns: ['token_hash'])]
#[ORM\Index(name: 'idx_refresh_family', columns: ['family_id'])]
class RefreshToken
{
    #[ORM\Id, ORM\GeneratedValue, ORM\Column]
    private ?int $id = null;
    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;
    #[ORM\Column(length: 32, nullable: true)]
    private ?string $revokeReason = null; // rotated | logout | reuse_detected
    public function __construct(
        #[ORM\ManyToOne(targetEntity: User::class), ORM\JoinColumn(nullable: false)]
        private User $user,
        #[ORM\Column(length: 36)] private string $familyId,
        #[ORM\Column(length: 64)] private string $tokenHash,
        #[ORM\Column(type: 'datetime_immutable')] private \DateTimeImmutable $expiresAt,
        #[ORM\Column(type: 'datetime_immutable')] private \DateTimeImmutable $createdAt = new \DateTimeImmutable(),
    ) {}
    public function getId(): ?int { return $this->id; }
    public function getUser(): User { return $this->user; }
    public function getFamilyId(): string { return $this->familyId; }
    public function getExpiresAt(): \DateTimeImmutable { return $this->expiresAt; }
    public function isRevoked(): bool { return $this->revokedAt !== null; }
    public function getRevokeReason(): ?string { return $this->revokeReason; }
    public function isExpired(\DateTimeImmutable $now): bool { return $this->expiresAt <= $now; }
    public function revoke(string $reason, \DateTimeImmutable $now): void
    {
        if ($this->revokedAt === null) { $this->revokedAt = $now; $this->revokeReason = $reason; }
    }
}
