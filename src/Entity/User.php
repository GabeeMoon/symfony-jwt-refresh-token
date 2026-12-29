<?php
namespace App\Entity;
use Doctrine\ORM\Mapping as ORM;
#[ORM\Entity]
#[ORM\Table(name: 'app_user')]
#[ORM\UniqueConstraint(name: 'uniq_user_email', columns: ['email'])]
class User
{
    #[ORM\Id, ORM\GeneratedValue, ORM\Column]
    private ?int $id = null;
    public function __construct(
        #[ORM\Column(length: 180)] private string $email,
        #[ORM\Column(length: 255)] private string $passwordHash,
        #[ORM\Column(length: 120)] private string $name,
    ) {}
    public function getId(): ?int { return $this->id; }
    public function getEmail(): string { return $this->email; }
    public function getName(): string { return $this->name; }
    public function getPasswordHash(): string { return $this->passwordHash; }
    public function setPasswordHash(string $h): void { $this->passwordHash = $h; }
}
