<?php
namespace App\Command;
use App\Entity\User;
use App\Service\AuthService;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
#[AsCommand(name: 'app:seed-demo', description: 'Create the demo user (demo@example.com / demo-password-123)')]
final class SeedDemoCommand extends Command
{
    public function __construct(private EntityManagerInterface $em, private AuthService $auth) { parent::__construct(); }
    protected function execute(InputInterface $i, OutputInterface $o): int
    {
        if ($this->em->getRepository(User::class)->findOneBy(['email' => 'demo@example.com'])) {
            $o->writeln('Demo user already exists.'); return Command::SUCCESS;
        }
        $this->auth->createUser('demo@example.com', 'demo-password-123', 'Demo User');
        $o->writeln('Demo user created: demo@example.com / demo-password-123');
        return Command::SUCCESS;
    }
}
