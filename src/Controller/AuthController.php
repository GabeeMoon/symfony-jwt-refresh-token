<?php
namespace App\Controller;
use App\Entity\User;
use App\Service\AuthService;
use App\Service\JwtService;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

final class AuthController
{
    public function __construct(
        private AuthService $auth,
        private JwtService $jwt,
        private EntityManagerInterface $em,
    ) {}

    #[Route('/api/login', methods: ['POST'])]
    public function login(Request $r): JsonResponse
    {
        $d = json_decode($r->getContent(), true) ?: [];
        if (empty($d['email']) || empty($d['password'])) {
            return $this->err(422, 'validation_failed', 'email and password are required');
        }
        $pair = $this->auth->login((string) $d['email'], (string) $d['password']);
        if (!$pair) return $this->err(401, 'invalid_credentials', 'Invalid email or password');
        return new JsonResponse($pair);
    }

    #[Route('/api/refresh', methods: ['POST'])]
    public function refresh(Request $r): JsonResponse
    {
        $d = json_decode($r->getContent(), true) ?: [];
        if (empty($d['refresh_token'])) return $this->err(422, 'validation_failed', 'refresh_token is required');
        $res = $this->auth->refresh((string) $d['refresh_token']);
        if (!$res['ok']) {
            $msg = $res['error'] === 'refresh_token_reuse_detected'
                ? 'Refresh token reuse detected. The whole token family was revoked.'
                : 'Refresh token is invalid or expired';
            return $this->err(401, $res['error'], $msg);
        }
        return new JsonResponse($res['pair']);
    }

    #[Route('/api/logout', methods: ['POST'])]
    public function logout(Request $r): JsonResponse
    {
        $d = json_decode($r->getContent(), true) ?: [];
        if (empty($d['refresh_token'])) return $this->err(422, 'validation_failed', 'refresh_token is required');
        $this->auth->logout((string) $d['refresh_token']);
        return new JsonResponse(['revoked' => true]);
    }

    #[Route('/api/me', methods: ['GET'])]
    public function me(Request $r): JsonResponse
    {
        $header = (string) $r->headers->get('Authorization', '');
        if (!str_starts_with($header, 'Bearer ')) {
            return $this->err(401, 'missing_token', 'Authorization: Bearer <access_token> is required');
        }
        $res = $this->jwt->verify(substr($header, 7));
        if (!$res['ok']) return $this->err(401, $res['error'], 'Access token is invalid or expired');
        $user = $this->em->find(User::class, (int) $res['claims']['sub']);
        if (!$user) return $this->err(401, 'invalid_token', 'User no longer exists');
        return new JsonResponse(['id' => $user->getId(), 'email' => $user->getEmail(),
            'name' => $user->getName(), 'access_expires_at' => (int) $res['claims']['exp']]);
    }

    /** Demo-only: wipe and seed the demo user. Disable outside demos. */
    #[Route('/api/demo/reset', methods: ['POST'])]
    public function demoReset(): JsonResponse
    {
        if (($_ENV['DEMO_RESET'] ?? '0') !== '1') return $this->err(404, 'not_found', 'Not found');
        $conn = $this->em->getConnection();
        $conn->executeStatement('DELETE FROM refresh_token');
        $conn->executeStatement('DELETE FROM app_user');
        $this->em->clear();
        $this->auth->createUser('demo@example.com', 'demo-password-123', 'Demo User');
        return new JsonResponse(['reset' => true, 'email' => 'demo@example.com']);
    }

    private function err(int $status, string $code, string $message): JsonResponse
    {
        return new JsonResponse(['error' => $code, 'message' => $message], $status);
    }
}
