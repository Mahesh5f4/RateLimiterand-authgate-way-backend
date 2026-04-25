# Redis-Backed Rate Limiter & Auth Gateway

## Problem Statement
Modern APIs need abuse protection and strong token lifecycle controls:
- **Rate limiting** protects shared infrastructure from burst traffic, denial attempts, and noisy clients.
- **JWT revocation strategy** is necessary because stateless access tokens cannot be force-expired without a server-side deny list.
- **Refresh token rotation** reduces replay risk by invalidating old refresh tokens each time a new one is issued.

## Architecture Diagram
`Client -> API Gateway -> JWT Auth Filter -> Rate Limiter Filter -> Controller`

`                                  |`
`                                  v`
`                              Redis (blacklist, refresh tokens, ZSET windows)`

`                                  |`
`                                  v`
`                               MySQL (users, roles)`

## Key Features
- Sliding-window rate limiting using Redis ZSET (`rate_limit:{userId}`) with max `100 req/min/user`.
- JWT authentication with `15 min` access tokens and `14 day` refresh tokens.
- Refresh token rotation on every `/auth/refresh`.
- Refresh token reuse detection and global session revocation.
- Access token blacklisting on logout (`access:blacklist:{token}` with token-expiry TTL).
- Stateless Spring Security setup with custom `OncePerRequestFilter` implementations.

## Tech Stack
- Java 17
- Spring Boot 3 / Spring Security
- Redis 7
- MySQL 8
- Docker / Docker Compose
- JPA (Hibernate)

## How to Run
1. Start infrastructure:
   ```bash
   docker-compose up --build
   ```
2. If running app locally outside compose, point to local services and run:
   ```bash
   mvn spring-boot:run
   ```
3. Seeded users:
   - `user / User@123`
   - `admin / Admin@123`
4. Test APIs using Postman or curl.

## API Examples
### Login
`POST /auth/login`

Request:
```json
{
  "username": "user",
  "password": "User@123",
  "deviceId": "mobile"
}
```

Response:
```json
{
  "accessToken": "eyJ...",
  "refreshToken": "eyJ...",
  "tokenType": "Bearer",
  "expiresInSeconds": 900
}
```

### Protected API
`GET /api/test` with `Authorization: Bearer <accessToken>`

Success response:
```json
{
  "message": "Protected endpoint reached"
}
```

### Rate Limit Error
```json
{
  "timestamp": "2026-04-25T12:00:00Z",
  "status": 429,
  "error": "Too Many Requests",
  "message": "Rate limit exceeded",
  "path": "/api/test"
}
```

## Design Decisions
- **Why ZSET over fixed counter:** ZSET keeps per-request timestamps and supports precise sliding windows. Fixed counters are simpler but can allow bursts at window boundaries.
- **Why refresh token rotation:** each refresh invalidates prior token, reducing replay duration and giving clear anomaly signal for token theft.
- **Reuse detection strategy:** if an old refresh token appears after rotation, system assumes compromise and revokes all refresh sessions for that user.
- **Blacklist trade-off:** access-token blacklist adds Redis lookup overhead, but provides immediate logout and compromised-token revocation.

## Future Improvements
- Redis Cluster for horizontal scaling and stronger HA.
- OAuth2/OpenID Connect integration for federated identity.
- API gateway sharding with central policy distribution.
- Device fingerprinting and risk-based auth challenges.

## Project Structure
```text
src/main/java/com/project/
  config/         SecurityConfig, DataInitializer
  controller/     AuthController, TestController
  dto/            LoginRequest, AuthResponse, TokenRefreshRequest, LogoutRequest
  exception/      ApiException, GlobalExceptionHandler
  filter/         JwtAuthenticationFilter, RateLimiterFilter
  model/          User, Role, RoleName
  repository/     UserRepository
  security/       CustomUserDetailsService
  service/        AuthService, JwtService, RateLimiterService, TokenStoreService

src/test/java/com/project/
  integration/    AuthGatewayIntegrationTest   (5 end-to-end tests via MockMvc)
  service/        AuthServiceTest              (8 unit tests)
                  JwtServiceTest               (9 unit tests)
                  RateLimiterServiceTest       (7 unit tests)
                  TokenStoreServiceTest        (13 unit tests)
```

---

## Test Report

> **Last run:** 2026-04-25 · Maven Surefire 3.2.5 · Java 17 · Spring Boot 3.3.4
> **Result: ✅ BUILD SUCCESS — 42 tests, 0 failures, 0 errors, 0 skipped**

### Run Command
```bash
mvn test
```
> Tests run without Docker — Redis and MySQL are mocked/replaced with H2 in-memory DB.

### Summary Table

| Test Class | Tests | Passed | Failed | Time |
|---|---|---|---|---|
| `AuthGatewayIntegrationTest` | 5 | ✅ 5 | 0 | 13.98 s |
| `AuthServiceTest` | 8 | ✅ 8 | 0 | 0.256 s |
| `JwtServiceTest` | 9 | ✅ 9 | 0 | 0.036 s |
| `RateLimiterServiceTest` | 7 | ✅ 7 | 0 | 0.165 s |
| `TokenStoreServiceTest` | 13 | ✅ 13 | 0 | 0.155 s |
| **Total** | **42** | **✅ 42** | **0** | **~14.6 s** |

---

### Integration Tests — `AuthGatewayIntegrationTest`

Full Spring Boot context started with H2 (in-memory MySQL-mode), Redis `StringRedisTemplate` mocked via `@MockBean`. No external services required.

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| 1 | `loginThenAccessProtectedApi` | POST `/auth/login` → GET `/api/test` with JWT | 200 OK + `message` | ✅ |
| 2 | `shouldRotateRefreshTokenFlow` | Login → `POST /auth/refresh` | 200 + new `refreshToken` | ✅ |
| 3 | `shouldReturn429AfterRateLimitExceeded` | Request after rate limit mock returns `false` | 429 + `Retry-After`, `X-RateLimit-*` headers | ✅ |
| 4 | `shouldReturn401WithNoToken` | GET `/api/test` with no `Authorization` header | 401 Unauthorized | ✅ |
| 5 | `shouldReturn401ForBadCredentials` | POST `/auth/login` with wrong password | 401 Unauthorized | ✅ |

---

### Unit Tests — `JwtServiceTest`

Pure unit tests, no Spring context. HMAC-SHA signed tokens with 48-char secret.

| # | Test | Covers |
|---|---|---|
| 1 | `shouldGenerateAndParseAccessToken` | subject, type=access, uid, roles claims |
| 2 | `shouldGenerateAndParseRefreshToken` | type=refresh, deviceId claim |
| 3 | `accessAndRefreshTokensShouldBeDifferent` | distinct token content |
| 4 | `uidClaimShouldNotBeOverriddenByExtraClaims` | claim ordering safety |
| 5 | `shouldThrowOnTamperedToken` | signature verification |
| 6 | `shouldThrowOnWrongSecret` | cross-key rejection |
| 7 | `accessTtlShouldBe15Minutes` | TTL value |
| 8 | `refreshTtlShouldBe14Days` | TTL value |
| 9 | `eachTokenShouldHaveUniqueJti` | unique `jti` per token |

---

### Unit Tests — `RateLimiterServiceTest`

Mockito-based. `StringRedisTemplate` and `ZSetOperations` fully mocked.

| # | Test | Covers |
|---|---|---|
| 1 | `shouldAllowWhenUnderLimit` | count=50 → allowed, remaining=50 |
| 2 | `shouldBlockWhenLimitExceeded` | count=101 → blocked, retryAfter=1 |
| 3 | `shouldAllowAtExactLimit` | count=100 → allowed (inclusive boundary) |
| 4 | `shouldAllowFirstRequest` | count=1 → allowed, remaining=99 |
| 5 | `shouldHandleNullZCardGracefully` | null zCard → treats as 0 |
| 6 | `shouldUseScopedKeyWithHashTag` | key contains userId (Redis Cluster safe) |
| 7 | `shouldRefreshTtlOnEveryRequest` | `expire()` called on each request |

---

### Unit Tests — `AuthServiceTest`

Mockito-based. `JwtService` is a real instance; `TokenStoreService`, `AuthenticationManager`, `UserRepository` are mocked.

| # | Test | Covers |
|---|---|---|
| 1 | `shouldRevokeAllSessionsOnRefreshReuse` | Reuse detected → revokeAll + 401 |
| 2 | `shouldRejectUnknownRefreshToken` | No stored token → 401 |
| 3 | `shouldRejectMismatchedStoredToken` | Stored differs from provided → 401 |
| 4 | `shouldRotateRefreshToken` | Valid refresh → new tokens + storeRefreshToken called |
| 5 | `shouldRejectAccessTokenOnRefreshEndpoint` | access token type on /refresh → 401 |
| 6 | `shouldLoginAndReturnTokens` | Valid login → tokens, expiresInSeconds=900 |
| 7 | `shouldThrowOnBadCredentials` | Wrong password → BadCredentialsException |
| 8 | `shouldBlacklistAccessTokenAndRevokeRefresh` | Logout → blacklist + revoke |

---

### Unit Tests — `TokenStoreServiceTest`

Mockito-based. Validates Redis key naming, SCAN usage, and blacklist operations.

| # | Test | Covers |
|---|---|---|
| 1 | `shouldStoreRefreshTokenWithCorrectKeyAndTtl` | `refresh:{uid}:{device}` key + TTL |
| 2 | `shouldGetRefreshTokenByKey` | get from correct key |
| 3 | `shouldReturnNullWhenRefreshTokenMissing` | null result from Redis |
| 4 | `shouldRevokeRefreshTokenByKey` | delete correct key |
| 5 | `shouldReturnFalseWhenTokenMatches` | no reuse when tokens match |
| 6 | `shouldReturnTrueWhenTokenDiffers` | reuse detected when tokens differ |
| 7 | `shouldReturnFalseWhenNoTokenStored` | no session → not a reuse |
| 8 | `shouldRevokeAllSessionsViaScan` | SCAN invoked, keys deleted (not KEYS command) |
| 9 | `shouldNotDeleteWhenNoSessionsFound` | empty SCAN → delete never called |
| 10 | `shouldBlacklistWithPrefixAndTtl` | `access:blacklist:{token}` + TTL |
| 11 | `shouldReturnTrueWhenTokenIsBlacklisted` | hasKey=true → blacklisted |
| 12 | `shouldReturnFalseWhenTokenIsNotBlacklisted` | hasKey=false → not blacklisted |
| 13 | `shouldReturnFalseWhenHasKeyReturnsNull` | null hasKey → safe false |

---

### Bugs Fixed During Testing

| # | Issue | Fix Applied |
|---|---|---|
| 1 | `TokenStoreService.revokeAllUserSessions` used blocking `KEYS` command — dangerous in production Redis | Replaced with `SCAN` cursor iteration (`O(N)` amortised, non-blocking) |
| 2 | `JwtService.buildToken` — extra claims could silently override `uid`/`type` on JJWT 0.12.x | Fixed claim ordering: extra claims added first, named claims set last |
| 3 | Spring Security returned `403` for unauthenticated requests (no entry point configured) | Added `AuthenticationEntryPoint` to `SecurityConfig` — REST API now correctly returns `401` |
| 4 | Integration test context failed — no `StringRedisTemplate` mock, causing Redis connection attempt on startup | Added `@MockBean StringRedisTemplate` + test `application.properties` with stub Redis config |

---

### Test Infrastructure Notes

- **No Docker required to run tests.** All external dependencies are mocked.
- H2 runs in `MODE=MySQL` to approximate MySQL behaviour in JPA/DDL.
- `@MockBean` for `StringRedisTemplate`, `TokenStoreService`, and `RateLimiterService` prevents any real network I/O in integration tests.
- Unit tests use Mockito exclusively — no Spring context loaded → sub-second execution.
