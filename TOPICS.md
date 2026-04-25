# 📚 Redis Auth Gateway — Complete Concept Guide

> End-to-end explanation of every concept used in this project, with real-world analogies, code walkthroughs, and top interview questions.

---

## Table of Contents

1. [Redis — Core Concepts](#1-redis--core-concepts)
2. [Rate Limiting — Sliding Window Algorithm](#2-rate-limiting--sliding-window-algorithm)
3. [JWT — JSON Web Tokens](#3-jwt--json-web-tokens)
4. [Refresh Token Rotation & Reuse Detection](#4-refresh-token-rotation--reuse-detection)
5. [Access Token Blacklisting](#5-access-token-blacklisting)
6. [Spring Security Filter Chain](#6-spring-security-filter-chain)
7. [Spring Boot Architecture](#7-spring-boot-architecture)
8. [JPA & Hibernate](#8-jpa--hibernate)
9. [Testing — Unit, Integration & Mocking](#9-testing--unit-integration--mocking)
10. [Docker & Docker Compose](#10-docker--docker-compose)

---

## 1. Redis — Core Concepts

### What is Redis?

Redis (Remote Dictionary Server) is an **in-memory data structure store** used as a database, cache, and message broker. Everything lives in RAM, making reads/writes sub-millisecond.

> **Real-world analogy:** Your desk vs. a filing cabinet. RAM (Redis) = your desk — instant access. MySQL = filing cabinet — slower but permanent.

### Data Structures Used in This Project

#### ZSET (Sorted Set) — Rate Limiting Window
```
Key:   rate_limit:{userId}
Value: "timestamp-uuid"   Score: epochMillis
```
- Each request adds one entry with the current timestamp as score
- `ZREMRANGEBYSCORE` removes old entries (outside the 60s window)
- `ZCARD` counts entries still in the window

```bash
# Redis commands equivalent
ZREMRANGEBYSCORE rate_limit:{1} 0 1714000000000  # remove old
ZADD rate_limit:{1} 1714060000000 "1714060000000-uuid"  # add current
ZCARD rate_limit:{1}  # count = current usage
EXPIRE rate_limit:{1} 60  # auto-cleanup after 60s
```

#### STRING — Token Storage & Blacklist
```
Key:   refresh:1:mobile       Value: <jwt-string>      TTL: 14 days
Key:   access:blacklist:<jwt>  Value: "1"               TTL: remaining token TTL
```

### KEYS vs SCAN — Critical Production Difference

| Command | Complexity | Blocks Redis? | Use in Production? |
|---|---|---|---|
| `KEYS pattern` | O(N) all keys | ✅ Yes — 100% block | ❌ Never |
| `SCAN cursor` | O(N) amortised | ❌ No — iterative | ✅ Always |

> **Real-world:** `KEYS *` on a Redis with 1 million entries = server freezes for seconds. `SCAN` does it in small batches without blocking. This project uses `SCAN` in `revokeAllUserSessions()`.

```java
// ❌ BAD — blocks Redis
Set<String> keys = redisTemplate.keys("refresh:1:*");

// ✅ GOOD — non-blocking SCAN
try (Cursor<String> cursor = redisTemplate.scan(
        ScanOptions.scanOptions().match("refresh:1:*").count(100).build())) {
    cursor.forEachRemaining(keysToDelete::add);
}
```

### Redis Cluster & Hash Tags
In Redis Cluster, keys are distributed across nodes based on their hash. If rate limiter keys for a user are on different nodes, multi-key operations fail.

**Hash tags** `{userId}` force all keys for a user onto the same node:
```
rate_limit:{42}  →  always same node as  refresh:{42}:mobile
```

### TTL (Time to Live)
Every Redis key in this project has a TTL — keys auto-delete when expired, preventing memory leaks:
```properties
refresh token  → 14 days TTL
access blacklist → remaining token lifetime TTL  
rate limit window → 60 seconds TTL
```

### Interview Questions — Redis

| # | Question | Key Answer |
|---|---|---|
| 1 | **What makes Redis faster than MySQL?** | All data in RAM, single-threaded event loop, no disk I/O on reads |
| 2 | **What is the difference between KEYS and SCAN?** | KEYS blocks the server O(N); SCAN is cursor-based, non-blocking, safe for production |
| 3 | **Why use a ZSET for rate limiting instead of a counter?** | ZSET stores per-request timestamps; enables precise sliding window. A counter only knows total — can't slide |
| 4 | **What happens when Redis restarts and data is lost?** | Use RDB snapshots or AOF persistence. Or treat Redis as cache — rebuild from DB on miss |
| 5 | **What are Redis hash tags and why are they needed?** | `{key}` forces cluster nodes to co-locate related keys so multi-key ops work in Redis Cluster |
| 6 | **How does Redis TTL help with memory management?** | Keys auto-expire, no manual cleanup needed. Prevents unbounded memory growth |
| 7 | **What is the difference between expire and pexpire?** | `expire` = seconds, `pexpire` = milliseconds precision |
| 8 | **Can Redis lose data? How do you prevent it?** | Yes, RAM is volatile. Prevent with RDB (snapshot), AOF (append-only file), or Redis Sentinel/Cluster |

---

## 2. Rate Limiting — Sliding Window Algorithm

### What is Rate Limiting?

Rate limiting controls how many requests a client can make in a time window. Protects APIs from:
- Abuse / DoS attacks
- Resource exhaustion
- Noisy neighbours

> **Real-world analogy:** A nightclub allows 100 people in per hour. Every time someone enters, the bouncer checks how many entered in the *last* 60 minutes (not just since midnight). That's a sliding window.

### Algorithms Comparison

| Algorithm | How it Works | Pros | Cons |
|---|---|---|---|
| **Fixed Window** | Counter resets every N seconds | Simple | Burst at window boundary: 100 at 0:59, 100 at 1:00 = 200 in 2 seconds |
| **Sliding Window (ZSET)** | Timestamps per request; remove > 60s old | Precise, no boundary burst | More Redis memory per user |
| **Token Bucket** | Tokens refill at rate R; consume 1 per request | Smooth bursts | Harder to implement distributed |
| **Leaky Bucket** | Requests queued and processed at fixed rate | Smooth output | High latency under load |

### This Project's Implementation

```java
public RateLimitResult checkLimit(Long userId) {
    long now  = Instant.now().toEpochMilli();
    long windowStart = now - (60 * 1000L);          // 60 seconds ago
    String key = "rate_limit:{" + userId + "}";

    // 1. Remove requests older than 60 seconds
    zSetOps.removeRangeByScore(key, 0, windowStart);

    // 2. Add current request
    zSetOps.add(key, now + "-" + UUID.randomUUID(), now);

    // 3. Count requests in window
    Long count = zSetOps.zCard(key);

    // 4. Reset TTL (60s auto-cleanup)
    redisTemplate.expire(key, Duration.ofSeconds(60));

    boolean allowed = count <= 100;
    int remaining = (int) Math.max(0, 100 - count);
    return new RateLimitResult(allowed, 100, remaining, allowed ? 0 : 1);
}
```

### HTTP Response Headers for Rate Limiting (RFC 6585)
```http
HTTP/1.1 429 Too Many Requests
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
Retry-After: 1
```

Clients use these headers to implement **exponential backoff**:
```
Wait 1s → retry → wait 2s → retry → wait 4s...
```

### The Filter Intercepts Only `/api/**`
```java
@Override
protected boolean shouldNotFilter(HttpServletRequest request) {
    return !request.getRequestURI().startsWith("/api/");
}
```
Auth endpoints (`/auth/**`) are excluded — you can't rate-limit login itself before knowing the user identity.

### Interview Questions — Rate Limiting

| # | Question | Key Answer |
|---|---|---|
| 1 | **Why use sliding window over fixed window?** | Eliminates boundary bursts. At boundary, fixed window allows 2× the limit in 2 seconds |
| 2 | **How do you rate limit by IP instead of user?** | Use IP address as key: `rate_limit:{ip}`. Harder to game with dynamic IPs |
| 3 | **What HTTP status code for rate limit exceeded?** | `429 Too Many Requests` with `Retry-After` header |
| 4 | **How does this scale across multiple app instances?** | Redis is shared state — all instances check the same ZSET. Works horizontally |
| 5 | **What if Redis is down? Should we allow or deny?** | Fail-open (allow all) for availability, fail-closed (deny all) for security. Business decision |
| 6 | **How would you add per-route rate limits (e.g. /login = 5/min)?** | Use different keys per route: `rate_limit:{userId}:{route}`. Configure limits per endpoint |
| 7 | **What is the cost of this ZSET approach per request?** | 4 Redis ops: ZREMRANGEBYSCORE + ZADD + ZCARD + EXPIRE. Round-trip ~1ms on local Redis |
| 8 | **How do you handle the unique member value in ZADD?** | `timestamp + UUID` ensures uniqueness even for same-millisecond requests |

---

## 3. JWT — JSON Web Tokens

### What is a JWT?

A JWT is a self-contained, signed token that encodes claims (statements about a user). The server doesn't need to store it — it just verifies the signature.

> **Real-world analogy:** A driver's licence. The DMV (auth server) issues it with your details. Any police officer (API server) can verify it by checking the hologram (signature) — no need to call the DMV.

### JWT Structure

```
eyJhbGciOiJIUzI1NiJ9   .   eyJ1aWQiOjEsInR5cGUiOiJhY2Nlc3MifQ   .   signature
      HEADER                              PAYLOAD                        SIGNATURE
```

**Decoded:**
```json
// Header
{ "alg": "HS256" }

// Payload (Claims)
{
  "sub": "alice",
  "uid": 1,
  "type": "access",
  "roles": "ROLE_USER",
  "jti": "uuid-unique-per-token",
  "iat": 1714060000,
  "exp": 1714060900
}
```

### Access Token vs Refresh Token

| Property | Access Token | Refresh Token |
|---|---|---|
| **TTL** | 15 minutes | 14 days |
| **Type claim** | `"access"` | `"refresh"` |
| **Extra claim** | `roles` | `deviceId` |
| **Used for** | API requests | Getting new access token |
| **Stored in Redis?** | Only if blacklisted | Yes — per user+device |
| **Validate at** | Every API call | `/auth/refresh` only |

### Why Short-Lived Access Tokens?

If an access token is stolen, it's only valid for 15 minutes. Refresh tokens are long-lived but stored server-side — they can be revoked instantly.

### Claim Ordering Bug in JJWT 0.12.x (Fixed in This Project)

```java
// ❌ BUGGY — .claims(map) could override .claim("uid") depending on call order
Jwts.builder()
    .claim("uid", 1L)
    .claim("type", "access")
    .claims(Map.of("roles", "ROLE_USER"))  // may wipe uid/type!
    .compact();

// ✅ FIXED — extra claims first, named claims always win
extraClaims.forEach(builder::claim);   // roles → set first
builder.claim("uid", userId);          // uid → set last, always wins
builder.claim("type", type);           // type → set last, always wins
```

### Signature Verification
Algorithm: HMAC-SHA256 (symmetric — same key signs and verifies)
```
HMACSHA256(base64(header) + "." + base64(payload), secretKey) == signature
```
If any part of the token is tampered with, the signature won't match → `JwtException` thrown.

### The `jti` (JWT ID) Claim
Each token gets a unique `UUID` as its `jti`. This enables:
- Token fingerprinting
- Blacklisting specific tokens (by jti instead of full token string)
- Detecting token reuse in rotation schemes

### Interview Questions — JWT

| # | Question | Key Answer |
|---|---|---|
| 1 | **Can you decode a JWT without the secret key?** | Yes — base64 decode gives you header and payload. But you can't *verify* it without the secret |
| 2 | **What is the difference between authentication and authorization?** | AuthN = who are you? (JWT validates identity). AuthZ = what can you do? (roles/claims decide) |
| 3 | **Why not store JWT in localStorage?** | Vulnerable to XSS. Prefer HttpOnly cookies which are inaccessible to JS |
| 4 | **What happens when a JWT expires?** | `exp` claim check fails → `ExpiredJwtException`. Client must use refresh token to get a new one |
| 5 | **What is the difference between symmetric and asymmetric JWT signing?** | HS256 = shared secret (1 key). RS256 = private key signs, public key verifies (better for microservices) |
| 6 | **Can you invalidate a JWT before it expires?** | Not natively — stateless. Need a blacklist in Redis (what this project does on logout) |
| 7 | **What claims are standard in JWT?** | `sub` (subject), `iss` (issuer), `exp` (expiry), `iat` (issued at), `jti` (JWT ID), `aud` (audience) |
| 8 | **Why do we have both access and refresh tokens instead of one long-lived token?** | Short access TTL limits damage from theft; refresh token can be revoked server-side immediately |

---

## 4. Refresh Token Rotation & Reuse Detection

### What is Refresh Token Rotation?

Every time you use a refresh token, you get a **brand new** one back. The old one is immediately invalidated.

> **Real-world analogy:** A hotel key card that expires after each use — you get a fresh card every time you go to the front desk. If someone copies your card, the hotel knows immediately when both cards are used.

### The Flow

```
Client                           Server (AuthService)
  |                                     |
  |── POST /auth/refresh ──────────────>|
  |   { refreshToken: "OLD" }           |
  |                                     |-- verify OLD is valid JWT
  |                                     |-- check OLD == stored in Redis
  |                                     |-- delete OLD from Redis
  |                                     |-- generate NEW refresh token
  |                                     |-- store NEW in Redis
  |<── { accessToken, refreshToken: "NEW" } ──|
```

### Reuse Attack Detection

What if an attacker steals OLD before you use it?

```
Legitimate user uses OLD → gets NEW, OLD deleted from Redis
Attacker uses OLD →        Redis has NEW, not OLD → MISMATCH DETECTED
                           Server revokes ALL sessions for this user
```

```java
public boolean isRefreshReuseAttempt(Long userId, String deviceId, String token) {
    String current = getRefreshToken(userId, deviceId);  // get what's stored
    // stored exists AND doesn't match what was sent → someone already rotated it
    return current != null && !Objects.equals(current, token);
}
```

**If reuse detected:**
1. Revoke ALL sessions for this user (all devices)
2. Return `401 Unauthorized`
3. User must log in again

This is called **refresh token family invalidation** — industry standard.

### Per-Device Token Storage

```
Redis Key: refresh:{userId}:{deviceId}

refresh:1:mobile   → token-abc
refresh:1:web      → token-xyz
refresh:1:tablet   → token-def
```

If mobile is compromised, only mobile sessions are revoked on logout. If reuse is detected, ALL are revoked.

### Interview Questions — Refresh Token Rotation

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is refresh token rotation?** | Issuing a new refresh token on every use, invalidating the old one |
| 2 | **How do you detect a stolen refresh token?** | If old token appears after rotation, stored token won't match → reuse detected → revoke all sessions |
| 3 | **Why revoke ALL sessions on reuse detection?** | Can't know which session was compromised. Safest to force re-auth everywhere |
| 4 | **What is refresh token family invalidation?** | Chaining tokens; if any old token in the chain is replayed, invalidate all descendants |
| 5 | **Why store refresh tokens per device?** | Logout on mobile doesn't affect web session. Granular control |
| 6 | **What is the key format for refresh tokens in Redis?** | `refresh:{userId}:{deviceId}` — namespaced for quick lookup and pattern-based deletion |
| 7 | **What if the client loses the new refresh token before storing it?** | User must re-login. This is a known trade-off of rotation — client must persist immediately |
| 8 | **How is the deviceId validated?** | It's inside the signed JWT (`deviceId` claim). Client can't spoof it without the secret |

---

## 5. Access Token Blacklisting

### Why Blacklist Access Tokens?

JWTs are stateless — once issued, the server can't "un-issue" them. If a user logs out but their token was stolen, the thief can use it until expiry.

> **Real-world analogy:** A cinema ticket — once printed, you can enter until the show ends. Blacklisting = the cinema puts your seat number on a "void" list at the door.

### How It Works

```java
// On logout — add token to Redis blacklist with TTL = remaining token lifetime
public void blacklistAccessToken(String token, Duration ttl) {
    redisTemplate.opsForValue().set("access:blacklist:" + token, "1", ttl);
}

// On every API request — check blacklist before serving
public boolean isBlacklisted(String token) {
    return Boolean.TRUE.equals(redisTemplate.hasKey("access:blacklist:" + token));
}
```

### Redis Key Auto-Cleanup
The blacklist entry TTL = exactly how long the token would have been valid anyway:
```java
Instant expiration = claims.getExpiration().toInstant();
Duration ttl = Duration.between(Instant.now(), expiration);
// After 15 min, the entry auto-deletes — no manual cleanup ever needed
```

### Trade-off

| | Stateless JWT (no blacklist) | With Redis Blacklist |
|---|---|---|
| **Logout works?** | ❌ No | ✅ Yes |
| **Redis dependency?** | None | Every API request |
| **Memory use** | None | 1 key per active logout |
| **Performance** | Faster | +1 Redis lookup per request |

### Interview Questions — Blacklisting

| # | Question | Key Answer |
|---|---|---|
| 1 | **Why can't you simply delete a JWT to log someone out?** | JWTs are stateless — the server doesn't store them. Verification only needs the signature and secret |
| 2 | **What is the trade-off of adding a blacklist?** | Adds statefulness (Redis dependency on every request). Benefit: immediate logout capability |
| 3 | **Why does the blacklist TTL equal the token's remaining lifetime?** | After token naturally expires, the blacklist entry is useless — auto-delete saves memory |
| 4 | **What key format is used for the blacklist?** | `access:blacklist:{full-jwt-string}` — full token is the key for O(1) lookup |
| 5 | **Could you use jti instead of the full token as blacklist key?** | Yes — shorter key. But requires parsing the token first to extract jti |
| 6 | **What happens if Redis is down during a logout?** | Blacklist write fails silently. Token remains usable until expiry. Accept or use Redis with replication |

---

## 6. Spring Security Filter Chain

### How Spring Security Works

Spring Security intercepts every HTTP request through a chain of filters. Each filter has a specific responsibility.

> **Real-world analogy:** Airport security. You pass through multiple checkpoints in order: ticket check → ID check → baggage scan → boarding gate. Each checkpoint is a filter.

### This Project's Filter Order

```
Incoming Request
     ↓
[JwtAuthenticationFilter]    ← validates JWT, sets SecurityContext
     ↓
[RateLimiterFilter]          ← checks Redis sliding window
     ↓
[Spring Security AuthZ]      ← checks if user has required role
     ↓
[Controller]
```

### JwtAuthenticationFilter

```java
// Runs on EVERY request
protected void doFilterInternal(...) {
    String token = extractBearer(request);      // get "Bearer xxx"
    Claims claims = jwtService.parse(token);    // verify signature
    
    if (tokenStoreService.isBlacklisted(token)) {
        response.sendError(401, "Token blacklisted");
        return;                                  // stop chain
    }
    if (!"access".equals(claims.get("type"))) {
        response.sendError(401, "Invalid token type");
        return;
    }
    // Set authentication in SecurityContext
    SecurityContextHolder.getContext().setAuthentication(auth);
    filterChain.doFilter(request, response);    // continue chain
}
```

### SecurityConfig Filter Registration

```java
http
  .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
  .addFilterAfter(rateLimiterFilter, JwtAuthenticationFilter.class);
```

**Why this order matters:**
- JWT runs BEFORE Spring's default auth filter → SecurityContext is set before Spring checks it
- Rate limiter runs AFTER JWT → only limits authenticated users (knows their ID)

### AuthenticationEntryPoint — Proper 401

```java
// Without this, Spring returns 403 for unauthenticated requests (wrong for REST APIs)
.exceptionHandling(ex -> ex
    .authenticationEntryPoint((req, res, authEx) ->
        res.sendError(HttpServletResponse.SC_UNAUTHORIZED, authEx.getMessage())))
```

- `403 Forbidden` = authenticated but not authorized (wrong role)
- `401 Unauthorized` = not authenticated at all (no/bad token)

### @PreAuthorize & Method-Level Security

```java
@EnableMethodSecurity  // in SecurityConfig

@GetMapping("/api/test")
@PreAuthorize("hasAnyRole('USER', 'ADMIN')")  // role check at method level
public Map<String, String> test() { ... }
```

### OncePerRequestFilter

Both filters extend `OncePerRequestFilter` — guaranteed to run exactly once per request, even in async/forward scenarios.

### Interview Questions — Spring Security

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is the difference between 401 and 403?** | 401 = not authenticated (no/bad token). 403 = authenticated but forbidden (wrong role) |
| 2 | **What is SecurityContextHolder?** | Thread-local store for the current user's Authentication object. Set by JWT filter, read by Spring Security's AuthZ layer |
| 3 | **What is the default Spring Security filter if you don't configure anything?** | Form-based login with session. `SessionCreationPolicy.STATELESS` disables this for REST APIs |
| 4 | **What does @EnableMethodSecurity do?** | Enables `@PreAuthorize`, `@PostAuthorize` annotations for method-level authorization |
| 5 | **Why use OncePerRequestFilter instead of a plain Filter?** | Servlet spec allows filters to be called multiple times in forward chains. OncePerRequestFilter prevents this |
| 6 | **What is CSRF and why is it disabled here?** | Cross-Site Request Forgery attack. Stateless JWT APIs aren't vulnerable to CSRF (no session cookie), so it's safely disabled |
| 7 | **What is an AuthenticationEntryPoint?** | Called when an unauthenticated request hits a secured URL. Used to return custom 401 response instead of Spring's default redirect |
| 8 | **How does Spring Security know the user's roles?** | From `GrantedAuthority` objects in the `Authentication`. JWT filter parses roles from token claims and creates `SimpleGrantedAuthority` |

---

## 7. Spring Boot Architecture

### Auto-Configuration
Spring Boot scans your classpath and auto-configures beans. Adding `spring-boot-starter-data-redis` automatically creates `StringRedisTemplate` — no XML needed.

### Application Properties Profiles

```
application.properties          ← default (production/docker)
application-local.properties    ← local dev (localhost ports)
application-test.properties     ← test (H2, mock Redis)
```

```bash
# Activate a profile
-Dspring.profiles.active=local   # JVM arg
SPRING_PROFILES_ACTIVE=local     # environment variable
```

Spring merges the active profile file on top of the default — only overridden properties change.

### @SpringBootApplication = 3 annotations
```java
@SpringBootApplication
// = @Configuration + @EnableAutoConfiguration + @ComponentScan
```

### CommandLineRunner — DataInitializer
```java
@Bean
public CommandLineRunner seedUsers(...) {
    return args -> {
        // runs on startup — seeds admin and user accounts
    };
}
```

### Layered Architecture in This Project

```
Controller   → receives HTTP, delegates to service
Service      → business logic, orchestrates
Repository   → data access (JPA / Redis)
Filter       → cross-cutting concerns (auth, rate limit)
Config       → Spring beans, security setup
DTO          → data transfer objects (records)
Exception    → error handling (@RestControllerAdvice)
```

### Interview Questions — Spring Boot

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is Spring Boot auto-configuration?** | Conditionally creates beans based on classpath presence (`@ConditionalOnClass`). Reduces boilerplate |
| 2 | **What is the difference between @Component, @Service, @Repository?** | All are `@Component` specializations. `@Service` = business layer, `@Repository` = DAO (translates DB exceptions), `@Component` = generic |
| 3 | **What is a Spring profile?** | Named configuration sets. Active profile's properties override defaults. Useful for env-specific config |
| 4 | **What is @RestControllerAdvice?** | Global exception handler across all controllers. Returns structured error responses instead of stack traces |
| 5 | **What is the difference between @Bean and @Component?** | `@Bean` in `@Configuration` = explicit factory method. `@Component` = auto-detected by scan |
| 6 | **What is CommandLineRunner?** | Interface executed after Spring context starts. Used for seeding data, startup tasks |
| 7 | **How does Spring Boot handle multiple data sources (JPA + Redis)?** | Both have separate auto-configurations. `RepositoryConfigurationDelegate` must identify which repository belongs to which store |

---

## 8. JPA & Hibernate

### Entity Design

```java
@Entity
@Table(name = "users", indexes = {
    @Index(name = "idx_users_username", columnList = "username", unique = true)
})
public class User {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role_name")
    private Set<String> roles = new HashSet<>();
}
```

### @ElementCollection for Roles
Instead of a separate `Role` entity, `@ElementCollection` stores roles in a `user_roles` join table:
```sql
CREATE TABLE user_roles (
  user_id    BIGINT NOT NULL,
  role_name  VARCHAR(255) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);
```

Avoids unnecessary complexity of a bidirectional `@ManyToMany` for a simple string collection.

### Index on Username
```java
@Index(name = "idx_users_username", columnList = "username", unique = true)
```
Login queries `SELECT * FROM users WHERE username = ?` — without an index, this is a full table scan O(N). With index, it's O(log N).

### Interview Questions — JPA

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is the N+1 problem?** | Fetching a list of entities, then making 1 query per entity for associations. Fix: JOIN FETCH or `FetchType.EAGER` where appropriate |
| 2 | **What is the difference between EAGER and LAZY loading?** | EAGER = load association immediately. LAZY = load on first access. LAZY is default for collections |
| 3 | **What is @ElementCollection?** | Maps a collection of basic types or embeddables to a separate table. No need for a full entity class |
| 4 | **Why use GenerationType.IDENTITY?** | Delegates ID generation to the database AUTO_INCREMENT. Simpler than sequences. MySQL-native |
| 5 | **What is the difference between merge, persist, and save?** | `persist` = new entity to DB. `merge` = detached entity back to managed. JPA `save` checks entity state first |
| 6 | **What is `ddl-auto=update` vs `create-drop`?** | `update` = add new columns/tables, never delete. `create-drop` = drop and recreate on every startup (tests only) |
| 7 | **Why add an index on username?** | Login lookups are `WHERE username = ?`. Without index = full table scan. Index = O(log N) B-tree lookup |

---

## 9. Testing — Unit, Integration & Mocking

### Test Pyramid in This Project

```
         /\
        /  \   Integration (5)
       /    \  AuthGatewayIntegrationTest
      /------\
     /        \  Unit Tests (37)
    / Service  \  AuthServiceTest, JwtServiceTest,
   /  Layer     \  RateLimiterServiceTest, TokenStoreServiceTest
  /──────────────\
```

### Unit Tests — No Spring Context

```java
class JwtServiceTest {
    // Create directly — no Spring needed
    private final JwtService jwtService = new JwtService("secret-key...");

    @Test
    void shouldThrowOnTamperedToken() {
        String token = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        String tampered = token.substring(0, token.length() - 4) + "XXXX";
        assertThrows(JwtException.class, () -> jwtService.parse(tampered));
    }
}
```

**Fast:** Runs in milliseconds. No I/O, no network.

### Mocking with Mockito

```java
// Create a mock
StringRedisTemplate redisTemplate = Mockito.mock(StringRedisTemplate.class);

// Stub a method
when(zSetOps.zCard(anyString())).thenReturn(50L);

// Verify a method was called
verify(redisTemplate).expire(anyString(), any());
```

> **Real-world analogy:** A flight simulator. You test the pilot (service) with a fake cockpit (mock). No real plane needed.

### The doAnswer Pattern for Complex Mocks

```java
// When forEachRemaining is called on our cursor mock, invoke the consumer ourselves
doAnswer(invocation -> {
    Consumer<String> consumer = invocation.getArgument(0);
    List.of("refresh:7:mobile", "refresh:7:web").forEach(consumer);
    return null;
}).when(cursor).forEachRemaining(any());
```

Used when a void method or default interface method needs to produce side effects.

### Integration Tests — Full Spring Context

```java
@SpringBootTest          // starts real Spring context
@AutoConfigureMockMvc    // creates MockMvc for HTTP tests
@MockBean StringRedisTemplate redisTemplate  // no real Redis needed
```

**MockMvc** lets you test HTTP without starting a real server:
```java
mockMvc.perform(post("/auth/login")
        .contentType(APPLICATION_JSON)
        .content(objectMapper.writeValueAsString(loginRequest)))
    .andExpect(status().isOk())
    .andExpect(jsonPath("$.accessToken").exists());
```

### Test Properties Override

```properties
# src/test/resources/application.properties
spring.datasource.url=jdbc:h2:mem:testdb;MODE=MySQL;NON_KEYWORDS=USER
spring.datasource.driver-class-name=org.h2.Driver
spring.jpa.hibernate.ddl-auto=create-drop
```

H2 in-memory DB simulates MySQL. `MODE=MySQL` makes it mostly compatible.

### ArgumentCaptor — Inspect What Was Passed

```java
ArgumentCaptor<Collection<String>> captor = ArgumentCaptor.forClass(Collection.class);
verify(redisTemplate).delete(captor.capture());
Collection<String> deleted = captor.getValue();
assertTrue(deleted.contains("refresh:7:mobile"));
```

### Interview Questions — Testing

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is the difference between a mock and a stub?** | Stub = returns fixed values. Mock = verifiable — you assert it was called with specific args |
| 2 | **What is @SpringBootTest vs @WebMvcTest?** | `@SpringBootTest` = full context. `@WebMvcTest` = only web layer (controllers, filters). Faster |
| 3 | **What is MockMvc?** | Spring test utility that simulates HTTP requests through the filter chain without a real server |
| 4 | **Why use @MockBean instead of @Mock in integration tests?** | `@MockBean` registers the mock in the Spring context, replacing the real bean. `@Mock` is plain Mockito, not aware of Spring |
| 5 | **What is the Test Pyramid?** | Unit > Integration > E2E. More unit tests (fast, cheap), fewer E2E tests (slow, expensive) |
| 6 | **Why use H2 for tests instead of MySQL?** | In-memory, no installation, auto-created/destroyed. Tests are self-contained and portable |
| 7 | **What does ArgumentCaptor do?** | Captures the argument passed to a mocked method so you can assert its value |
| 8 | **What is the difference between @BeforeEach and @BeforeAll?** | `@BeforeEach` = runs before every test method. `@BeforeAll` = runs once before all tests in class (must be static) |

---

## 10. Docker & Docker Compose

### What is Docker?

Docker packages your application and all its dependencies into a **container** — an isolated, reproducible environment.

> **Real-world analogy:** A shipping container. It can hold any cargo (app) and run on any ship (server) without modification. The contents and environment are identical everywhere.

### Dockerfile Explained

```dockerfile
FROM eclipse-temurin:17-jre        # base image with JRE 17
WORKDIR /app                        # working directory inside container
COPY target/auth-gateway-*.jar app.jar  # copy built JAR
EXPOSE 8080                         # document the port
ENTRYPOINT ["java", "-jar", "app.jar"]  # run command
```

### docker-compose.yml Explained

```yaml
services:
  mysql:
    image: mysql:8                  # official MySQL 8 image
    environment:
      MYSQL_ROOT_PASSWORD: ...      # env var inside container
    ports:
      - "3307:3306"                 # host:container port mapping
    healthcheck:                    # wait until truly ready
      test: ["CMD", "mysqladmin", "ping"]
      interval: 10s

  redis:
    image: redis:7
    ports:
      - "6379:6379"

  app:
    build: .                        # build from local Dockerfile
    depends_on:
      mysql:
        condition: service_healthy  # wait for healthcheck, not just started
```

### Port Mapping: host:container

```
host:3307  →  container:3306
```
- Inside Docker network: `mysql:3306` (service name as hostname)
- From your laptop: `localhost:3307`

That's why:
- `application.properties` uses `mysql:3306` (Docker-to-Docker)
- `application-local.properties` uses `localhost:3307` (host-to-Docker)

### healthcheck vs depends_on

```yaml
# ❌ BAD — app starts when mysql container starts (not when MySQL is ready)
depends_on:
  - mysql

# ✅ GOOD — app starts only when mysqladmin ping succeeds
depends_on:
  mysql:
    condition: service_healthy
```

MySQL takes 10-30 seconds to initialise inside the container. Without healthcheck, the app starts too early and crash-loops.

### Running Only Infrastructure

```bash
# Start only MySQL + Redis (app runs locally)
docker-compose up mysql redis -d

# Start everything including app
docker-compose up --build

# Stop and remove containers
docker-compose down

# Stop and also delete volumes (wipes data)
docker-compose down -v
```

### Interview Questions — Docker

| # | Question | Key Answer |
|---|---|---|
| 1 | **What is the difference between an image and a container?** | Image = blueprint (read-only). Container = running instance of an image |
| 2 | **What is the difference between COPY and ADD in Dockerfile?** | `COPY` = simple file copy. `ADD` = supports URLs and auto-extracts archives. Prefer COPY |
| 3 | **What is a Docker volume?** | Persistent storage that survives container restarts. Defined as `volumes:` in compose |
| 4 | **Why use service_healthy instead of just depends_on?** | `depends_on` only waits for the container process to start — not for the app inside to be ready |
| 5 | **How do containers communicate in docker-compose?** | By service name as hostname (e.g., `mysql:3306`). Docker compose creates a default network |
| 6 | **What is the difference between `-d` and not using it?** | `-d` = detached mode (background). Without it, logs stream to your terminal and Ctrl+C stops containers |
| 7 | **What is a multi-stage Docker build?** | First stage compiles (Maven image), second stage copies only the JAR (JRE image). Smaller final image |
| 8 | **What does EXPOSE do in a Dockerfile?** | Documents which port the container listens on. Does NOT actually publish it — `ports:` in compose does that |

---

## Quick Reference — All Concepts

```
Redis              → in-memory store, ZSET for sliding window, STRING for tokens
Rate Limiting      → sliding window, ZREMRANGEBYSCORE + ZADD + ZCARD, 100 req/min
JWT                → signed claims, access (15m) + refresh (14d), HMAC-SHA256
Refresh Rotation   → new token each use, reuse = revoke all sessions
Blacklisting       → Redis key per token on logout, TTL = remaining token lifetime
Spring Security    → filter chain, JwtFilter → RateFilter → AuthZ, 401 EntryPoint
Spring Boot        → auto-config, profiles, CommandLineRunner, layered architecture
JPA                → @Entity, @ElementCollection, index on username, ddl-auto
Testing            → Unit (Mockito) + Integration (MockMvc + @MockBean), H2 for DB
Docker             → image/container, port mapping, healthcheck, compose profiles
```
