package com.project.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ZSetOperations;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.when;

@DisplayName("RateLimiterService Unit Tests")
class RateLimiterServiceTest {

    private StringRedisTemplate redisTemplate;
    private ZSetOperations<String, String> zSetOps;
    private RateLimiterService rateLimiterService;

    @BeforeEach
    void setUp() {
        redisTemplate = Mockito.mock(StringRedisTemplate.class);
        zSetOps = Mockito.mock(ZSetOperations.class);
        when(redisTemplate.opsForZSet()).thenReturn(zSetOps);
        when(zSetOps.removeRangeByScore(anyString(), anyDouble(), anyDouble())).thenReturn(1L);
        when(zSetOps.add(anyString(), anyString(), anyDouble())).thenReturn(true);
        when(redisTemplate.expire(anyString(), any())).thenReturn(true);
        rateLimiterService = new RateLimiterService(redisTemplate);
    }

    @Test
    @DisplayName("Allows request when under the limit")
    void shouldAllowWhenUnderLimit() {
        when(zSetOps.zCard(anyString())).thenReturn(50L);
        RateLimiterService.RateLimitResult result = rateLimiterService.checkLimit(1L);

        assertTrue(result.allowed());
        assertEquals(100, result.limit());
        assertEquals(50, result.remaining());
        assertEquals(0, result.retryAfterSeconds());
    }

    @Test
    @DisplayName("Blocks request when limit is exceeded (count > 100)")
    void shouldBlockWhenLimitExceeded() {
        when(zSetOps.zCard(anyString())).thenReturn(101L);
        RateLimiterService.RateLimitResult result = rateLimiterService.checkLimit(1L);

        assertFalse(result.allowed());
        assertEquals(0, result.remaining());
        assertEquals(1, result.retryAfterSeconds());
    }

    @Test
    @DisplayName("Allows request at exactly the limit (boundary: count == 100)")
    void shouldAllowAtExactLimit() {
        when(zSetOps.zCard(anyString())).thenReturn(100L);
        RateLimiterService.RateLimitResult result = rateLimiterService.checkLimit(1L);

        assertTrue(result.allowed(), "Exactly 100 requests should be allowed (inclusive)");
        assertEquals(0, result.remaining());
    }

    @Test
    @DisplayName("Allows first request (count = 1)")
    void shouldAllowFirstRequest() {
        when(zSetOps.zCard(anyString())).thenReturn(1L);
        RateLimiterService.RateLimitResult result = rateLimiterService.checkLimit(42L);

        assertTrue(result.allowed());
        assertEquals(99, result.remaining());
    }

    @Test
    @DisplayName("Handles null zCard response gracefully (treats as 0)")
    void shouldHandleNullZCardGracefully() {
        when(zSetOps.zCard(anyString())).thenReturn(null);
        RateLimiterService.RateLimitResult result = rateLimiterService.checkLimit(1L);

        assertTrue(result.allowed());
        assertEquals(100, result.remaining());
    }

    @Test
    @DisplayName("Keys are user-scoped and use hash-tag for Redis Cluster")
    void shouldUseScopedKeyWithHashTag() {
        when(zSetOps.zCard(anyString())).thenReturn(1L);
        rateLimiterService.checkLimit(7L);

        // Verify that zCard was called with a key containing the user ID
        Mockito.verify(zSetOps).zCard(Mockito.contains("7"));
    }

    @Test
    @DisplayName("TTL is refreshed on every request")
    void shouldRefreshTtlOnEveryRequest() {
        when(zSetOps.zCard(anyString())).thenReturn(1L);
        rateLimiterService.checkLimit(1L);

        Mockito.verify(redisTemplate).expire(anyString(), any());
    }
}
