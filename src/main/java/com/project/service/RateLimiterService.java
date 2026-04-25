package com.project.service;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ZSetOperations;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.UUID;

@Service
public class RateLimiterService {

    private static final int LIMIT = 100;
    private static final int WINDOW_SECONDS = 60;
    private final StringRedisTemplate redisTemplate;

    public RateLimiterService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public RateLimitResult checkLimit(Long userId) {
        long now = Instant.now().toEpochMilli();
        long windowStart = now - (WINDOW_SECONDS * 1000L);
        String key = "rate_limit:{" + userId + "}";
        ZSetOperations<String, String> zSetOps = redisTemplate.opsForZSet();

        zSetOps.removeRangeByScore(key, 0, windowStart);
        zSetOps.add(key, now + "-" + UUID.randomUUID(), now);
        Long count = zSetOps.zCard(key);
        redisTemplate.expire(key, java.time.Duration.ofSeconds(WINDOW_SECONDS));

        int current = count == null ? 0 : count.intValue();
        int remaining = Math.max(0, LIMIT - current);
        boolean allowed = current <= LIMIT;
        int retryAfter = allowed ? 0 : 1;

        return new RateLimitResult(allowed, LIMIT, remaining, retryAfter);
    }

    public record RateLimitResult(boolean allowed, int limit, int remaining, int retryAfterSeconds) {
    }
}
