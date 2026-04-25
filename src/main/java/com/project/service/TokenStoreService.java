package com.project.service;

import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

@Service
public class TokenStoreService {

    private final StringRedisTemplate redisTemplate;

    public TokenStoreService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void storeRefreshToken(Long userId, String deviceId, String refreshToken, Duration ttl) {
        redisTemplate.opsForValue().set(refreshKey(userId, deviceId), refreshToken, ttl);
    }

    public String getRefreshToken(Long userId, String deviceId) {
        return redisTemplate.opsForValue().get(refreshKey(userId, deviceId));
    }

    public void revokeRefreshToken(Long userId, String deviceId) {
        redisTemplate.delete(refreshKey(userId, deviceId));
    }

    public boolean isRefreshReuseAttempt(Long userId, String deviceId, String token) {
        String current = getRefreshToken(userId, deviceId);
        return current != null && !Objects.equals(current, token);
    }

    /**
     * Revokes all refresh tokens for a user using SCAN (non-blocking, O(N) amortized).
     * Avoids the dangerous KEYS command which blocks Redis in production.
     */
    public void revokeAllUserSessions(Long userId) {
        String pattern = "refresh:" + userId + ":*";
        List<String> keysToDelete = new ArrayList<>();
        try (Cursor<String> cursor = redisTemplate.scan(
                ScanOptions.scanOptions().match(pattern).count(100).build())) {
            cursor.forEachRemaining(keysToDelete::add);
        }
        if (!keysToDelete.isEmpty()) {
            redisTemplate.delete(keysToDelete);
        }
    }

    public void blacklistAccessToken(String token, Duration ttl) {
        redisTemplate.opsForValue().set("access:blacklist:" + token, "1", ttl);
    }

    public boolean isBlacklisted(String token) {
        return Boolean.TRUE.equals(redisTemplate.hasKey("access:blacklist:" + token));
    }

    private String refreshKey(Long userId, String deviceId) {
        return "refresh:" + userId + ":" + deviceId;
    }
}
