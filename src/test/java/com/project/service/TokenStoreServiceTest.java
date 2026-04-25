package com.project.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@DisplayName("TokenStoreService Unit Tests")
class TokenStoreServiceTest {

    private StringRedisTemplate redisTemplate;
    private ValueOperations<String, String> valueOps;
    private TokenStoreService tokenStoreService;

    @BeforeEach
    void setUp() {
        redisTemplate = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        when(redisTemplate.opsForValue()).thenReturn(valueOps);
        tokenStoreService = new TokenStoreService(redisTemplate);
    }

    // ── Store Refresh Token ──────────────────────────────────────────────────

    @Test
    @DisplayName("storeRefreshToken: stores with correct key and TTL")
    void shouldStoreRefreshTokenWithCorrectKeyAndTtl() {
        tokenStoreService.storeRefreshToken(1L, "mobile", "token-xyz", Duration.ofDays(14));

        verify(valueOps).set("refresh:1:mobile", "token-xyz", Duration.ofDays(14));
    }

    // ── Get Refresh Token ────────────────────────────────────────────────────

    @Test
    @DisplayName("getRefreshToken: retrieves token by correct key")
    void shouldGetRefreshTokenByKey() {
        when(valueOps.get("refresh:5:desktop")).thenReturn("my-token");

        String result = tokenStoreService.getRefreshToken(5L, "desktop");

        assertEquals("my-token", result);
    }

    @Test
    @DisplayName("getRefreshToken: returns null when key does not exist")
    void shouldReturnNullWhenRefreshTokenMissing() {
        when(valueOps.get(anyString())).thenReturn(null);
        assertNull(tokenStoreService.getRefreshToken(1L, "mobile"));
    }

    // ── Revoke Refresh Token ─────────────────────────────────────────────────

    @Test
    @DisplayName("revokeRefreshToken: deletes the correct key")
    void shouldRevokeRefreshTokenByKey() {
        tokenStoreService.revokeRefreshToken(3L, "ios");

        verify(redisTemplate).delete("refresh:3:ios");
    }

    // ── isRefreshReuseAttempt ────────────────────────────────────────────────

    @Test
    @DisplayName("isRefreshReuseAttempt: returns false when stored token matches")
    void shouldReturnFalseWhenTokenMatches() {
        when(valueOps.get("refresh:1:mobile")).thenReturn("correct-token");
        assertFalse(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", "correct-token"));
    }

    @Test
    @DisplayName("isRefreshReuseAttempt: returns true when stored token differs (reuse attack)")
    void shouldReturnTrueWhenTokenDiffers() {
        when(valueOps.get("refresh:1:mobile")).thenReturn("stored-token");
        assertTrue(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", "different-token"));
    }

    @Test
    @DisplayName("isRefreshReuseAttempt: returns false when no token stored (new device)")
    void shouldReturnFalseWhenNoTokenStored() {
        when(valueOps.get(anyString())).thenReturn(null);
        assertFalse(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", "any-token"));
    }

    // ── revokeAllUserSessions (SCAN-based) ───────────────────────────────────

    @Test
    @DisplayName("revokeAllUserSessions: uses SCAN pattern and deletes found keys")
    @SuppressWarnings("unchecked")
    void shouldRevokeAllSessionsViaScan() {
        Cursor<String> cursor = mock(Cursor.class);
        List<String> fakeKeys = List.of("refresh:7:mobile", "refresh:7:web");
        // forEachRemaining is a default method on Iterator; use doAnswer to invoke the consumer
        doAnswer(invocation -> {
            Consumer<String> consumer = invocation.getArgument(0);
            fakeKeys.forEach(consumer);
            return null;
        }).when(cursor).forEachRemaining(Mockito.<Consumer<String>>any());
        when(redisTemplate.scan(any(ScanOptions.class))).thenReturn(cursor);

        tokenStoreService.revokeAllUserSessions(7L);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Collection<String>> captor = ArgumentCaptor.forClass(Collection.class);
        verify(redisTemplate).delete(captor.capture());
        Collection<String> deleted = captor.getValue();
        assertTrue(deleted.contains("refresh:7:mobile"));
        assertTrue(deleted.contains("refresh:7:web"));
        assertEquals(2, deleted.size());
    }

    @Test
    @DisplayName("revokeAllUserSessions: does nothing when no sessions found")
    @SuppressWarnings("unchecked")
    void shouldNotDeleteWhenNoSessionsFound() {
        Cursor<String> cursor = mock(Cursor.class);
        when(cursor.hasNext()).thenReturn(false);
        when(redisTemplate.scan(any(ScanOptions.class))).thenReturn(cursor);

        tokenStoreService.revokeAllUserSessions(99L);

        verify(redisTemplate, never()).delete(anyList());
    }

    // ── Blacklist ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("blacklistAccessToken: stores token with 'access:blacklist:' prefix and TTL")
    void shouldBlacklistWithPrefixAndTtl() {
        tokenStoreService.blacklistAccessToken("my-jwt", Duration.ofMinutes(5));

        verify(valueOps).set("access:blacklist:my-jwt", "1", Duration.ofMinutes(5));
    }

    @Test
    @DisplayName("isBlacklisted: returns true when key exists in Redis")
    void shouldReturnTrueWhenTokenIsBlacklisted() {
        when(redisTemplate.hasKey("access:blacklist:bad-token")).thenReturn(true);
        assertTrue(tokenStoreService.isBlacklisted("bad-token"));
    }

    @Test
    @DisplayName("isBlacklisted: returns false when key does not exist")
    void shouldReturnFalseWhenTokenIsNotBlacklisted() {
        when(redisTemplate.hasKey(anyString())).thenReturn(false);
        assertFalse(tokenStoreService.isBlacklisted("good-token"));
    }

    @Test
    @DisplayName("isBlacklisted: returns false safely when hasKey returns null")
    void shouldReturnFalseWhenHasKeyReturnsNull() {
        when(redisTemplate.hasKey(anyString())).thenReturn(null);
        assertFalse(tokenStoreService.isBlacklisted("some-token"));
    }
}
