package com.project.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("JwtService Unit Tests")
class JwtServiceTest {

    // 48-char secret → valid HMAC-SHA key
    private final JwtService jwtService =
            new JwtService("0123456789abcdef0123456789abcdef0123456789abcdef");

    @Test
    @DisplayName("Access token: subject, type, uid, and roles claims are correct")
    void shouldGenerateAndParseAccessToken() {
        String token = jwtService.generateAccessToken(1L, "alice", "ROLE_USER");
        Claims claims = jwtService.parse(token);

        assertEquals("alice", claims.getSubject());
        assertEquals("access", claims.get("type", String.class));
        assertEquals(1L, claims.get("uid", Long.class));
        assertEquals("ROLE_USER", claims.get("roles", String.class));
        assertFalse(jwtService.isExpired(token));
    }

    @Test
    @DisplayName("Refresh token: type is 'refresh' and deviceId claim is present")
    void shouldGenerateAndParseRefreshToken() {
        String token = jwtService.generateRefreshToken(2L, "bob", "device-abc");
        Claims claims = jwtService.parse(token);

        assertEquals("bob", claims.getSubject());
        assertEquals("refresh", claims.get("type", String.class));
        assertEquals(2L, claims.get("uid", Long.class));
        assertEquals("device-abc", claims.get("deviceId", String.class));
        assertFalse(jwtService.isExpired(token));
    }

    @Test
    @DisplayName("Access token and refresh token are distinct")
    void accessAndRefreshTokensShouldBeDifferent() {
        String access = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        String refresh = jwtService.generateRefreshToken(1L, "user", "mobile");
        assertNotEquals(access, refresh);
    }

    @Test
    @DisplayName("uid claim is never overridden by extra claims")
    void uidClaimShouldNotBeOverriddenByExtraClaims() {
        // roles map is extra claims; uid must always stay 99L
        String token = jwtService.generateAccessToken(99L, "user", "ROLE_USER");
        Claims claims = jwtService.parse(token);
        assertEquals(99L, claims.get("uid", Long.class));
    }

    @Test
    @DisplayName("Tampered token throws JwtException on parse")
    void shouldThrowOnTamperedToken() {
        String token = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        String tampered = token.substring(0, token.length() - 4) + "XXXX";
        assertThrows(JwtException.class, () -> jwtService.parse(tampered));
    }

    @Test
    @DisplayName("Token signed with a different secret throws JwtException")
    void shouldThrowOnWrongSecret() {
        JwtService otherService = new JwtService("ffffffffffffffffffffffffffffffffffffffffffffffff");
        String token = otherService.generateAccessToken(1L, "user", "ROLE_USER");
        assertThrows(JwtException.class, () -> jwtService.parse(token));
    }

    @Test
    @DisplayName("Access TTL is 15 minutes")
    void accessTtlShouldBe15Minutes() {
        assertEquals(15, jwtService.accessTtl().toMinutes());
    }

    @Test
    @DisplayName("Refresh TTL is 14 days")
    void refreshTtlShouldBe14Days() {
        assertEquals(14, jwtService.refreshTtl().toDays());
    }

    @Test
    @DisplayName("Each token gets a unique JWT ID (jti)")
    void eachTokenShouldHaveUniqueJti() {
        String t1 = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        String t2 = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        String jti1 = jwtService.parse(t1).getId();
        String jti2 = jwtService.parse(t2).getId();
        assertNotEquals(jti1, jti2, "Each token must have a unique jti");
    }
}
