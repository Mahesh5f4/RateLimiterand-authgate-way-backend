package com.project.service;

import com.project.dto.AuthResponse;
import com.project.dto.LoginRequest;
import com.project.dto.LogoutRequest;
import com.project.dto.TokenRefreshRequest;
import com.project.exception.ApiException;
import com.project.model.User;
import com.project.repository.UserRepository;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@DisplayName("AuthService Unit Tests")
class AuthServiceTest {

    private JwtService jwtService;
    private TokenStoreService tokenStoreService;
    private UserRepository userRepository;
    private AuthenticationManager authenticationManager;
    private AuthService authService;

    @BeforeEach
    void setup() {
        authenticationManager = mock(AuthenticationManager.class);
        tokenStoreService = mock(TokenStoreService.class);
        userRepository = mock(UserRepository.class);
        jwtService = new JwtService("0123456789abcdef0123456789abcdef0123456789abcdef");
        authService = new AuthService(authenticationManager, userRepository, jwtService, tokenStoreService);
    }

    // ── Refresh Token Tests ──────────────────────────────────────────────────

    @Test
    @DisplayName("Refresh: detects token reuse, revokes all sessions, throws 401")
    void shouldRevokeAllSessionsOnRefreshReuse() {
        String oldRefresh = jwtService.generateRefreshToken(1L, "user", "mobile");
        when(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", oldRefresh)).thenReturn(true);

        assertThrows(ApiException.class,
                () -> authService.refresh(new TokenRefreshRequest(oldRefresh, "mobile")));
        verify(tokenStoreService).revokeAllUserSessions(1L);
    }

    @Test
    @DisplayName("Refresh: rejects unrecognized (null) refresh token with 401")
    void shouldRejectUnknownRefreshToken() {
        String refresh = jwtService.generateRefreshToken(1L, "user", "mobile");
        when(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", refresh)).thenReturn(false);
        when(tokenStoreService.getRefreshToken(1L, "mobile")).thenReturn(null);

        assertThrows(ApiException.class,
                () -> authService.refresh(new TokenRefreshRequest(refresh, "mobile")));
    }

    @Test
    @DisplayName("Refresh: rejects mismatched stored token with 401")
    void shouldRejectMismatchedStoredToken() {
        String refresh = jwtService.generateRefreshToken(1L, "user", "mobile");
        when(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", refresh)).thenReturn(false);
        when(tokenStoreService.getRefreshToken(1L, "mobile")).thenReturn("different-token");

        assertThrows(ApiException.class,
                () -> authService.refresh(new TokenRefreshRequest(refresh, "mobile")));
    }

    @Test
    @DisplayName("Refresh: successfully rotates token and stores new refresh token")
    void shouldRotateRefreshToken() {
        String refresh = jwtService.generateRefreshToken(1L, "user", "mobile");
        when(tokenStoreService.isRefreshReuseAttempt(1L, "mobile", refresh)).thenReturn(false);
        when(tokenStoreService.getRefreshToken(1L, "mobile")).thenReturn(refresh);

        User user = buildUser(1L, "user", Set.of("ROLE_USER"));
        when(userRepository.findByUsername("user")).thenReturn(Optional.of(user));

        AuthResponse response = authService.refresh(new TokenRefreshRequest(refresh, "mobile"));

        assertNotNull(response.accessToken());
        assertNotNull(response.refreshToken());
        assertNotEquals(refresh, response.refreshToken(), "Refresh token must be rotated");
        verify(tokenStoreService).storeRefreshToken(eq(1L), eq("mobile"), anyString(), any());
    }

    @Test
    @DisplayName("Refresh: rejects when token type is 'access' instead of 'refresh'")
    void shouldRejectAccessTokenOnRefreshEndpoint() {
        String accessToken = jwtService.generateAccessToken(1L, "user", "ROLE_USER");
        assertThrows(ApiException.class,
                () -> authService.refresh(new TokenRefreshRequest(accessToken, "mobile")));
    }

    // ── Login Tests ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("Login: returns access + refresh tokens on valid credentials")
    void shouldLoginAndReturnTokens() {
        User user = buildUser(1L, "alice", Set.of("ROLE_USER"));
        when(authenticationManager.authenticate(any()))
                .thenReturn(new UsernamePasswordAuthenticationToken("alice", null));
        when(userRepository.findByUsername("alice")).thenReturn(Optional.of(user));

        AuthResponse response = authService.login(new LoginRequest("alice", "pass", "web"));

        assertNotNull(response.accessToken());
        assertNotNull(response.refreshToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900L, response.expiresInSeconds()); // 15 min
        verify(tokenStoreService).storeRefreshToken(eq(1L), eq("web"), anyString(), any());
    }

    @Test
    @DisplayName("Login: bad credentials propagate as 401")
    void shouldThrowOnBadCredentials() {
        when(authenticationManager.authenticate(any()))
                .thenThrow(new BadCredentialsException("Bad credentials"));

        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("user", "wrong", "web")));
    }

    // ── Logout Tests ─────────────────────────────────────────────────────────

    @Test
    @DisplayName("Logout: blacklists access token and revokes refresh token")
    void shouldBlacklistAccessTokenAndRevokeRefresh() {
        String access = jwtService.generateAccessToken(1L, "user", "ROLE_USER");

        authService.logout(new LogoutRequest(access, "mobile"));

        verify(tokenStoreService).blacklistAccessToken(eq(access), any());
        verify(tokenStoreService).revokeRefreshToken(1L, "mobile");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private User buildUser(Long id, String username, Set<String> roles) {
        User user = new User();
        ReflectionTestUtils.setField(user, "id", id);
        user.setUsername(username);
        user.setPassword("encoded");
        user.setRoles(roles);
        return user;
    }
}
