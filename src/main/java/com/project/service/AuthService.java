package com.project.service;

import com.project.dto.AuthResponse;
import com.project.dto.LoginRequest;
import com.project.dto.LogoutRequest;
import com.project.dto.TokenRefreshRequest;
import com.project.exception.ApiException;
import com.project.model.User;
import com.project.repository.UserRepository;
import io.jsonwebtoken.Claims;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final TokenStoreService tokenStoreService;

    public AuthService(AuthenticationManager authenticationManager, UserRepository userRepository,
                       JwtService jwtService, TokenStoreService tokenStoreService) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.jwtService = jwtService;
        this.tokenStoreService = tokenStoreService;
    }

    public AuthResponse login(LoginRequest request) {
        Authentication auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.username(), request.password()));
        User user = userRepository.findByUsername(auth.getName())
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "Invalid credentials"));

        String roles = String.join(",", user.getRoles());
        String access = jwtService.generateAccessToken(user.getId(), user.getUsername(), roles);
        String refresh = jwtService.generateRefreshToken(user.getId(), user.getUsername(), request.deviceId());
        tokenStoreService.storeRefreshToken(user.getId(), request.deviceId(), refresh, jwtService.refreshTtl());
        return new AuthResponse(access, refresh, "Bearer", jwtService.accessTtl().toSeconds());
    }

    public AuthResponse refresh(TokenRefreshRequest request) {
        Claims claims = jwtService.parse(request.refreshToken());
        if (!"refresh".equals(claims.get("type", String.class))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid refresh token type");
        }
        Long userId = claims.get("uid", Long.class);
        String username = claims.getSubject();
        String deviceId = request.deviceId();

        if (tokenStoreService.isRefreshReuseAttempt(userId, deviceId, request.refreshToken())) {
            tokenStoreService.revokeAllUserSessions(userId);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Refresh token reuse detected");
        }

        String stored = tokenStoreService.getRefreshToken(userId, deviceId);
        if (stored == null || !stored.equals(request.refreshToken())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Refresh token not recognized");
        }

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "User not found"));

        String access = jwtService.generateAccessToken(user.getId(), user.getUsername(), String.join(",", user.getRoles()));
        String refresh = jwtService.generateRefreshToken(user.getId(), user.getUsername(), deviceId);
        tokenStoreService.storeRefreshToken(user.getId(), deviceId, refresh, jwtService.refreshTtl());
        return new AuthResponse(access, refresh, "Bearer", jwtService.accessTtl().toSeconds());
    }

    public void logout(LogoutRequest request) {
        Claims claims = jwtService.parse(request.accessToken());
        Long userId = claims.get("uid", Long.class);
        Instant expiration = claims.getExpiration().toInstant();
        Duration ttl = Duration.between(Instant.now(), expiration);
        if (!ttl.isNegative() && !ttl.isZero()) {
            tokenStoreService.blacklistAccessToken(request.accessToken(), ttl);
        }
        tokenStoreService.revokeRefreshToken(userId, request.deviceId());
    }
}
