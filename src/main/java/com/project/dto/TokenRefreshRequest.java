package com.project.dto;

public record TokenRefreshRequest(String refreshToken, String deviceId) {
}
