package com.project.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.project.dto.LoginRequest;
import com.project.dto.TokenRefreshRequest;
import com.project.service.RateLimiterService;
import com.project.service.TokenStoreService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:testdb;MODE=MySQL;DB_CLOSE_DELAY=-1;NON_KEYWORDS=USER",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.data.redis.host=localhost",
        "spring.data.redis.port=6370",
        "jwt.secret=0123456789abcdef0123456789abcdef0123456789abcdef"
})
class AuthGatewayIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    // Mock Redis-dependent beans so no real Redis connection is required
    @MockBean
    private StringRedisTemplate stringRedisTemplate;

    @MockBean
    private TokenStoreService tokenStoreService;

    @MockBean
    private RateLimiterService rateLimiterService;

    @BeforeEach
    void setup() {
        Mockito.when(tokenStoreService.isBlacklisted(Mockito.anyString())).thenReturn(false);
        Mockito.when(rateLimiterService.checkLimit(Mockito.anyLong()))
                .thenReturn(new RateLimiterService.RateLimitResult(true, 100, 99, 0));
    }

    @Test
    @DisplayName("Login then access protected API with valid JWT")
    void loginThenAccessProtectedApi() throws Exception {
        String loginResponse = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest("user", "User@123", "mobile"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andReturn().getResponse().getContentAsString();

        String accessToken = objectMapper.readTree(loginResponse).get("accessToken").asText();
        mockMvc.perform(get("/api/test")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Protected endpoint reached"));
    }

    @Test
    @DisplayName("Refresh token rotation returns new tokens")
    void shouldRotateRefreshTokenFlow() throws Exception {
        String loginResponse = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest("user", "User@123", "mobile"))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        String refreshToken = objectMapper.readTree(loginResponse).get("refreshToken").asText();
        Mockito.when(tokenStoreService.isRefreshReuseAttempt(
                Mockito.anyLong(), Mockito.eq("mobile"), Mockito.eq(refreshToken))).thenReturn(false);
        Mockito.when(tokenStoreService.getRefreshToken(
                Mockito.anyLong(), Mockito.eq("mobile"))).thenReturn(refreshToken);

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRefreshRequest(refreshToken, "mobile"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists());
    }

    @Test
    @DisplayName("Returns 429 with rate-limit headers when limit exceeded")
    void shouldReturn429AfterRateLimitExceeded() throws Exception {
        // Login while rate limit is OK
        String loginResponse = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest("user", "User@123", "mobile"))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String accessToken = objectMapper.readTree(loginResponse).get("accessToken").asText();

        // Now simulate rate limit exceeded for next request
        Mockito.when(rateLimiterService.checkLimit(Mockito.anyLong()))
                .thenReturn(new RateLimiterService.RateLimitResult(false, 100, 0, 1));

        mockMvc.perform(get("/api/test")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "1"))
                .andExpect(header().string("X-RateLimit-Limit", "100"))
                .andExpect(header().string("X-RateLimit-Remaining", "0"));
    }

    @Test
    @DisplayName("Returns 401 for request without Authorization header")
    void shouldReturn401WithNoToken() throws Exception {
        mockMvc.perform(get("/api/test"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Returns 401 for bad credentials on login")
    void shouldReturn401ForBadCredentials() throws Exception {
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest("user", "wrongpassword", "mobile"))))
                .andExpect(status().isUnauthorized());
    }
}
