package com.pranathi.login.controller;

import com.pranathi.login.dto.*;
import com.pranathi.login.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * Authentication Controller
 *
 * Endpoints:
 * - POST /api/auth/register - Register new user
 * - POST /api/auth/login - Login with username/password
 * - POST /api/auth/refresh - Refresh access token
 * - POST /api/auth/logout - Logout (revoke refresh token)
 * - POST /api/auth/logout-all - Logout from all devices
 * - POST /api/auth/validate - Validate JWT token
 * - GET /api/auth/me - Get current user info
 * - GET /api/auth/health - Health check
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Slf4j
public class AuthController {

    private final AuthService authService;

    /**
     * Register new user with username/password
     *
     * POST /api/auth/register
     *
     * Request Body:
     * {
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "password": "Password123",
     *   "fullName": "John Doe"
     * }
     *
     * Response: 201 CREATED
     * {
     *   "accessToken": "eyJhbGc...",
     *   "refreshToken": "eyJhbGc...",
     *   "tokenType": "Bearer",
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "fullName": "John Doe",
     *   "role": "USER",
     *   "authProvider": "LOCAL",
     *   "accessTokenExpiresIn": 900000,
     *   "refreshTokenExpiresIn": 604800000
     * }
     */
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        log.info("Registration request for username: {}", request.getUsername());

        AuthResponse response = authService.register(request);

        log.info("User registered successfully: {}", response.getUsername());

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * Login with username/password
     *
     * POST /api/auth/login
     *
     * Request Body:
     * {
     *   "username": "johndoe",
     *   "password": "Password123"
     * }
     *
     * Response: 200 OK
     * {
     *   "accessToken": "eyJhbGc...",
     *   "refreshToken": "eyJhbGc...",
     *   "tokenType": "Bearer",
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "fullName": "John Doe",
     *   "role": "USER",
     *   "authProvider": "LOCAL",
     *   "accessTokenExpiresIn": 900000,
     *   "refreshTokenExpiresIn": 604800000
     * }
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        log.info("Login request for username: {}", request.getUsername());

        AuthResponse response = authService.login(request);

        log.info("User logged in successfully: {}", response.getUsername());

        return ResponseEntity.ok(response);
    }

    /**
     * Refresh access token using refresh token
     *
     * POST /api/auth/refresh
     *
     * Request Body:
     * {
     *   "refreshToken": "eyJhbGc..."
     * }
     *
     * Response: 200 OK
     * {
     *   "accessToken": "eyJhbGc...",  (NEW token)
     *   "refreshToken": "eyJhbGc...", (SAME token)
     *   "tokenType": "Bearer",
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "fullName": "John Doe",
     *   "role": "USER",
     *   "authProvider": "LOCAL",
     *   "accessTokenExpiresIn": 900000,
     *   "refreshTokenExpiresIn": 604800000
     * }
     */
    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refreshToken(
            @Valid @RequestBody RefreshTokenRequest request) {

        log.info("Token refresh request");

        AuthResponse response = authService.refreshAccessToken(request);

        log.info("Access token refreshed successfully");

        return ResponseEntity.ok(response);
    }

    /**
     * Logout (revoke refresh token)
     *
     * POST /api/auth/logout
     *
     * Request Body:
     * {
     *   "refreshToken": "eyJhbGc..."
     * }
     *
     * Response: 204 NO CONTENT
     */
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshTokenRequest request) {
        log.info("Logout request");

        authService.logout(request.getRefreshToken());

        log.info("User logged out successfully");

        return ResponseEntity.noContent().build();
    }

    /**
     * Logout from all devices (revoke all refresh tokens for user)
     *
     * POST /api/auth/logout-all
     *
     * Headers:
     * Authorization: Bearer eyJhbGc...
     *
     * Response: 204 NO CONTENT
     */
    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutFromAllDevices(
            @RequestHeader("Authorization") String authorizationHeader) {

        // Extract token from "Bearer <token>"
        String token = extractTokenFromHeader(authorizationHeader);

        // Validate token
        ValidateTokenResponse validation = authService.validateToken(token);

        if (!validation.isValid()) {
            log.warn("Invalid token for logout-all request");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        log.info("Logout from all devices request for user: {}", validation.getUsername());

        authService.logoutFromAllDevices(validation.getUsername());

        log.info("User logged out from all devices successfully");

        return ResponseEntity.noContent().build();
    }

    /**
     * Validate JWT token
     *
     * POST /api/auth/validate
     *
     * Request Body:
     * {
     *   "token": "eyJhbGc..."
     * }
     *
     * Response: 200 OK
     * {
     *   "valid": true,
     *   "username": "johndoe",
     *   "message": "Token is valid"
     * }
     */
    @PostMapping("/validate")
    public ResponseEntity<ValidateTokenResponse> validateToken(
            @Valid @RequestBody ValidateTokenRequest request) {

        log.debug("Token validation request");

        ValidateTokenResponse response = authService.validateToken(request.getToken());

        return ResponseEntity.ok(response);
    }

    /**
     * Get current user info (requires valid access token)
     *
     * GET /api/auth/me
     *
     * Headers:
     * Authorization: Bearer eyJhbGc...
     *
     * Response: 200 OK
     * {
     *   "id": 1,
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "fullName": "John Doe",
     *   "role": "USER",
     *   "createdAt": 1678901234567
     * }
     */
    @GetMapping("/me")
    public ResponseEntity<UserResponse> getCurrentUser(
            @RequestHeader("Authorization") String authorizationHeader) {

        // Extract token from "Bearer <token>"
        String token = extractTokenFromHeader(authorizationHeader);

        // Validate token
        ValidateTokenResponse validation = authService.validateToken(token);

        if (!validation.isValid()) {
            log.warn("Invalid token for /me request");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        // Get user details
        var user = authService.getUserByUsername(validation.getUsername());

        UserResponse response = new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getFullName(),
                user.getRole().name(),
                user.getCreatedAt()
        );

        log.debug("User info retrieved for: {}", user.getUsername());

        return ResponseEntity.ok(response);
    }

    /**
     * Get current user info (alternative with full details)
     *
     * GET /api/auth/profile
     *
     * Headers:
     * Authorization: Bearer eyJhbGc...
     *
     * Response: 200 OK
     * {
     *   "id": 1,
     *   "username": "johndoe",
     *   "email": "john@example.com",
     *   "fullName": "John Doe",
     *   "profilePictureUrl": "https://...",
     *   "role": "USER",
     *   "authProvider": "LOCAL",
     *   "emailVerified": true,
     *   "isActive": true,
     *   "createdAt": 1678901234567,
     *   "lastLoginAt": 1678987654321
     * }
     */
    @GetMapping("/profile")
    public ResponseEntity<Map<String, Object>> getUserProfile(
            @RequestHeader("Authorization") String authorizationHeader) {

        String token = extractTokenFromHeader(authorizationHeader);

        ValidateTokenResponse validation = authService.validateToken(token);

        if (!validation.isValid()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        var user = authService.getUserByUsername(validation.getUsername());

        Map<String, Object> profile = new HashMap<>();
        profile.put("id", user.getId());
        profile.put("username", user.getUsername());
        profile.put("email", user.getEmail());
        profile.put("fullName", user.getFullName());
        profile.put("profilePictureUrl", user.getProfilePictureUrl());
        profile.put("role", user.getRole().name());
        profile.put("authProvider", user.getAuthProvider().name());
        profile.put("emailVerified", user.getEmailVerified());
        profile.put("isActive", user.getIsActive());
        profile.put("createdAt", user.getCreatedAt());
        profile.put("lastLoginAt", user.getLastLoginAt());

        return ResponseEntity.ok(profile);
    }

    /**
     * Health check endpoint
     *
     * GET /api/auth/health
     *
     * Response: 200 OK
     * {
     *   "status": "UP",
     *   "service": "login-service",
     *   "timestamp": 1678901234567
     * }
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> health = new HashMap<>();
        health.put("status", "UP");
        health.put("service", "login-service");
        health.put("timestamp", System.currentTimeMillis());

        return ResponseEntity.ok(health);
    }

    /**
     * Simple health check (for load balancers)
     *
     * GET /api/auth/ping
     *
     * Response: 200 OK
     * "pong"
     */
    @GetMapping("/ping")
    public ResponseEntity<String> ping() {
        return ResponseEntity.ok("pong");
    }

    /**
     * HELPER: Extract token from Authorization header
     *
     * Converts "Bearer eyJhbGc..." to "eyJhbGc..."
     */
    private String extractTokenFromHeader(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            throw new IllegalArgumentException("Invalid Authorization header");
        }
        return authorizationHeader.substring(7);
    }
}