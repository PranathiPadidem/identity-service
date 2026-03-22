package com.pranathi.login.service;

import com.pranathi.login.dto.AuthResponse;
import com.pranathi.login.dto.LoginRequest;
import com.pranathi.login.dto.RefreshTokenRequest;
import com.pranathi.login.dto.RegisterRequest;
import com.pranathi.login.dto.ValidateTokenResponse;
import com.pranathi.login.exception.InvalidCredentialsException;
import com.pranathi.login.exception.UserAlreadyExistsException;
import com.pranathi.login.exception.UserNotFoundException;
import com.pranathi.login.model.AuthProvider;
import com.pranathi.login.model.RefreshToken;
import com.pranathi.login.model.User;
import com.pranathi.login.model.UserRole;
import com.pranathi.login.repository.UserRepository;
import com.pranathi.login.security.JWTTokenProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JWTTokenProvider jwtTokenProvider;
    private final RefreshTokenService refreshTokenService;

    /**
     * Register a new user with username/password
     */
    @Transactional
    public AuthResponse register(RegisterRequest request) {
        log.info("Registering new user: {}", request.getUsername());

        // Check if username already exists
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new UserAlreadyExistsException("Username already exists: " + request.getUsername());
        }

        // Check if email already exists
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new UserAlreadyExistsException("Email already exists: " + request.getEmail());
        }

        // Create new user
        long now = System.currentTimeMillis();

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .passwordHash(passwordEncoder.encode(request.getPassword()))
                .fullName(request.getFullName())
                .role(UserRole.USER)
                .authProvider(AuthProvider.LOCAL)
                .isActive(true)
                .emailVerified(false)
                .createdAt(now)
                .updatedAt(now)
                .build();

        // Save to database
        user = userRepository.save(user);
        log.info("User registered successfully: {}", user.getUsername());

        // Generate tokens (access + refresh)
        return generateAuthResponse(user);
    }

    /**
     * Login with username/password
     */
    @Transactional
    public AuthResponse login(LoginRequest request) {
        log.info("Login attempt for user: {}", request.getUsername());

        // Find user by username
        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new InvalidCredentialsException("Invalid username or password"));

        // Check if account is active
        if (!user.getIsActive()) {
            throw new InvalidCredentialsException("Account is disabled");
        }

        // Verify password
        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            log.warn("Invalid password attempt for user: {}", request.getUsername());
            throw new InvalidCredentialsException("Invalid username or password");
        }

        // Check if user registered with OAuth2 (shouldn't login with password)
        if (user.getAuthProvider() != AuthProvider.LOCAL) {
            throw new InvalidCredentialsException(
                    "Please login with " + user.getAuthProvider().name()
            );
        }

        // Update last login timestamp
        user.setLastLoginAt(System.currentTimeMillis());
        userRepository.save(user);

        log.info("User logged in successfully: {}", user.getUsername());

        // Generate tokens (access + refresh)
        return generateAuthResponse(user);
    }

    /**
     * Refresh access token using refresh token
     * ✅ NEW METHOD
     */
    @Transactional
    public AuthResponse refreshAccessToken(RefreshTokenRequest request) {
        log.info("Refreshing access token");

        // Verify refresh token (validates signature, expiration, revocation)
        RefreshToken refreshToken = refreshTokenService.verifyRefreshToken(request.getRefreshToken());

        User user = refreshToken.getUser();

        // Check if user is still active
        if (!user.getIsActive()) {
            throw new InvalidCredentialsException("User account is disabled");
        }

        // Generate NEW access token (refresh token remains the same)
        String newAccessToken = jwtTokenProvider.generateAccessToken(
                user.getUsername(),
                user.getEmail(),
                user.getRole().name()
        );

        log.info("Access token refreshed for user: {}", user.getUsername());

        // Return response with NEW access token and SAME refresh token
        return AuthResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(request.getRefreshToken())  // Same refresh token
                .tokenType("Bearer")
                .username(user.getUsername())
                .email(user.getEmail())
                .fullName(user.getFullName())
                .profilePictureUrl(user.getProfilePictureUrl())
                .role(user.getRole().name())
                .authProvider(user.getAuthProvider().name())
                .accessTokenExpiresIn(jwtTokenProvider.getAccessTokenExpirationMs())
                .refreshTokenExpiresIn(jwtTokenProvider.getRefreshTokenExpirationMs())
                .build();
    }

    /**
     * Logout (revoke refresh token)
     * ✅ NEW METHOD
     */
    @Transactional
    public void logout(String refreshToken) {
        log.info("Logging out user");
        refreshTokenService.revokeRefreshToken(refreshToken);
    }

    /**
     * Logout from all devices (revoke all refresh tokens)
     * ✅ NEW METHOD
     */
    @Transactional
    public void logoutFromAllDevices(String username) {
        log.info("Logging out user from all devices: {}", username);

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UserNotFoundException("User not found: " + username));

        refreshTokenService.revokeAllUserTokens(user);

        log.info("All tokens revoked for user: {}", username);
    }

    /**
     * Process OAuth2 user (called after successful OAuth2 authentication)
     */
    @Transactional
    public AuthResponse processOAuth2User(
            String email,
            String fullName,
            String providerUserId,
            AuthProvider provider,
            String profilePictureUrl) {

        log.info("Processing OAuth2 user from {}: {}", provider, email);

        User user = userRepository.findByEmail(email)
                .map(existingUser -> updateExistingOAuth2User(existingUser, fullName, profilePictureUrl))
                .orElseGet(() -> createNewOAuth2User(email, fullName, providerUserId, provider, profilePictureUrl));

        // Update last login
        user.setLastLoginAt(System.currentTimeMillis());
        user = userRepository.save(user);

        log.info("OAuth2 user processed successfully: {}", user.getUsername());

        // Generate tokens (access + refresh)
        return generateAuthResponse(user);
    }

    /**
     * Validate JWT token
     */
    public ValidateTokenResponse validateToken(String token) {
        log.debug("Validating token: {}", token);

        if (jwtTokenProvider.validateToken(token)) {
            String username = jwtTokenProvider.getUsernameFromToken(token);
            log.debug("Token is valid for user: {}", username);
            // Check if user still exists and is active
            User user = userRepository.findByUsername(username)
                    .orElseThrow(() -> new UserNotFoundException("User not found: " + username));
            log.debug("user info: {}", user);
            if (!user.getIsActive()) {
                return ValidateTokenResponse.builder()
                        .valid(false)
                        .message("User account is disabled")
                        .build();
            }

            return ValidateTokenResponse.builder()
                    .valid(true)
                    .username(username)
                    .message("Token is valid")
                    .build();
        }

        return ValidateTokenResponse.builder()
                .valid(false)
                .message("Invalid or expired token")
                .build();
    }

    /**
     * Get user by username
     */
    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new UserNotFoundException("User not found: " + username));
    }

    /**
     * HELPER METHOD: Generate auth response with both tokens
     * ✅ UPDATED: Now generates BOTH access and refresh tokens
     */
    private AuthResponse generateAuthResponse(User user) {
        // Generate access token (short-lived: 15 minutes)
        String accessToken = jwtTokenProvider.generateAccessToken(
                user.getEmail(),
                user.getUsername(),
                user.getRole().name()
        );

        // Generate and save refresh token (long-lived: 7 days)
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user);

        // Build response
        return AuthResponse.builder()
                .accessToken(accessToken)              // ✅ NEW: Access token
                .refreshToken(refreshToken.getToken()) // ✅ NEW: Refresh token
                .tokenType("Bearer")
                .username(user.getUsername())
                .email(user.getEmail())
                .fullName(user.getFullName())
                .profilePictureUrl(user.getProfilePictureUrl())
                .role(user.getRole().name())
                .authProvider(user.getAuthProvider().name())
                .accessTokenExpiresIn(jwtTokenProvider.getAccessTokenExpirationMs())    // ✅ NEW
                .refreshTokenExpiresIn(jwtTokenProvider.getRefreshTokenExpirationMs())  // ✅ NEW
                .build();
    }

    /**
     * Helper: Update existing OAuth2 user
     */
    private User updateExistingOAuth2User(User user, String fullName, String profilePictureUrl) {
        log.info("Updating existing OAuth2 user: {}", user.getUsername());

        user.setFullName(fullName);
        user.setProfilePictureUrl(profilePictureUrl);
        user.setUpdatedAt(System.currentTimeMillis());
        user.setEmailVerified(true);

        return user;
    }

    /**
     * Helper: Create new OAuth2 user
     */
    private User createNewOAuth2User(
            String email,
            String fullName,
            String providerUserId,
            AuthProvider provider,
            String profilePictureUrl) {

        log.info("Creating new OAuth2 user: {}", email);

        long now = System.currentTimeMillis();

        // Generate username from email (before @)
        String username = generateUsernameFromEmail(email);

        return User.builder()
                .username(username)
                .email(email)
                .fullName(fullName)
                .profilePictureUrl(profilePictureUrl)
                .authProvider(provider)
                .providerUserId(providerUserId)
                .role(UserRole.USER)
                .isActive(true)
                .emailVerified(true)
                .createdAt(now)
                .updatedAt(now)
                .build();
    }

    /**
     * Helper: Generate unique username from email
     */
    private String generateUsernameFromEmail(String email) {
        String baseUsername = email.split("@")[0].replaceAll("[^a-zA-Z0-9]", "");
        String username = baseUsername;
        int counter = 1;

        // Ensure username is unique
        while (userRepository.existsByUsername(username)) {
            username = baseUsername + counter;
            counter++;
        }

        return username;
    }
}